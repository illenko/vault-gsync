package vault

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"time"

	vaultapi "github.com/hashicorp/vault/api"
	"github.com/hashicorp/vault/api/auth/approle"

	"github.com/illenko/vault-gsync/internal/config"
)

// Client wraps *vaultapi.Client with a per-mount mutex so callers can switch
// the KV mount and perform an operation atomically.
type Client struct {
	mu      sync.Mutex
	raw     *vaultapi.Client
	version config.EngineVersion
}

func NewClient(host *config.VaultHost, version config.EngineVersion, namespace string) (*Client, error) {
	cfg := vaultapi.DefaultConfig()
	cfg.Address = host.URL

	raw, err := vaultapi.NewClient(cfg)
	if err != nil {
		return nil, err
	}
	if namespace != "" {
		raw.SetNamespace(namespace)
	}

	token, err := authenticate(raw, &host.Auth)
	if err != nil {
		return nil, err
	}
	raw.SetToken(token)

	return &Client{raw: raw, version: version}, nil
}

func authenticate(c *vaultapi.Client, auth *config.VaultAuth) (string, error) {
	if auth.IsToken() {
		return auth.Token, nil
	}
	if auth.IsAppRole() {
		secretID := &approle.SecretID{FromString: auth.SecretID}
		method, err := approle.NewAppRoleAuth(auth.RoleID, secretID)
		if err != nil {
			return "", err
		}
		secret, err := c.Auth().Login(context.Background(), method)
		if err != nil {
			return "", err
		}
		return secret.Auth.ClientToken, nil
	}
	return "", fmt.Errorf("no valid auth method configured")
}

// GetSecret reads a KV secret and returns its data map as JSON-compatible value.
func (c *Client) GetSecret(mount, path string) (map[string]interface{}, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	switch c.version {
	case config.EngineV2:
		kv := c.raw.KVv2(mount)
		s, err := kv.Get(context.Background(), path)
		if err != nil {
			return nil, err
		}
		return s.Data, nil
	default:
		kv := c.raw.KVv1(mount)
		s, err := kv.Get(context.Background(), path)
		if err != nil {
			return nil, err
		}
		return s.Data, nil
	}
}

// SetSecret writes a KV secret.
func (c *Client) SetSecret(mount, path string, data map[string]interface{}) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	switch c.version {
	case config.EngineV2:
		_, err := c.raw.KVv2(mount).Put(context.Background(), path, data)
		return err
	default:
		return c.raw.KVv1(mount).Put(context.Background(), path, data)
	}
}

// DeleteSecret removes a KV secret.
func (c *Client) DeleteSecret(mount, path string) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	switch c.version {
	case config.EngineV2:
		return c.raw.KVv2(mount).Delete(context.Background(), path)
	default:
		return c.raw.KVv1(mount).Delete(context.Background(), path)
	}
}

// ListSecrets returns the names under prefix in the given mount.
func (c *Client) ListSecrets(mount, prefix string) ([]string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	var listPath string
	switch c.version {
	case config.EngineV2:
		listPath = fmt.Sprintf("%s/metadata/%s", mount, prefix)
	default:
		listPath = fmt.Sprintf("%s/%s", mount, prefix)
	}

	secret, err := c.raw.Logical().List(listPath)
	if err != nil {
		return nil, err
	}
	if secret == nil || secret.Data == nil {
		return nil, nil
	}
	raw, ok := secret.Data["keys"]
	if !ok {
		return nil, nil
	}
	items, ok := raw.([]interface{})
	if !ok {
		return nil, nil
	}
	out := make([]string, 0, len(items))
	for _, v := range items {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out, nil
}

// AuditDeviceExists checks whether the named socket audit device is enabled.
func (c *Client) AuditDeviceExists(name string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	secret, err := c.raw.Logical().Read("sys/audit")
	if err != nil {
		slog.Warn("GET sys/audit failed", "error", err)
		return false
	}
	if secret == nil || secret.Data == nil {
		return false
	}
	key := name + "/"
	_, ok := secret.Data[key]
	return ok
}

// Raw returns the underlying *vaultapi.Client (e.g. for token renewal).
func (c *Client) Raw() *vaultapi.Client { return c.raw }

// TokenWorker manages token renewal / re-auth for the lifetime of ctx.
func TokenWorker(ctx context.Context, host *config.VaultHost, version config.EngineVersion, client *Client, namespace string) {
	for {
		ttl, maxTTL, renewable := tokenMeta(client)

		// Apply config overrides
		if host.TokenTTL != nil && *host.TokenTTL > 0 {
			override := time.Duration(*host.TokenTTL) * time.Second
			if ttl == 0 || override < ttl {
				ttl = override
			}
		}
		if host.TokenMaxTTL != nil && *host.TokenMaxTTL > 0 {
			override := time.Duration(*host.TokenMaxTTL) * time.Second
			if maxTTL == 0 || override < maxTTL {
				maxTTL = override
			}
		}

		slog.Info("Token info", "ttl", ttl, "max_ttl", maxTTL, "renewable", renewable)

		if !renewable {
			return
		}

		if host.Auth.IsAppRole() && maxTTL == 0 {
			slog.Warn("AppRole auth but max_ttl not set, defaulting to 32 days")
			maxTTL = 32 * 24 * time.Hour
		}
		if host.Auth.IsToken() {
			maxTTL = 0
		}

		sleepDuration := effectiveTTL(ttl, maxTTL) / 2
		select {
		case <-ctx.Done():
			return
		case <-time.After(sleepDuration):
		}

		// Re-authenticate for AppRole when past half of max_ttl
		if maxTTL > 0 && host.Auth.IsAppRole() {
			newClient, err := NewClient(host, version, namespace)
			if err != nil {
				slog.Warn("Failed to re-authenticate", "error", err)
			} else {
				client.mu.Lock()
				client.raw.SetToken(newClient.raw.Token())
				client.mu.Unlock()
				slog.Info("Refreshed AppRole token")
				continue
			}
		}

		// Renew existing token
		if ttl > 0 {
			_, err := client.raw.Auth().Token().RenewSelf(0)
			if err != nil {
				slog.Warn("Failed to renew token", "error", err)
			} else {
				slog.Info("Renewed token")
			}
		}
	}
}

func tokenMeta(c *Client) (ttl, maxTTL time.Duration, renewable bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	secret, err := c.raw.Auth().Token().LookupSelf()
	if err != nil {
		slog.Warn("Token lookup failed", "error", err)
		return
	}
	if secret == nil || secret.Data == nil {
		return
	}

	if v, ok := secret.Data["renewable"]; ok {
		renewable, _ = v.(bool)
	}
	if v, ok := secret.Data["ttl"]; ok {
		if n, err := v.(json.Number).Int64(); err == nil && n > 0 {
			ttl = time.Duration(n) * time.Second
		}
	}
	if v, ok := secret.Data["explicit_max_ttl"]; ok {
		if n, err := v.(json.Number).Int64(); err == nil && n > 0 {
			maxTTL = time.Duration(n) * time.Second
		}
	}
	return
}

func effectiveTTL(ttl, maxTTL time.Duration) time.Duration {
	switch {
	case ttl == 0:
		return maxTTL
	case maxTTL == 0:
		return ttl
	default:
		if ttl < maxTTL {
			return ttl
		}
		return maxTTL
	}
}
