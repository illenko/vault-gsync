package config

import (
	"errors"
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

type EngineVersion int

const (
	EngineV1 EngineVersion = 1
	EngineV2 EngineVersion = 2
)

func (v *EngineVersion) UnmarshalYAML(value *yaml.Node) error {
	var n int
	if err := value.Decode(&n); err != nil {
		return err
	}
	switch n {
	case 1:
		*v = EngineV1
	case 2:
		*v = EngineV2
	default:
		return fmt.Errorf("unsupported engine version: %d", n)
	}
	return nil
}

type VaultAuth struct {
	Token    string `yaml:"token"`
	RoleID   string `yaml:"role_id"`
	SecretID string `yaml:"secret_id"`
}

func (a VaultAuth) IsToken() bool   { return a.Token != "" }
func (a VaultAuth) IsAppRole() bool { return a.RoleID != "" && a.SecretID != "" }
func (a VaultAuth) IsSet() bool     { return a.IsToken() || a.IsAppRole() }

func (a VaultAuth) String() string {
	if a.IsToken() {
		return `{"token":"***"}`
	}
	if a.IsAppRole() {
		return `{"role_id":"***","secret_id":"***"}`
	}
	return "{}"
}

type VaultHost struct {
	URL         string    `yaml:"url"`
	Auth        VaultAuth `yaml:",inline"`
	TokenTTL    *uint64   `yaml:"token_ttl,omitempty"`
	TokenMaxTTL *uint64   `yaml:"token_max_ttl,omitempty"`
}

// rawBackend is used internally to parse the backend/backends duality.
type rawBackend struct {
	Backend  *string  `yaml:"backend"`
	Backends []string `yaml:"backends"`
}

type VaultEndpoint struct {
	VaultHost `yaml:",inline"`
	Prefix    string        `yaml:"prefix"`
	Backends  []string      `yaml:"-"`
	isSingle  bool          // true when 'backend:' key was used (not 'backends:')
	Version   EngineVersion `yaml:"version"`
	Namespace string        `yaml:"namespace"`
}

func (e *VaultEndpoint) UnmarshalYAML(value *yaml.Node) error {
	type plain struct {
		VaultHost  `yaml:",inline"`
		Prefix     string        `yaml:"prefix"`
		Version    EngineVersion `yaml:"version"`
		Namespace  string        `yaml:"namespace"`
		rawBackend `yaml:",inline"`
	}
	var p plain
	p.Version = EngineV2
	if err := value.Decode(&p); err != nil {
		return err
	}
	e.VaultHost = p.VaultHost
	e.Prefix = p.Prefix
	e.Version = p.Version
	e.Namespace = p.Namespace

	switch {
	case p.Backend != nil && len(p.Backends) > 0:
		return errors.New("cannot set both 'backend' and 'backends'")
	case p.Backend != nil:
		e.Backends = []string{*p.Backend}
		e.isSingle = true
	case len(p.Backends) > 0:
		e.Backends = p.Backends
		e.isSingle = false
	}
	return nil
}

type VaultSyncConfig struct {
	ID               string        `yaml:"id"`
	FullSyncInterval uint64        `yaml:"full_sync_interval"`
	Bind             string        `yaml:"bind"`
	Src              VaultEndpoint `yaml:"src"`
	Dst              VaultEndpoint `yaml:"dst"`
}

func LoadConfig(path string) (*VaultSyncConfig, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var cfg VaultSyncConfig
	if err := yaml.NewDecoder(f).Decode(&cfg); err != nil {
		return nil, err
	}
	if err := cfg.authFromEnv(); err != nil {
		return nil, err
	}
	cfg.defaults()
	return &cfg, cfg.validate()
}

func (c *VaultSyncConfig) authFromEnv() error {
	if !c.Src.Auth.IsSet() {
		auth, err := authFromEnv("VAULT_SYNC_SRC")
		if err != nil {
			return err
		}
		c.Src.Auth = auth
	}
	if !c.Dst.Auth.IsSet() {
		auth, err := authFromEnv("VAULT_SYNC_DST")
		if err != nil {
			return err
		}
		c.Dst.Auth = auth
	}
	return nil
}

func authFromEnv(prefix string) (VaultAuth, error) {
	if token := os.Getenv(prefix + "_TOKEN"); token != "" {
		return VaultAuth{Token: token}, nil
	}
	roleID := os.Getenv(prefix + "_ROLE_ID")
	secretID := os.Getenv(prefix + "_SECRET_ID")
	if roleID != "" && secretID != "" {
		return VaultAuth{RoleID: roleID, SecretID: secretID}, nil
	}
	return VaultAuth{}, errors.New("vault token or both app role id and secret id are required")
}

func (c *VaultSyncConfig) defaults() {
	if len(c.Src.Backends) == 0 {
		c.Src.Backends = []string{"secret"}
	}
	if len(c.Dst.Backends) == 0 {
		c.Dst.Backends = make([]string, len(c.Src.Backends))
		copy(c.Dst.Backends, c.Src.Backends)
	}
}

func (c *VaultSyncConfig) validate() error {
	src, dst := &c.Src, &c.Dst
	switch {
	case src.isSingle && !dst.isSingle && len(dst.Backends) > 0:
		return errors.New("syncing one backend to many not supported")
	case !src.isSingle && dst.isSingle && len(src.Backends) > 0:
		return errors.New("syncing many backends to one not supported")
	case !src.isSingle && !dst.isSingle && len(src.Backends) != len(dst.Backends):
		return errors.New("different number of backends for source and destination")
	}
	return nil
}
