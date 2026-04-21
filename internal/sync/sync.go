package sync

import (
	"bufio"
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"time"

	"github.com/illenko/vault-gsync/internal/audit"
	"github.com/illenko/vault-gsync/internal/config"
	"github.com/illenko/vault-gsync/internal/vault"
)

type OpKind string

const (
	OpCreate           OpKind = "create"
	OpUpdate           OpKind = "update"
	OpDelete           OpKind = "delete"
	OpFullSyncFinished OpKind = "full_sync_finished"
)

type SecretOp struct {
	Kind  OpKind
	Mount string
	Path  string
}

// AuditDeviceExists checks whether the named audit device is present on src.
func AuditDeviceExists(name string, client *vault.Client) bool {
	return client.AuditDeviceExists(name)
}

// FullSyncWorker runs full syncs on an interval until ctx is cancelled.
func FullSyncWorker(ctx context.Context, cfg *config.VaultSyncConfig, client *vault.Client, ch chan<- SecretOp) {
	slog.Info("FullSync worker started")
	interval := time.Duration(cfg.FullSyncInterval) * time.Second
	for {
		FullSync(ctx, cfg.Src.Prefix, cfg.Src.Backends, client, ch)
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
	}
}

// FullSync enumerates all secrets under prefix/backends and sends Create ops.
func FullSync(ctx context.Context, prefix string, backends []string, client *vault.Client, ch chan<- SecretOp) {
	prefix = normalizePrefix(prefix)
	slog.Info("FullSync started")
	start := time.Now()
	for _, backend := range backends {
		fullSyncBackend(ctx, prefix, backend, client, ch)
	}
	slog.Info("FullSync finished", "ms", time.Since(start).Milliseconds())
}

type stackItem struct {
	parent  string
	secrets []string
	index   int
}

func fullSyncBackend(ctx context.Context, prefix, backend string, client *vault.Client, ch chan<- SecretOp) {
	stack := []stackItem{{parent: prefix}}

	for len(stack) > 0 {
		select {
		case <-ctx.Done():
			return
		default:
		}

		top := &stack[len(stack)-1]
		if top.secrets == nil {
			secrets, err := client.ListSecrets(backend, top.parent)
			if err != nil {
				slog.Warn("Failed to list secrets", "path", top.parent, "error", err)
				top.secrets = []string{}
			} else {
				top.secrets = secrets
			}
		}

		advanced := false
		for top.index < len(top.secrets) {
			secret := top.secrets[top.index]
			top.index++
			if len(secret) > 0 && secret[len(secret)-1] == '/' {
				stack = append(stack, stackItem{parent: top.parent + secret})
				advanced = true
				break
			}
			ch <- SecretOp{Kind: OpCreate, Mount: backend, Path: top.parent + secret}
		}
		if !advanced {
			stack = stack[:len(stack)-1]
		}
	}
	ch <- SecretOp{Kind: OpFullSyncFinished}
}

// LogSync reads audit log lines from conn and sends ops to ch.
func LogSync(ctx context.Context, cfg *config.VaultSyncConfig, conn net.Conn, ch chan<- SecretOp) {
	defer conn.Close()
	if addr := conn.RemoteAddr(); addr != nil {
		slog.Info("New connection", "peer", addr)
	} else {
		slog.Info("New connection")
	}

	scanner := bufio.NewScanner(conn)
	for scanner.Scan() {
		select {
		case <-ctx.Done():
			return
		default:
		}
		line := scanner.Text()
		slog.Debug("Log", "line", line)

		var log audit.AuditLog
		if err := json.Unmarshal([]byte(line), &log); err != nil {
			slog.Warn("Failed to deserialize audit log", "error", err, "line", line)
			continue
		}
		op := auditLogOp(cfg.Src.Backends, cfg.Src.Prefix, cfg.Src.Version, &log)
		if op != nil {
			ch <- *op
		}
	}
	slog.Debug("Connection closed")
}

// SyncWorker processes SecretOps from ch until ctx is cancelled or (runOnce && FullSyncFinished).
func SyncWorker(
	ctx context.Context,
	ch <-chan SecretOp,
	cfg *config.VaultSyncConfig,
	src, dst *vault.Client,
	dryRun, runOnce bool,
) {
	srcPrefix := normalizePrefix(cfg.Src.Prefix)
	dstPrefix := normalizePrefix(cfg.Dst.Prefix)

	mountMap := make(map[string]string, len(cfg.Src.Backends))
	for i, s := range cfg.Src.Backends {
		mountMap[s] = cfg.Dst.Backends[i]
	}

	slog.Info("Sync worker started", "dry_run", dryRun)
	var updated, deleted uint64

	for {
		select {
		case <-ctx.Done():
			return
		case op, ok := <-ch:
			if !ok {
				return
			}
			switch op.Kind {
			case OpCreate, OpUpdate:
				dstMount := mountMap[op.Mount]
				dstPath := secretSrcToDstPath(srcPrefix, dstPrefix, op.Path)

				srcData, err := src.GetSecret(op.Mount, op.Path)
				if err != nil {
					slog.Warn("Failed to get source secret", "path", op.Path, "error", err)
					continue
				}
				dstData, _ := dst.GetSecret(dstMount, dstPath)
				if mapsEqual(srcData, dstData) {
					continue
				}
				slog.Info("Creating/updating secret", "path", dstPath)
				if !dryRun {
					if err := dst.SetSecret(dstMount, dstPath, srcData); err != nil {
						slog.Warn("Failed to set secret", "path", dstPath, "error", err)
					} else {
						updated++
					}
				}

			case OpDelete:
				dstMount := mountMap[op.Mount]
				dstPath := secretSrcToDstPath(srcPrefix, dstPrefix, op.Path)
				slog.Info("Deleting secret", "path", dstPath)
				if !dryRun {
					if err := dst.DeleteSecret(dstMount, dstPath); err != nil {
						slog.Warn("Failed to delete secret", "path", dstPath, "error", err)
					} else {
						deleted++
					}
				}

			case OpFullSyncFinished:
				slog.Info("Secrets created/updated", "count", updated, "deleted", deleted)
				updated, deleted = 0, 0
				if runOnce {
					return
				}
			}
		}
	}
}

func auditLogOp(mounts []string, prefix string, version config.EngineVersion, log *audit.AuditLog) *SecretOp {
	if log.LogType != "response" {
		return nil
	}
	if log.Request.MountType == nil || *log.Request.MountType != "kv" {
		return nil
	}
	op := log.Request.Operation
	if op != "create" && op != "update" && op != "delete" {
		return nil
	}

	mount, path, ok := parsePath(version, log.Request.Path)
	if !ok {
		return nil
	}
	if !containsString(mounts, mount) {
		return nil
	}
	normalizedPrefix := normalizePrefix(prefix)
	if normalizedPrefix != "" && len(path) < len(normalizedPrefix) {
		return nil
	}
	if normalizedPrefix != "" && path[:len(normalizedPrefix)] != normalizedPrefix {
		return nil
	}

	kind := OpKind(op)
	return &SecretOp{Kind: kind, Mount: mount, Path: path}
}

func parsePath(version config.EngineVersion, raw string) (mount, path string, ok bool) {
	switch version {
	case config.EngineV2:
		m, p := secretPathV2(raw)
		return m, p, m != ""
	default:
		m, p := secretPathV1(raw)
		return m, p, m != ""
	}
}

// secretPathV1 parses "secret/path/to/secret" -> ("secret", "path/to/secret")
func secretPathV1(path string) (string, string) {
	for i, c := range path {
		if c == '/' {
			return path[:i], path[i+1:]
		}
	}
	return "", ""
}

// secretPathV2 parses "secret/data/path/to/secret" -> ("secret", "path/to/secret")
func secretPathV2(path string) (string, string) {
	first := -1
	for i, c := range path {
		if c == '/' {
			if first < 0 {
				first = i
			} else {
				segment := path[first+1 : i]
				if segment == "data" {
					return path[:first], path[i+1:]
				}
				return "", ""
			}
		}
	}
	return "", ""
}

func normalizePrefix(prefix string) string {
	if prefix == "" {
		return ""
	}
	if prefix[len(prefix)-1] == '/' {
		return prefix
	}
	return prefix + "/"
}

func secretSrcToDstPath(srcPrefix, dstPrefix, path string) string {
	if srcPrefix != "" && len(path) >= len(srcPrefix) && path[:len(srcPrefix)] == srcPrefix {
		path = path[len(srcPrefix):]
	}
	return dstPrefix + path
}

func containsString(ss []string, s string) bool {
	for _, v := range ss {
		if v == s {
			return true
		}
	}
	return false
}

func mapsEqual(a, b map[string]interface{}) bool {
	if len(a) != len(b) {
		return false
	}
	aj, _ := json.Marshal(a)
	bj, _ := json.Marshal(b)
	return string(aj) == string(bj)
}
