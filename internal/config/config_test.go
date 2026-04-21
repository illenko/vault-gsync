package config

import (
	"testing"

	"gopkg.in/yaml.v3"
)

func parseConfig(t *testing.T, src string) *VaultSyncConfig {
	t.Helper()
	var cfg VaultSyncConfig
	if err := yaml.Unmarshal([]byte(src), &cfg); err != nil {
		t.Fatalf("yaml.Unmarshal: %v", err)
	}
	cfg.defaults()
	return &cfg
}

func TestLoadBasic(t *testing.T) {
	raw := `
id: vault-gsync-id
full_sync_interval: 60
bind: 0.0.0.0:8202
src:
  url: http://127.0.0.1:8200/
  prefix: src
dst:
  url: http://127.0.0.1:8200/
  prefix: dst
  version: 1
`
	cfg := parseConfig(t, raw)
	if cfg.ID != "vault-gsync-id" {
		t.Errorf("ID = %q, want vault-gsync-id", cfg.ID)
	}
	if cfg.Bind != "0.0.0.0:8202" {
		t.Errorf("Bind = %q, want 0.0.0.0:8202", cfg.Bind)
	}
	if cfg.Src.Version != EngineV2 {
		t.Errorf("Src.Version = %d, want 2", cfg.Src.Version)
	}
	if cfg.Dst.Version != EngineV1 {
		t.Errorf("Dst.Version = %d, want 1", cfg.Dst.Version)
	}
}

func baseYAML(srcKey, srcVal, dstKey, dstVal string) string {
	srcLine, dstLine := "", ""
	if srcVal != "" {
		srcLine = "  " + srcKey + ": " + srcVal
	}
	if dstVal != "" {
		dstLine = "  " + dstKey + ": " + dstVal
	}
	return "id: vault-gsync-id\nfull_sync_interval: 60\nsrc:\n  url: http://127.0.0.1:8200/\n" +
		srcLine + "\ndst:\n  url: http://127.0.0.1:8200/\n" + dstLine + "\n"
}

func TestBackendsDefault(t *testing.T) {
	cfg := parseConfig(t, baseYAML("", "", "", ""))
	if got := cfg.Src.Backends[0]; got != "secret" {
		t.Errorf("Src.Backends[0] = %q, want secret", got)
	}
	if got := cfg.Dst.Backends[0]; got != "secret" {
		t.Errorf("Dst.Backends[0] = %q, want secret", got)
	}
}

func TestBackendCustomSrc(t *testing.T) {
	cfg := parseConfig(t, baseYAML("backend", "custom", "", ""))
	if got := cfg.Src.Backends[0]; got != "custom" {
		t.Errorf("Src.Backends[0] = %q, want custom", got)
	}
	if got := cfg.Dst.Backends[0]; got != "custom" {
		t.Errorf("Dst.Backends[0] = %q, want custom (mirrors src)", got)
	}
}

func TestBackendCustomSrcAndDst(t *testing.T) {
	cfg := parseConfig(t, baseYAML("backend", "src", "backend", "dst"))
	if got := cfg.Src.Backends[0]; got != "src" {
		t.Errorf("Src.Backends[0] = %q, want src", got)
	}
	if got := cfg.Dst.Backends[0]; got != "dst" {
		t.Errorf("Dst.Backends[0] = %q, want dst", got)
	}
}

func TestBackendsMultiple(t *testing.T) {
	cfg := parseConfig(t, baseYAML("backends", "[foo, baz]", "", ""))
	if len(cfg.Src.Backends) != 2 || cfg.Src.Backends[0] != "foo" || cfg.Src.Backends[1] != "baz" {
		t.Errorf("Src.Backends = %v, want [foo baz]", cfg.Src.Backends)
	}
	if len(cfg.Dst.Backends) != 2 || cfg.Dst.Backends[0] != "foo" || cfg.Dst.Backends[1] != "baz" {
		t.Errorf("Dst.Backends = %v, want [foo baz]", cfg.Dst.Backends)
	}
}

func TestBackendsMultipleBothSet(t *testing.T) {
	cfg := parseConfig(t, baseYAML("backends", "[foo, baz]", "backends", "[bar, qux]"))
	if cfg.Src.Backends[0] != "foo" || cfg.Src.Backends[1] != "baz" {
		t.Errorf("Src.Backends = %v", cfg.Src.Backends)
	}
	if cfg.Dst.Backends[0] != "bar" || cfg.Dst.Backends[1] != "qux" {
		t.Errorf("Dst.Backends = %v", cfg.Dst.Backends)
	}
}

func TestOneToManyError(t *testing.T) {
	raw := "id: x\nfull_sync_interval: 60\nsrc:\n  url: http://127.0.0.1:8200/\n  backend: foo\ndst:\n  url: http://127.0.0.1:8200/\n  backends: [bar, baz]\n"
	var cfg VaultSyncConfig
	if err := yaml.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := cfg.validate(); err == nil || err.Error() != "syncing one backend to many not supported" {
		t.Errorf("want one-to-many error, got %v", err)
	}
}

func TestManyToOneError(t *testing.T) {
	raw := "id: x\nfull_sync_interval: 60\nsrc:\n  url: http://127.0.0.1:8200/\n  backends: [foo, baz]\ndst:\n  url: http://127.0.0.1:8200/\n  backend: bar\n"
	var cfg VaultSyncConfig
	if err := yaml.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := cfg.validate(); err == nil || err.Error() != "syncing many backends to one not supported" {
		t.Errorf("want many-to-one error, got %v", err)
	}
}

func TestDifferentBackendCountError(t *testing.T) {
	raw := "id: x\nfull_sync_interval: 60\nsrc:\n  url: http://127.0.0.1:8200/\n  backends: [foo]\ndst:\n  url: http://127.0.0.1:8200/\n  backends: [bar, baz]\n"
	var cfg VaultSyncConfig
	if err := yaml.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := cfg.validate(); err == nil || err.Error() != "different number of backends for source and destination" {
		t.Errorf("want count mismatch error, got %v", err)
	}
}
