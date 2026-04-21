package sync

import (
	"testing"

	"github.com/illenko/vault-gsync/internal/config"
)

func TestSecretPathV1Matches(t *testing.T) {
	m, p := secretPathV1("secret/path/to/secret")
	if m != "secret" || p != "path/to/secret" {
		t.Errorf("got (%q, %q)", m, p)
	}
}

func TestCustomSecretPathV1Matches(t *testing.T) {
	m, p := secretPathV1("custom/path/to/secret")
	if m != "custom" || p != "path/to/secret" {
		t.Errorf("got (%q, %q)", m, p)
	}
}

func TestSecretPathV1NoMatch(t *testing.T) {
	m, _ := secretPathV1("secret")
	if m != "" {
		t.Errorf("expected empty mount, got %q", m)
	}
}

func TestSecretPathV2Matches(t *testing.T) {
	m, p := secretPathV2("secret/data/path/to/secret")
	if m != "secret" || p != "path/to/secret" {
		t.Errorf("got (%q, %q)", m, p)
	}
}

func TestCustomSecretPathV2Matches(t *testing.T) {
	m, p := secretPathV2("custom/data/path/to/secret")
	if m != "custom" || p != "path/to/secret" {
		t.Errorf("got (%q, %q)", m, p)
	}
}

func TestSecretPathV2MetadataNoMatch(t *testing.T) {
	m, _ := secretPathV2("secret/metadata/path/to/secret")
	if m != "" {
		t.Errorf("expected empty mount for metadata path, got %q", m)
	}
}

func TestNormalizePrefix(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", ""},
		{"src", "src/"},
		{"src/", "src/"},
	}
	for _, tc := range cases {
		if got := normalizePrefix(tc.in); got != tc.want {
			t.Errorf("normalizePrefix(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestSecretSrcToDstPath(t *testing.T) {
	cases := []struct{ srcPrefix, dstPrefix, path, want string }{
		{"src/", "dst/", "src/secret", "dst/secret"},
		{"", "dst/", "src/secret", "dst/src/secret"},
		{"", "", "src/secret", "src/secret"},
	}
	for _, tc := range cases {
		got := secretSrcToDstPath(tc.srcPrefix, tc.dstPrefix, tc.path)
		if got != tc.want {
			t.Errorf("secretSrcToDstPath(%q,%q,%q) = %q, want %q",
				tc.srcPrefix, tc.dstPrefix, tc.path, got, tc.want)
		}
	}
}

func TestParsePath(t *testing.T) {
	m, p, ok := parsePath(config.EngineV1, "secret/foo/bar")
	if !ok || m != "secret" || p != "foo/bar" {
		t.Errorf("v1: got (%q,%q,%v)", m, p, ok)
	}
	m, p, ok = parsePath(config.EngineV2, "secret/data/foo/bar")
	if !ok || m != "secret" || p != "foo/bar" {
		t.Errorf("v2: got (%q,%q,%v)", m, p, ok)
	}
}
