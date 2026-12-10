package types

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/juanfont/atalaia/internal/tree"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/spf13/viper"
)

func resetViper() {
	viper.Reset()
}

func TestConfig_MinimalIsValid(t *testing.T) {
	resetViper()
	if err := ReadViperConfig("testdata/minimal.yaml", true); err != nil {
		t.Fatalf("ReadViperConfig: %v", err)
	}
	cfg, err := GetConfig()
	if err != nil {
		t.Fatalf("GetConfig: %v", err)
	}
	if cfg.Server.Listen != "127.0.0.1:8080" {
		t.Errorf("Server.Listen = %q, want 127.0.0.1:8080", cfg.Server.Listen)
	}
	if cfg.LLM.RequestTimeout != 7*time.Second {
		t.Errorf("LLM.RequestTimeout = %v, want 7s (duration parsing)", cfg.LLM.RequestTimeout)
	}
	if cfg.LLM.MaxInflight != 1 {
		t.Errorf("LLM.MaxInflight = %d, want 1 (default)", cfg.LLM.MaxInflight)
	}
}

func TestConfig_MissingListenFails(t *testing.T) {
	resetViper()
	if err := ReadViperConfig("testdata/missing-listen.yaml", true); err != nil {
		t.Fatalf("ReadViperConfig: %v", err)
	}
	_, err := GetConfig()
	if err == nil {
		t.Fatal("expected validation error for empty server.listen")
	}
	if !strings.Contains(err.Error(), "server.listen") {
		t.Errorf("error %q does not mention server.listen", err)
	}
}

func TestConfig_MissingEndpointFails(t *testing.T) {
	resetViper()
	if err := ReadViperConfig("testdata/missing-endpoint.yaml", true); err != nil {
		t.Fatalf("ReadViperConfig: %v", err)
	}
	_, err := GetConfig()
	if err == nil {
		t.Fatal("expected validation error for missing llm.endpoint")
	}
	if !strings.Contains(err.Error(), "llm.endpoint") {
		t.Errorf("error %q does not mention llm.endpoint", err)
	}
}

func TestConfig_EnvOverride(t *testing.T) {
	resetViper()
	t.Setenv("ATALAIA_LLM_ENDPOINT", "http://overridden:9000/v1")
	if err := ReadViperConfig("testdata/minimal.yaml", true); err != nil {
		t.Fatalf("ReadViperConfig: %v", err)
	}
	cfg, err := GetConfig()
	if err != nil {
		t.Fatalf("GetConfig: %v", err)
	}
	if cfg.LLM.Endpoint != "http://overridden:9000/v1" {
		t.Errorf("LLM.Endpoint = %q, want override from env", cfg.LLM.Endpoint)
	}
}

func TestValidateAuthKeyNotInFile_RejectsLiteral(t *testing.T) {
	err := ValidateAuthKeyNotInFile("testdata/auth-key-in-yaml.yaml")
	if err == nil {
		t.Fatal("expected error for tailscale.auth_key in YAML")
	}
	if !strings.Contains(err.Error(), "ATALAIA_TAILSCALE_AUTH_KEY") {
		t.Errorf("error message should point at the env var, got %q", err)
	}
}

func TestValidateAuthKeyNotInFile_AcceptsClean(t *testing.T) {
	if err := ValidateAuthKeyNotInFile("testdata/minimal.yaml"); err != nil {
		t.Errorf("clean YAML should pass, got %v", err)
	}
}

func TestValidateAuthKeyNotInFile_EmptyPath(t *testing.T) {
	if err := ValidateAuthKeyNotInFile(""); err != nil {
		t.Errorf("empty path should be no-op, got %v", err)
	}
}

func TestConfig_UnknownDetectorFails(t *testing.T) {
	resetViper()
	if err := ReadViperConfig("testdata/minimal.yaml", true); err != nil {
		t.Fatalf("ReadViperConfig: %v", err)
	}
	viper.Set("detectors.enabled", []string{"gitleaks", "nope"})
	_, err := GetConfig()
	if err == nil {
		t.Fatal("expected validation error for unknown detector")
	}
	if !strings.Contains(err.Error(), "unknown detector") {
		t.Errorf("error %q does not mention unknown detector", err)
	}
}

func TestReadLLMConfig_DeepScanDefaults(t *testing.T) {
	resetViper()
	setDefaults()

	c := readLLMConfig()

	if c.DeepScan.Enabled {
		t.Errorf("deep scan must default off, got enabled")
	}
	if c.DeepScan.WindowTokens != 4000 {
		t.Errorf("window_tokens default = %d, want 4000 (deep read needs a small window)", c.DeepScan.WindowTokens)
	}
	if c.DeepScan.MaxWindows != 48 {
		t.Errorf("max_windows default = %d, want 48", c.DeepScan.MaxWindows)
	}
	if c.DeepScan.MaxCandidates != 50 {
		t.Errorf("max_candidates default = %d, want 50", c.DeepScan.MaxCandidates)
	}
	if c.DeepScan.Profile != "gemma4_deep" {
		t.Errorf("profile default = %q, want gemma4_deep", c.DeepScan.Profile)
	}
	if c.DeepScan.RequireFindings {
		t.Errorf("require_findings must default off")
	}
	if c.DeepScan.MaxAddedLines != 0 {
		t.Errorf("max_added_lines default = %d, want 0 (no limit)", c.DeepScan.MaxAddedLines)
	}
	if c.DeepScan.SampleRate != 1.0 {
		t.Errorf("sample_rate default = %v, want 1.0 (every request)", c.DeepScan.SampleRate)
	}
	if c.DeepScan.AdmissionWait != time.Second {
		t.Errorf("admission_wait default = %v, want 1s", c.DeepScan.AdmissionWait)
	}
}

func TestValidateConfig_DeepScanSampleRateBounds(t *testing.T) {
	for _, bad := range []float64{0, -0.1, 1.5} {
		cfg := deepScanTestConfig()
		cfg.LLM.Profiles["gemma4_deep"] = LLMProfile{SystemTemplate: "s", UserTemplate: "u"}
		cfg.LLM.DeepScan.Enabled = true
		cfg.LLM.DeepScan.Profile = "gemma4_deep"
		cfg.LLM.DeepScan.SampleRate = bad
		if err := validateConfig(cfg); err == nil || !strings.Contains(err.Error(), "sample_rate") {
			t.Errorf("sample_rate=%v must be rejected, got %v", bad, err)
		}
	}
	cfg := deepScanTestConfig()
	cfg.LLM.Profiles["gemma4_deep"] = LLMProfile{SystemTemplate: "s", UserTemplate: "u"}
	cfg.LLM.DeepScan.Enabled = true
	cfg.LLM.DeepScan.Profile = "gemma4_deep"
	cfg.LLM.DeepScan.SampleRate = 1.0
	if err := validateConfig(cfg); err != nil {
		t.Errorf("sample_rate=1.0 must pass, got %v", err)
	}
}

// deepScanTestConfig is a config that passes validateConfig, so a test
// can flip one deep-scan field and see only that field's error.
func deepScanTestConfig() *Config {
	return &Config{
		Server: ServerConfig{Listen: "127.0.0.1:8080"},
		LLM: LLMConfig{
			Endpoint:    "http://127.0.0.1:8000/v1",
			Model:       "test-model",
			MaxInflight: 1,
			QueueMax:    16,
			Profile:     "gemma4",
			Profiles: map[string]LLMProfile{
				"gemma4": {SystemTemplate: "s.tmpl", UserTemplate: "u.tmpl"},
			},
		},
	}
}

func TestValidateConfig_DeepScanProfileMustExist(t *testing.T) {
	cfg := deepScanTestConfig()
	cfg.LLM.DeepScan.Enabled = true
	cfg.LLM.DeepScan.Profile = "nope"

	err := validateConfig(cfg)
	if err == nil {
		t.Fatal("want error for deep scan profile that is not configured")
	}
	if !strings.Contains(err.Error(), "nope") {
		t.Errorf("error should name the missing profile, got %v", err)
	}
}

func TestValidateConfig_DeepScanProfileNeedsTemplates(t *testing.T) {
	cfg := deepScanTestConfig()
	cfg.LLM.Profiles["gemma4_deep"] = LLMProfile{}
	cfg.LLM.DeepScan.Enabled = true
	cfg.LLM.DeepScan.Profile = "gemma4_deep"

	err := validateConfig(cfg)
	if err == nil {
		t.Fatal("want error for deep profile with no templates")
	}
	if !strings.Contains(err.Error(), "system_template") {
		t.Errorf("error should name the missing templates, got %v", err)
	}
}

func TestValidateConfig_DeepScanDisabledSkipsProfileCheck(t *testing.T) {
	cfg := deepScanTestConfig()
	cfg.LLM.DeepScan.Enabled = false
	cfg.LLM.DeepScan.Profile = "nope"

	if err := validateConfig(cfg); err != nil {
		t.Errorf("disabled deep scan must not validate its profile, got %v", err)
	}
}

func TestConfig_OptionalThinkingOverride(t *testing.T) {
	for _, value := range []string{"", "true", "false"} {
		t.Run(value, func(t *testing.T) {
			resetViper()
			t.Setenv("ATALAIA_LLM_ENABLE_THINKING", value)
			if err := ReadViperConfig("testdata/minimal.yaml", true); err != nil {
				t.Fatal(err)
			}
			cfg, err := GetConfig()
			if err != nil {
				t.Fatal(err)
			}
			if value == "" {
				if cfg.LLM.EnableThinking != nil {
					t.Fatal("unset override must preserve backend default")
				}
				return
			}
			if cfg.LLM.EnableThinking == nil || *cfg.LLM.EnableThinking != (value == "true") {
				t.Fatalf("override=%v, want %s", cfg.LLM.EnableThinking, value)
			}
		})
	}
}

func TestSourceLiteralsConfigOptIn(t *testing.T) {
	resetViper()
	if err := ReadViperConfig("testdata/minimal.yaml", true); err != nil {
		t.Fatal(err)
	}
	cfg, err := GetConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LLM.DeepScan.SourceLiterals {
		t.Fatal("source literals must default off")
	}
	t.Setenv("ATALAIA_LLM_DEEP_SCAN_SOURCE_LITERALS", "true")
	cfg, err = GetConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.LLM.DeepScan.SourceLiterals {
		t.Fatal("source-literal env override ignored")
	}
}

func TestValidateConfig_ThinkingTokenBudget(t *testing.T) {
	cfg := deepScanTestConfig()
	cfg.LLM.ContextBudget.OutputTokens = 4096

	cfg.LLM.ThinkingTokenBudget = 2048
	if err := validateConfig(cfg); err != nil {
		t.Errorf("budget below output_tokens must pass: %v", err)
	}
	cfg.LLM.ThinkingTokenBudget = 4096
	if err := validateConfig(cfg); err == nil || !strings.Contains(err.Error(), "thinking_token_budget") {
		t.Errorf("budget >= output_tokens leaves no room to answer, must be rejected: %v", err)
	}
	cfg.LLM.ThinkingTokenBudget = -1
	if err := validateConfig(cfg); err == nil {
		t.Error("negative budget must be rejected")
	}
	cfg.LLM.ThinkingTokenBudget = 0
	if err := validateConfig(cfg); err != nil {
		t.Errorf("0 means no cap and must pass: %v", err)
	}
}

func TestFingerprintKeyTooShort(t *testing.T) {
	resetViper()
	t.Setenv("ATALAIA_FINGERPRINT_KEY", "0123456789abcdef")
	if err := ReadViperConfig("testdata/minimal.yaml", true); err != nil {
		t.Fatalf("ReadViperConfig: %v", err)
	}
	_, err := GetConfig()
	if err == nil || !strings.Contains(err.Error(), "fingerprint.key") {
		t.Fatalf("want an error naming fingerprint.key, got %v", err)
	}
}

func TestFingerprintFromEnv(t *testing.T) {
	resetViper()
	key := "0123456789abcdef0123456789abcdef"
	t.Setenv("ATALAIA_FINGERPRINT_KEY", key)
	if err := ReadViperConfig("testdata/minimal.yaml", true); err != nil {
		t.Fatalf("ReadViperConfig: %v", err)
	}
	cfg, err := GetConfig()
	if err != nil {
		t.Fatalf("GetConfig: %v", err)
	}
	if string(cfg.Fingerprint.Key) != key || cfg.Fingerprint.Version != "v1" {
		t.Errorf("got version %q and a key of %d bytes", cfg.Fingerprint.Version, len(cfg.Fingerprint.Key))
	}
}

func TestFingerprintUnsetIsValid(t *testing.T) {
	resetViper()
	if err := ReadViperConfig("testdata/minimal.yaml", true); err != nil {
		t.Fatalf("ReadViperConfig: %v", err)
	}
	cfg, err := GetConfig()
	if err != nil {
		t.Fatalf("GetConfig: %v", err)
	}
	if len(cfg.Fingerprint.Key) != 0 {
		t.Error("key set without being configured")
	}
}

func TestFingerprintKeyOnlyFromEnv(t *testing.T) {
	err := ValidateAuthKeyNotInFile("testdata/fingerprint-key-in-yaml.yaml")
	if err == nil || !strings.Contains(err.Error(), "fingerprint.key") {
		t.Fatalf("want a refusal naming fingerprint.key, got %v", err)
	}
	if strings.Contains(err.Error(), "leaked-into-yaml") {
		t.Error("the error repeats the key")
	}
}

func TestFingerprintKeyNewlineTrimmed(t *testing.T) {
	key := "0123456789abcdef0123456789abcdef"
	load := func(v string) (*Config, error) {
		resetViper()
		t.Setenv("ATALAIA_FINGERPRINT_KEY", v)
		if err := ReadViperConfig("testdata/minimal.yaml", true); err != nil {
			t.Fatalf("ReadViperConfig: %v", err)
		}
		return GetConfig()
	}
	if _, err := load(key[:31] + "\n"); err == nil || !strings.Contains(err.Error(), "fingerprint.key") {
		t.Fatalf("31 bytes plus a newline must be refused, got %v", err)
	}
	plain, err := load(key)
	if err != nil {
		t.Fatalf("plain key: %v", err)
	}
	nl, err := load(key + "\n")
	if err != nil {
		t.Fatalf("key with newline: %v", err)
	}
	if string(nl.Fingerprint.Key) != string(plain.Fingerprint.Key) {
		t.Error("a trailing newline changed the key")
	}
}

func TestFingerprintVersionCharset(t *testing.T) {
	resetViper()
	t.Setenv("ATALAIA_FINGERPRINT_KEY", "0123456789abcdef0123456789abcdef")
	t.Setenv("ATALAIA_FINGERPRINT_VERSION", "v 1/x")
	if err := ReadViperConfig("testdata/minimal.yaml", true); err != nil {
		t.Fatalf("ReadViperConfig: %v", err)
	}
	_, err := GetConfig()
	if err == nil || !strings.Contains(err.Error(), "fingerprint.version") {
		t.Fatalf("want an error naming fingerprint.version, got %v", err)
	}
}

func loadClients(t *testing.T, file string, env map[string]string) (*Config, error) {
	t.Helper()
	resetViper()
	for k, v := range env {
		t.Setenv(k, v)
	}
	if err := ReadViperConfig(file, true); err != nil {
		t.Fatalf("ReadViperConfig: %v", err)
	}
	return GetConfig()
}

func TestClientsFromYAMLAndEnv(t *testing.T) {
	cfg, err := loadClients(t, "testdata/clients.yaml", map[string]string{
		"ATALAIA_CLIENT_PANOPTICON_TOKEN":     "panopticon-token-0123456789abcdef\n",
		"ATALAIA_CLIENT_GITLAB_WATCHER_TOKEN": "watcher-token-0123456789abcdefghi",
	})
	if err != nil {
		t.Fatalf("GetConfig: %v", err)
	}
	want := []ClientConfig{
		{Name: "panopticon", Token: "panopticon-token-0123456789abcdef", Fingerprints: true},
		{Name: "gitlab-watcher", Token: "watcher-token-0123456789abcdefghi", Fingerprints: false},
	}
	if len(cfg.Server.Clients) != len(want) {
		t.Fatalf("got %d clients, want %d", len(cfg.Server.Clients), len(want))
	}
	for i, w := range want {
		if cfg.Server.Clients[i] != w {
			t.Errorf("client %d: name %q fingerprints %v, want %q %v (or the token differs)",
				i, cfg.Server.Clients[i].Name, cfg.Server.Clients[i].Fingerprints, w.Name, w.Fingerprints)
		}
	}
}

func TestClientsNoneDeclared(t *testing.T) {
	cfg, err := loadClients(t, "testdata/minimal.yaml", nil)
	if err != nil {
		t.Fatalf("GetConfig: %v", err)
	}
	if len(cfg.Server.Clients) != 0 {
		t.Errorf("got %d clients, want none", len(cfg.Server.Clients))
	}
}

func TestClientTokenMissingRefused(t *testing.T) {
	_, err := loadClients(t, "testdata/clients.yaml", map[string]string{
		"ATALAIA_CLIENT_PANOPTICON_TOKEN":     "panopticon-token-0123456789abcdef",
		"ATALAIA_CLIENT_GITLAB_WATCHER_TOKEN": "  ",
	})
	if err == nil || !strings.Contains(err.Error(), "ATALAIA_CLIENT_GITLAB_WATCHER_TOKEN") {
		t.Fatalf("want an error naming ATALAIA_CLIENT_GITLAB_WATCHER_TOKEN, got %v", err)
	}
}

func TestClientDuplicateNamesRefused(t *testing.T) {
	_, err := loadClients(t, "testdata/clients-duplicate.yaml", map[string]string{
		"ATALAIA_CLIENT_PANOPTICON_TOKEN": "panopticon-token-0123456789abcdef",
	})
	if err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("want a duplicate-name error, got %v", err)
	}
}

func TestClientBadNameRefused(t *testing.T) {
	_, err := loadClients(t, "testdata/clients-bad-name.yaml", map[string]string{
		"ATALAIA_CLIENT_GITLAB_WATCHER_TOKEN": "watcher-token-0123456789abcdefghi",
	})
	if err == nil || !strings.Contains(err.Error(), "server.clients[0]") {
		t.Fatalf("want an error naming the bad client's position, got %v", err)
	}
	if strings.Contains(err.Error(), "Gitlab_Watcher") {
		t.Error("the error repeats the bad name, which may be a pasted token")
	}
}

func TestClientReservedNameRefused(t *testing.T) {
	_, err := loadClients(t, "testdata/clients-reserved-name.yaml", map[string]string{
		"ATALAIA_CLIENT_LEGACY_TOKEN": "legacy-token-0123456789abcdefghijk",
	})
	if err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Fatalf("want a reserved-name error, got %v", err)
	}
}

func TestClientSharedTokenRefused(t *testing.T) {
	for name, env := range map[string]map[string]string{
		"two clients": {
			"ATALAIA_CLIENT_PANOPTICON_TOKEN":     "same-token-0123456789abcdefghijklm",
			"ATALAIA_CLIENT_GITLAB_WATCHER_TOKEN": "same-token-0123456789abcdefghijklm",
		},
		"client and auth_token": {
			"ATALAIA_CLIENT_PANOPTICON_TOKEN":     "same-token-0123456789abcdefghijklm",
			"ATALAIA_CLIENT_GITLAB_WATCHER_TOKEN": "watcher-token-0123456789abcdefghi",
			"ATALAIA_SERVER_AUTH_TOKEN":           "same-token-0123456789abcdefghijklm",
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := loadClients(t, "testdata/clients.yaml", env)
			if err == nil || !strings.Contains(err.Error(), "same token") {
				t.Fatalf("want a shared-token error, got %v", err)
			}
			if strings.Contains(err.Error(), "same-token-0123456789abcdefghijklm") {
				t.Error("the error repeats the token")
			}
		})
	}
}

func TestClientTokenOnlyFromEnv(t *testing.T) {
	err := ValidateAuthKeyNotInFile("testdata/client-token-in-yaml.yaml")
	if err == nil || !strings.Contains(err.Error(), "ATALAIA_CLIENT_PANOPTICON_TOKEN") {
		t.Fatalf("want a refusal naming ATALAIA_CLIENT_PANOPTICON_TOKEN, got %v", err)
	}
	if strings.Contains(err.Error(), "leaked-into-yaml") {
		t.Error("the error repeats the token")
	}
}

func TestClientTokenEnv(t *testing.T) {
	if got := ClientTokenEnv("gitlab-watcher"); got != "ATALAIA_CLIENT_GITLAB_WATCHER_TOKEN" {
		t.Errorf("ClientTokenEnv = %q", got)
	}
}

func TestClientShortTokenRefused(t *testing.T) {
	_, err := loadClients(t, "testdata/clients.yaml", map[string]string{
		"ATALAIA_CLIENT_PANOPTICON_TOKEN":     "panopticon-token-0123456789abcdef",
		"ATALAIA_CLIENT_GITLAB_WATCHER_TOKEN": " short-watcher-token-0123456789 \n", // 30 bytes trimmed
	})
	if err == nil || !strings.Contains(err.Error(), "ATALAIA_CLIENT_GITLAB_WATCHER_TOKEN") || !strings.Contains(err.Error(), "32") {
		t.Fatalf("want an error naming ATALAIA_CLIENT_GITLAB_WATCHER_TOKEN and 32 bytes, got %v", err)
	}
	if strings.Contains(err.Error(), "short-watcher-token") {
		t.Error("the error repeats the token")
	}
}

func TestShortAuthTokenWarns(t *testing.T) {
	var logs bytes.Buffer
	prev := log.Logger
	log.Logger = zerolog.New(&logs)
	t.Cleanup(func() { log.Logger = prev })

	cfg, err := loadClients(t, "testdata/minimal.yaml", map[string]string{"ATALAIA_SERVER_AUTH_TOKEN": "short-legacy-token"})
	if err != nil {
		t.Fatalf("a short server.auth_token must still start: %v", err)
	}
	if cfg.Server.AuthToken != "short-legacy-token" {
		t.Errorf("auth_token changed")
	}
	if !strings.Contains(logs.String(), "server.auth_token") || strings.Contains(logs.String(), "short-legacy-token") {
		t.Errorf("want a warning naming server.auth_token without the token, got %q", logs.String())
	}

	logs.Reset()
	if _, err := loadClients(t, "testdata/minimal.yaml", map[string]string{"ATALAIA_SERVER_AUTH_TOKEN": "long-legacy-token-0123456789abcdef"}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(logs.String(), "server.auth_token") {
		t.Errorf("a long token warned: %q", logs.String())
	}
}

func TestClientUnknownKeyRefused(t *testing.T) {
	err := ValidateAuthKeyNotInFile("testdata/client-unknown-key.yaml")
	if err == nil || !strings.Contains(err.Error(), "ATALAIA_CLIENT_PANOPTICON_TOKEN") {
		t.Fatalf("want a refusal naming the env var, got %v", err)
	}
	if strings.Contains(err.Error(), "Token:") || strings.Contains(err.Error(), `"Token"`) {
		t.Error("the error repeats the key")
	}
	if strings.Contains(err.Error(), "leaked-into-yaml") {
		t.Error("the error repeats the token")
	}
}

func TestClientsWrongShapeRefused(t *testing.T) {
	for _, f := range []string{"testdata/clients-wrong-shape.yaml", "testdata/clients-item-not-map.yaml"} {
		err := ValidateAuthKeyNotInFile(f)
		if err == nil {
			t.Errorf("%s: a malformed server.clients must not skip the checks", f)
			continue
		}
		if strings.Contains(err.Error(), "leaked-into-yaml") {
			t.Errorf("%s: the error repeats a secret", f)
		}
	}
}

// TestConfigErrorsDoNotEchoSecrets: a token pasted as a key, a name or a
// value must not reach the startup log through an error.
func TestConfigErrorsDoNotEchoSecrets(t *testing.T) {
	const pasted = "PastedAs"
	err := ValidateAuthKeyNotInFile("testdata/client-key-is-token.yaml")
	if err == nil || !strings.Contains(err.Error(), "server.clients[1]") || !strings.Contains(err.Error(), "ATALAIA_CLIENT_PANOPTICON_TOKEN") {
		t.Fatalf("want a refusal naming the position and the env var, got %v", err)
	}
	if strings.Contains(err.Error(), pasted) {
		t.Errorf("the error repeats the offending key: %v", err)
	}

	if err := ValidateAuthKeyNotInFile("testdata/client-name-is-token.yaml"); err != nil {
		t.Fatalf("a bad name is GetConfig's to refuse: %v", err)
	}
	_, err = loadClients(t, "testdata/client-name-is-token.yaml", nil)
	if err == nil || strings.Contains(err.Error(), pasted) {
		t.Errorf("want a refusal without the name, got %v", err)
	}

	_, err = loadClients(t, "testdata/client-fingerprints-is-token.yaml", map[string]string{
		"ATALAIA_CLIENT_PANOPTICON_TOKEN": "panopticon-token-0123456789abcdef",
	})
	if err == nil || strings.Contains(err.Error(), pasted) {
		t.Errorf("want a refusal without the value, got %v", err)
	}
}

// A hex token (openssl rand -hex 32) passes the name charset, so names
// are capped at 32 characters and an over-long one is never printed.
func TestClientNameLengthCapped(t *testing.T) {
	const hex = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	_, err := loadClients(t, "testdata/client-name-hex-token-clean.yaml", map[string]string{
		ClientTokenEnv(hex): "a-token-of-thirty-two-bytes-0123456789",
	})
	if err == nil || !strings.Contains(err.Error(), "server.clients[0]") {
		t.Fatalf("want a refusal by position, got %v", err)
	}
	if strings.Contains(err.Error(), hex[:16]) || strings.Contains(strings.ToLower(err.Error()), hex[:16]) {
		t.Errorf("the error repeats the name: %v", err)
	}

	err = ValidateAuthKeyNotInFile("testdata/client-name-hex-token.yaml")
	if err == nil || strings.Contains(strings.ToLower(err.Error()), hex[:16]) {
		t.Errorf("want a refusal without the name, got %v", err)
	}

	// A name as long as the shortest token is refused, so no valid token
	// (openssl rand -hex 16 is 32 characters) passes as a name.
	if !validClientName(strings.Repeat("a", MinClientTokenBytes-1)) || validClientName(strings.Repeat("a", MinClientTokenBytes)) {
		t.Errorf("names must be shorter than %d characters, the shortest token", MinClientTokenBytes)
	}
}

func TestValidateAuthKeyNotInFile_SyntaxVersusShape(t *testing.T) {
	err := ValidateAuthKeyNotInFile("testdata/syntax-error.yaml")
	if err == nil || !strings.Contains(err.Error(), "could not parse the config file") || strings.Contains(err.Error(), "must be") {
		t.Errorf("a syntax error must say so, got %v", err)
	}
	err = ValidateAuthKeyNotInFile("testdata/clients-wrong-shape.yaml")
	if err == nil || !strings.Contains(err.Error(), "must be") || strings.Contains(err.Error(), "could not parse the config file") {
		t.Errorf("a shape error must say what shape, got %v", err)
	}
}

func TestTreeConfigDefaultsAndValidation(t *testing.T) {
	resetViper()
	if err := ReadViperConfig("testdata/minimal.yaml", true); err != nil {
		t.Fatalf("ReadViperConfig: %v", err)
	}
	cfg, err := GetConfig()
	if err != nil {
		t.Fatalf("GetConfig: %v", err)
	}
	if cfg.Server.Tree.Dir != "" {
		t.Errorf("Tree.Dir default = %q, want empty (off)", cfg.Server.Tree.Dir)
	}
	if cfg.Server.Tree.MaxFiles != 2000 {
		t.Errorf("Tree.MaxFiles default = %d, want 2000", cfg.Server.Tree.MaxFiles)
	}
	if cfg.Server.Tree.MaxInflight != 1 {
		t.Errorf("Tree.MaxInflight default = %d, want 1", cfg.Server.Tree.MaxInflight)
	}
	// A 2,000-file, 10 MiB tree took gitleaks 7.6s with the aggressive
	// rules on 16 idle cores: detectors.parallel_timeout (10s) is sized
	// for diffs, not trees.
	if cfg.Server.Tree.DetectTimeout != 60*time.Second {
		t.Errorf("Tree.DetectTimeout default = %s, want 60s", cfg.Server.Tree.DetectTimeout)
	}

	cfg.Server.Tree.Dir = "/run/atalaia-tree"
	cfg.Server.Tree.MaxFiles = 0
	if err := validateConfig(cfg); err == nil || !strings.Contains(err.Error(), "server.tree.max_files") {
		t.Errorf("max_files=0 must be rejected when tree.dir is set, got %v", err)
	}
	cfg.Server.Tree.MaxFiles = 2000
	cfg.Server.Tree.MaxInflight = 0
	if err := validateConfig(cfg); err == nil || !strings.Contains(err.Error(), "server.tree.max_inflight") {
		t.Errorf("max_inflight=0 must be rejected when tree.dir is set, got %v", err)
	}
	cfg.Server.Tree.MaxInflight = 1
	cfg.Server.Tree.DetectTimeout = 0
	if err := validateConfig(cfg); err == nil || !strings.Contains(err.Error(), "server.tree.detect_timeout") {
		t.Errorf("detect_timeout=0 must be rejected when tree.dir is set, got %v", err)
	}
}

func TestValidateConfig_TrufflehogExcludePathsMustExist(t *testing.T) {
	cfg := deepScanTestConfig()
	cfg.Detectors.Enabled = []string{"trufflehog"}
	cfg.Detectors.Trufflehog.Binary = "sh"
	cfg.Detectors.Trufflehog.ExcludePaths = filepath.Join(t.TempDir(), "missing.txt")
	if err := validateConfig(cfg); err == nil || !strings.Contains(err.Error(), "detectors.trufflehog.exclude_paths") {
		t.Fatalf("missing exclude_paths file must be rejected, got %v", err)
	}

	present := filepath.Join(t.TempDir(), "exclude.txt")
	if err := os.WriteFile(present, []byte("(^|/)fixtures/\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Detectors.Trufflehog.ExcludePaths = present
	if err := validateConfig(cfg); err != nil && strings.Contains(err.Error(), "exclude_paths") {
		t.Fatalf("existing exclude_paths file must pass, got %v", err)
	}
}

// kingfisher copies stdin to a file under TMPDIR, so tmp_dir must be
// tmpfs or every diff it scans lands on disk.
func TestValidateConfig_KingfisherTmpDirMustBeTmpfs(t *testing.T) {
	cfg := deepScanTestConfig()
	cfg.Detectors.Enabled = []string{"kingfisher"}
	cfg.Detectors.Kingfisher.Binary = "sh"

	cfg.Detectors.Kingfisher.TmpDir = ""
	if err := validateConfig(cfg); err == nil || !strings.Contains(err.Error(), "detectors.kingfisher.tmp_dir") {
		t.Errorf("empty tmp_dir must be rejected, got %v", err)
	}

	cfg.Detectors.Kingfisher.TmpDir = t.TempDir()
	if tree.VerifyTmpfs(cfg.Detectors.Kingfisher.TmpDir) == nil {
		t.Skip("t.TempDir() is on tmpfs here")
	}
	if err := validateConfig(cfg); err == nil || !strings.Contains(err.Error(), "detectors.kingfisher.tmp_dir") {
		t.Errorf("a persistent tmp_dir must be rejected, got %v", err)
	}

	if tree.VerifyTmpfs("/dev/shm") != nil {
		t.Skip("/dev/shm is not tmpfs here")
	}
	cfg.Detectors.Kingfisher.TmpDir = "/dev/shm"
	if err := validateConfig(cfg); err != nil && strings.Contains(err.Error(), "tmp_dir") {
		t.Errorf("/dev/shm must pass, got %v", err)
	}
}

func TestSweepsDefaults(t *testing.T) {
	resetViper()
	if err := ReadViperConfig("testdata/minimal.yaml", true); err != nil {
		t.Fatal(err)
	}
	cfg, err := GetConfig()
	if err != nil {
		t.Fatal(err)
	}
	s := cfg.Server.Sweeps
	want := SweepsConfig{
		Enabled: false, Dir: "/var/lib/atalaia/sweeps",
		MaxBundleBytes: 4 << 30, MinFreeBytes: 10 << 30, MaxObjectBytes: 512 << 20,
		MaxRunning: 1, QueueMax: 2, MaxCommits: 500000, MaxCommitDiffBytes: 1 << 20,
		MaxFindings: 2000, MaxPromptTokens: 8000,
		DetectTimeout: 60 * time.Second, UploadTimeout: 30 * time.Minute, LLMOutageMax: 30 * time.Minute, MaxRuntime: 24 * time.Hour,
		ResultGrace: 10 * time.Minute, ResultTTL: 24 * time.Hour,
	}
	if s != want {
		t.Fatalf("defaults = %+v\nwant       %+v", s, want)
	}
}

func TestSweepsSizesAndClientFlag(t *testing.T) {
	cfg, err := loadClients(t, "testdata/sweeps.yaml", map[string]string{
		"ATALAIA_CLIENT_PORTAL_TOKEN": "portal-token-0123456789abcdefghijk",
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Sweeps.MaxBundleBytes != 512<<20 || cfg.Server.Sweeps.MinFreeBytes != 1<<30 || !cfg.Server.Sweeps.Enabled {
		t.Fatalf("sweeps = %+v", cfg.Server.Sweeps)
	}
	if len(cfg.Server.Clients) != 1 || !cfg.Server.Clients[0].Sweeps || !cfg.Server.Clients[0].Fingerprints {
		t.Fatalf("clients = %+v", cfg.Server.Clients)
	}
}

func TestSweepsValidation(t *testing.T) {
	resetViper()
	if err := ReadViperConfig("testdata/minimal.yaml", true); err != nil {
		t.Fatal(err)
	}
	base, err := GetConfig()
	if err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*SweepsConfig){
		"server.sweeps.dir":                   func(s *SweepsConfig) { s.Dir = "" },
		"server.sweeps.max_running":           func(s *SweepsConfig) { s.MaxRunning = 0 },
		"server.sweeps.queue_max":             func(s *SweepsConfig) { s.QueueMax = -1 },
		"server.sweeps.max_bundle_bytes":      func(s *SweepsConfig) { s.MaxBundleBytes = 0 },
		"server.sweeps.max_object_bytes":      func(s *SweepsConfig) { s.MaxObjectBytes = 0 },
		"server.sweeps.min_free_bytes":        func(s *SweepsConfig) { s.MinFreeBytes = -1 },
		"server.sweeps.max_commits":           func(s *SweepsConfig) { s.MaxCommits = 0 },
		"server.sweeps.max_commit_diff_bytes": func(s *SweepsConfig) { s.MaxCommitDiffBytes = 0 },
		"server.sweeps.max_findings":          func(s *SweepsConfig) { s.MaxFindings = 0 },
		"server.sweeps.max_prompt_tokens":     func(s *SweepsConfig) { s.MaxPromptTokens = 0 },
		"server.sweeps.detect_timeout":        func(s *SweepsConfig) { s.DetectTimeout = 0 },
		"server.sweeps.llm_outage_max":        func(s *SweepsConfig) { s.LLMOutageMax = 0 },
		"server.sweeps.upload_timeout":        func(s *SweepsConfig) { s.UploadTimeout = 0 },
		"server.sweeps.max_runtime":           func(s *SweepsConfig) { s.MaxRuntime = 0 },
		"server.sweeps.result_grace":          func(s *SweepsConfig) { s.ResultGrace = 0 },
		"server.sweeps.result_ttl":            func(s *SweepsConfig) { s.ResultTTL = 0 },
	} {
		cfg := *base
		cfg.Server.Sweeps.Enabled = true
		mut(&cfg.Server.Sweeps)
		if err := validateConfig(&cfg); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: err = %v", name, err)
		}
		cfg.Server.Sweeps.Enabled = false
		if err := validateConfig(&cfg); err != nil && strings.Contains(err.Error(), "server.sweeps") {
			t.Errorf("%s with sweeps off: %v", name, err)
		}
	}
}

func TestValidateAuthKeyNotInFile_AllowsSweeps(t *testing.T) {
	if err := ValidateAuthKeyNotInFile("testdata/sweeps.yaml"); err != nil {
		t.Fatalf("sweeps flag refused: %v", err)
	}
	err := ValidateAuthKeyNotInFile("testdata/client-unknown-key.yaml")
	if err == nil || !strings.Contains(err.Error(), "sweeps") {
		t.Fatalf("refusal should list sweeps among allowed keys, got %v", err)
	}
}
