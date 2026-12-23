package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// captureClientStdout captures everything written to os.Stdout during f().
func captureClientStdout(t *testing.T, f func()) string {
	t.Helper()

	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe(): %v", err)
	}
	os.Stdout = w

	done := make(chan string, 1)
	go func() {
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, r)
		done <- buf.String()
	}()

	f()

	_ = w.Close()
	os.Stdout = old
	return <-done
}

func TestPrintVersion(t *testing.T) {
	out := captureClientStdout(t, printVersion)
	if out == "" {
		t.Fatal("printVersion produced no output")
	}
	// Must include the version value.
	if !clientContains(out, Version) {
		t.Errorf("printVersion output %q does not contain version %q", out, Version)
	}
	if !clientContains(out, filepath.Base(os.Args[0])+" "+Version+" ("+shortCommitID()+")") {
		t.Errorf("printVersion output %q lacks the required version and commit line", out)
	}
}

func TestBuildDateFromEpoch(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  string
	}{
		{name: "valid epoch", value: "1", want: "1970-01-01T00:00:01Z"},
		{name: "invalid epoch", value: "invalid", want: "unknown"},
		{name: "zero epoch", value: "0", want: "unknown"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := buildDateFromEpoch(tt.value); got != tt.want {
				t.Errorf("buildDateFromEpoch(%q) = %q, want %q", tt.value, got, tt.want)
			}
		})
	}
}

func TestPrintHelp(t *testing.T) {
	out := captureClientStdout(t, printHelp)
	if out == "" {
		t.Fatal("printHelp produced no output")
	}
	for _, kw := range []string{"--help", "--version", "--server", "--config", "--shell --help", "Supported languages: ar, de, en, es, fr, it, ja, zh", "Shells: completions for bash, zsh, fish, powershell, pwsh", "Run '", "Exit Codes", "69  server unreachable", "74  I/O error", "75  temporary failure, retry", "78  configuration cannot be used"} {
		if !clientContains(out, kw) {
			t.Errorf("printHelp output missing keyword %q", kw)
		}
	}
	if strings.LastIndex(out, "Run '") > strings.Index(out, "Exit Codes") || !strings.HasSuffix(strings.TrimSpace(out), "78  configuration cannot be used") {
		t.Fatalf("client Exit Codes block is not the final help content: %q", out)
	}
}

func TestRunCLIShellHelpExitsBeforeClientConfiguration(t *testing.T) {
	code := -1
	out := captureClientStdout(t, func() { code = runCLI([]string{"--shell", "--help"}) })
	if code != 0 {
		t.Fatalf("runCLI(--shell --help) = %d, want 0", code)
	}
	if !strings.Contains(out, "Shell integration commands:") || strings.Contains(out, "Exit Codes") {
		t.Fatalf("shell help output does not match its immediate-exit contract: %q", out)
	}
}

func TestClientProfileRejectsInactiveOrganizationContext(t *testing.T) {
	c := &client{user: "+example"}
	var coded *cliExitError
	if err := c.cmdProfile(nil); !errors.As(err, &coded) || coded.code != 2 {
		t.Fatalf("organization context error = %v, want usage exit code 2", err)
	}
}

func TestResolveToken_FlagValue(t *testing.T) {
	tok := resolveToken("mytoken", "")
	if tok != "mytoken" {
		t.Errorf("resolveToken flagToken=%q returned %q, want %q", "mytoken", tok, "mytoken")
	}
}

func TestResolveToken_EnvVar(t *testing.T) {
	old := os.Getenv("CASSOCIAL_TOKEN")
	if err := os.Setenv("CASSOCIAL_TOKEN", "envtoken"); err != nil {
		t.Fatalf("os.Setenv: %v", err)
	}
	t.Cleanup(func() {
		if old != "" {
			if err := os.Setenv("CASSOCIAL_TOKEN", old); err != nil {
				t.Errorf("restore CASSOCIAL_TOKEN: %v", err)
			}
		} else {
			if err := os.Unsetenv("CASSOCIAL_TOKEN"); err != nil {
				t.Errorf("clear CASSOCIAL_TOKEN: %v", err)
			}
		}
	})

	tok := resolveToken("", "")
	if tok != "envtoken" {
		t.Errorf("resolveToken from env returned %q, want %q", tok, "envtoken")
	}
}

func TestResolveToken_FlagTakesPrecedence(t *testing.T) {
	old := os.Getenv("CASSOCIAL_TOKEN")
	if err := os.Setenv("CASSOCIAL_TOKEN", "envtoken"); err != nil {
		t.Fatalf("os.Setenv: %v", err)
	}
	t.Cleanup(func() {
		if old != "" {
			if err := os.Setenv("CASSOCIAL_TOKEN", old); err != nil {
				t.Errorf("restore CASSOCIAL_TOKEN: %v", err)
			}
		} else {
			if err := os.Unsetenv("CASSOCIAL_TOKEN"); err != nil {
				t.Errorf("clear CASSOCIAL_TOKEN: %v", err)
			}
		}
	})

	tok := resolveToken("flagtoken", "")
	if tok != "flagtoken" {
		t.Errorf("resolveToken: flag should take precedence over env; got %q", tok)
	}
}

func TestResolveToken_FileValue(t *testing.T) {
	f, err := os.CreateTemp("", "cassocial-token-*")
	if err != nil {
		t.Fatalf("os.CreateTemp: %v", err)
	}
	defer func() { _ = os.Remove(f.Name()) }()

	if _, err := f.WriteString("filetoken\n"); err != nil {
		t.Fatalf("write token: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close token file: %v", err)
	}

	tok := resolveToken("", f.Name())
	if tok != "filetoken" {
		t.Errorf("resolveToken from file returned %q, want %q", tok, "filetoken")
	}
}

func TestClientRun_UnknownCommand(t *testing.T) {
	c := &client{
		server: "http://localhost",
		http:   &http.Client{},
	}

	err := c.run("unknowncmd", nil)
	if err == nil {
		t.Fatal("run with unknown command should return an error")
	}
}

func TestClientRun_VersionIsNotACommand(t *testing.T) {
	c := &client{
		server: "http://localhost",
		http:   &http.Client{},
	}

	var coded *cliExitError
	if err := c.run("version", nil); !errors.As(err, &coded) || coded.code != 2 {
		t.Fatalf("run('version') = %v, want usage error 2", err)
	}
}

func TestClientRun_HealthCommand(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/server/healthz" {
			t.Errorf("health request path = %q", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"healthy"}`))
	}))
	defer server.Close()
	client := &client{server: server.URL, apiVersion: "v1", http: server.Client()}
	output := captureClientStdout(t, func() {
		if err := client.run("health", nil); err != nil {
			t.Fatalf("run health: %v", err)
		}
	})
	if !clientContains(output, "status") || !clientContains(output, "healthy") {
		t.Fatalf("health output = %q", output)
	}
}

func TestClientRun_ProfileMissingSlug(t *testing.T) {
	c := &client{
		server: "http://localhost",
		http:   &http.Client{},
	}

	err := c.run("profile", []string{})
	if err == nil {
		t.Fatal("run('profile') with no slug should return an error")
	}
}

func TestClientRun_LinksNoProfile(t *testing.T) {
	c := &client{
		server: "http://localhost",
		http:   &http.Client{},
	}

	err := c.run("links", []string{})
	if err == nil {
		t.Fatal("run('links') with no profile ID should return an error")
	}
}

func TestClientRun_ShortlinkNoSubcmd(t *testing.T) {
	c := &client{
		server: "http://localhost",
		http:   &http.Client{},
	}

	err := c.run("shortlink", []string{})
	if err == nil {
		t.Fatal("run('shortlink') with no subcommand should return an error")
	}
}

func TestClientRun_ShortlinkUnknown(t *testing.T) {
	c := &client{
		server: "http://localhost",
		http:   &http.Client{},
	}

	err := c.run("shortlink", []string{"badcmd"})
	if err == nil {
		t.Fatal("run('shortlink', 'badcmd') should return an error")
	}
}

func TestClientRun_ShortlinkCreateMissingURL(t *testing.T) {
	c := &client{
		server: "http://localhost",
		http:   &http.Client{},
	}

	err := c.run("shortlink", []string{"create"})
	if err == nil {
		t.Fatal("shortlink create with no --url should return an error")
	}
}

func TestClientRun_ShortlinkDeleteMissingCode(t *testing.T) {
	c := &client{
		server: "http://localhost",
		http:   &http.Client{},
	}

	err := c.run("shortlink", []string{"delete"})
	if err == nil {
		t.Fatal("shortlink delete with no --code should return an error")
	}
}

func TestClientGet_ServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "server error", http.StatusInternalServerError)
	}))
	defer srv.Close()

	c := &client{
		server: srv.URL,
		http:   &http.Client{},
	}

	_, err := c.get("/some/path")
	if err == nil {
		t.Fatal("get() against a 500 server should return an error")
	}
}

func TestClientGet_Success(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/autodiscover" {
			_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"cassocial"}}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	c := &client{
		server: srv.URL,
		http:   &http.Client{},
		token:  "testtoken",
	}

	body, err := c.get("/test")
	if err != nil {
		t.Fatalf("get() returned error: %v", err)
	}
	if string(body) != `{"ok":true}` {
		t.Errorf("get() returned %q, want %q", string(body), `{"ok":true}`)
	}
}

func TestClientPost_Success(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Type") != "application/json" {
			http.Error(w, "bad content type", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"created":true}`))
	}))
	defer srv.Close()

	c := &client{
		server: srv.URL,
		http:   &http.Client{},
	}

	body, err := c.post("/test", map[string]string{"key": "val"})
	if err != nil {
		t.Fatalf("post() returned error: %v", err)
	}
	if !clientContains(string(body), "created") {
		t.Errorf("post() returned %q, expected to contain 'created'", string(body))
	}
}

func TestClientDelete_Success(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete {
			http.Error(w, "wrong method", http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"deleted":true}`))
	}))
	defer srv.Close()

	c := &client{
		server: srv.URL,
		http:   &http.Client{},
	}

	body, err := c.delete("/test")
	if err != nil {
		t.Fatalf("delete() returned error: %v", err)
	}
	if !clientContains(string(body), "deleted") {
		t.Errorf("delete() returned %q, expected to contain 'deleted'", string(body))
	}
}

// ---------------------------------------------------------------------------
// resolveToken — token file path and default file path branches
// ---------------------------------------------------------------------------

func TestResolveToken_TokenFileMissing(t *testing.T) {
	// File doesn't exist — should fall through to env/default logic.
	_ = os.Unsetenv("CASSOCIAL_TOKEN")
	tok := resolveToken("", "/nonexistent/path/token-file")
	// No env var set and file missing — empty string expected.
	if tok != "" {
		t.Errorf("resolveToken with missing file = %q, want empty", tok)
	}
}

func TestResolveToken_DefaultFileLoosePermissions(t *testing.T) {
	// Create a fake HOME with a token file that has loose permissions (world-readable).
	// resolveToken should emit a warning but return "" because it skips loose-perms files.
	tmpHome := t.TempDir()
	tokenDir := tmpHome + "/.config/casapps/cassocial"
	if err := os.MkdirAll(tokenDir, 0755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	tokenPath := tokenDir + "/token"
	if err := os.WriteFile(tokenPath, []byte("loosetoken\n"), 0644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	// Override HOME so resolveToken finds our fake token file.
	t.Setenv("HOME", tmpHome)
	_ = os.Unsetenv("CASSOCIAL_TOKEN")

	// The function should warn and NOT return the token.
	tok := resolveToken("", "")
	if tok != "" {
		t.Errorf("resolveToken with loose-perms token file returned %q, want empty", tok)
	}
}

func TestResolveToken_DefaultFileStrictPermissions(t *testing.T) {
	// Create a fake HOME with a token file that has strict permissions (0600).
	// resolveToken should read and return the token.
	tmpHome := t.TempDir()
	tokenDir := tmpHome + "/.config/casapps/cassocial"
	if err := os.MkdirAll(tokenDir, 0755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	tokenPath := tokenDir + "/token"
	if err := os.WriteFile(tokenPath, []byte("stricttoken\n"), 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	t.Setenv("HOME", tmpHome)
	_ = os.Unsetenv("CASSOCIAL_TOKEN")

	tok := resolveToken("", "")
	if tok != "stricttoken" {
		t.Errorf("resolveToken with strict-perms token file = %q, want stricttoken", tok)
	}
}

func TestResolveTokenForCLI_ExplicitFileLoosePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix mode bits do not represent Windows ACLs")
	}
	tokenFile := t.TempDir() + "/token"
	if err := os.WriteFile(tokenFile, []byte("token\n"), 0644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	t.Setenv("CASSOCIAL_TOKEN", "")
	got, err := resolveTokenForCLI("", tokenFile)
	if err == nil || got != "" {
		t.Fatalf("resolveTokenForCLI() = %q, %v; want empty token and a permissions error", got, err)
	}
}

func TestLoadClientConfig_ProtectedFile(t *testing.T) {
	configPath := t.TempDir() + "/cli.yml"
	configData := []byte("server:\n  primary: https://cassocial.invalid\nauth:\n  token: usr_token\n")
	if err := os.WriteFile(configPath, configData, 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	cfg, err := loadClientConfig(configPath)
	if err != nil {
		t.Fatalf("loadClientConfig: %v", err)
	}
	if cfg.Server.Primary != "https://cassocial.invalid" || cfg.Auth.Token != "usr_token" {
		t.Fatalf("loaded config = %#v, want server and token values", cfg)
	}
}

func TestLoadClientConfig_RejectsLoosePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix mode bits do not represent Windows ACLs")
	}
	configPath := t.TempDir() + "/cli.yml"
	if err := os.WriteFile(configPath, []byte("auth:\n  token: usr_token\n"), 0644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := loadClientConfig(configPath); err == nil {
		t.Fatal("loadClientConfig accepted a config file readable by other users")
	}
}

func TestSaveClientServerConfig_NewFileUsesDocumentedDefaults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config", "cli.yml")
	if err := saveClientServerConfig(path, "https://cassocial.invalid", nil); err != nil {
		t.Fatalf("saveClientServerConfig: %v", err)
	}
	cfg, err := loadClientConfig(path)
	if err != nil {
		t.Fatalf("loadClientConfig: %v", err)
	}
	if cfg.Server.Primary != "https://cassocial.invalid" || cfg.Server.APIVersion != "v1" {
		t.Fatalf("server config = %#v, want primary and v1 defaults", cfg.Server)
	}
	if cfg.Server.Cluster == nil || len(cfg.Server.Cluster) != 0 {
		t.Fatalf("server cluster = %#v, want an explicitly empty list", cfg.Server.Cluster)
	}
	if cfg.Server.Retry == nil || *cfg.Server.Retry != 3 || cfg.Server.RetryDelay != "1s" {
		t.Fatalf("server retry config = %v/%q, want 3 attempts and 1s delay", cfg.Server.Retry, cfg.Server.RetryDelay)
	}
	if cfg.Output.Format != "table" || cfg.Output.Color != "auto" {
		t.Fatalf("output config = %#v, want table and auto defaults", cfg.Output)
	}
	if cfg.Display.Mode != "auto" || cfg.TUI.Enabled == nil || !*cfg.TUI.Enabled || cfg.TUI.Theme != "dark" {
		t.Fatalf("display/TUI config = %#v/%#v, want auto mode and enabled dark TUI", cfg.Display, cfg.TUI)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("Stat config: %v", err)
		}
		if info.Mode().Perm() != 0600 {
			t.Fatalf("config permissions = %04o, want 0600", info.Mode().Perm())
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile config: %v", err)
	}
	var values map[string]interface{}
	if err := yaml.Unmarshal(data, &values); err != nil {
		t.Fatalf("unmarshal saved defaults: %v", err)
	}
	for _, section := range []string{"auth", "logging", "cache", "defaults"} {
		if _, ok := values[section]; !ok {
			t.Errorf("saved config lacks %q defaults", section)
		}
	}
}

func TestSaveClientTokenConfig_PreservesExistingTokenAndSavesMissingToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cli.yml")
	if err := saveClientTokenConfig(path, "usr_new-token", "https://cassocial.invalid", nil); err != nil {
		t.Fatalf("saveClientTokenConfig on new config: %v", err)
	}
	cfg, err := loadClientConfig(path)
	if err != nil {
		t.Fatalf("load config after saving token: %v", err)
	}
	if cfg.Auth.Token != "usr_new-token" || cfg.Server.Primary != "https://cassocial.invalid" {
		t.Fatalf("saved auth/server = %#v/%#v", cfg.Auth, cfg.Server)
	}
	if err := saveClientTokenConfig(path, "usr_replacement", "", nil); err != nil {
		t.Fatalf("saveClientTokenConfig with existing token: %v", err)
	}
	cfg, err = loadClientConfig(path)
	if err != nil {
		t.Fatalf("reload config after existing-token save: %v", err)
	}
	if cfg.Auth.Token != "usr_new-token" {
		t.Fatalf("existing token was overwritten: %q", cfg.Auth.Token)
	}
}

func TestResolveClientRequestTimeout(t *testing.T) {
	for _, test := range []struct {
		environment string
		configured  string
		want        time.Duration
	}{
		{configured: "45s", want: 45 * time.Second},
		{environment: "60", configured: "45s", want: time.Minute},
		{want: 30 * time.Second},
	} {
		got, err := resolveClientRequestTimeout(test.environment, test.configured)
		if err != nil || got != test.want {
			t.Errorf("resolveClientRequestTimeout(%q, %q) = %v, %v; want %v", test.environment, test.configured, got, err, test.want)
		}
	}
	for _, value := range []string{"0", "-1", "not-a-duration"} {
		if _, err := resolveClientRequestTimeout(value, ""); err == nil {
			t.Errorf("resolveClientRequestTimeout(%q) accepted invalid timeout", value)
		}
	}
}

// ---------------------------------------------------------------------------
// cmdProfile — httptest server branches
// ---------------------------------------------------------------------------

func TestCmdProfile_WithSlugFlag(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/profiles/alice" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"slug":"alice"}`))
	}))
	defer srv.Close()

	c := &client{server: srv.URL, http: &http.Client{}}
	out := captureClientStdout(t, func() {
		if err := c.cmdProfile([]string{"--slug", "alice"}); err != nil {
			t.Errorf("cmdProfile(--slug alice) returned error: %v", err)
		}
	})
	if !clientContains(out, "alice") {
		t.Errorf("cmdProfile output %q does not contain 'alice'", out)
	}
}

func TestCmdProfile_WithPositionalArg(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"slug":"bob"}`))
	}))
	defer srv.Close()

	c := &client{server: srv.URL, http: &http.Client{}}
	out := captureClientStdout(t, func() {
		if err := c.cmdProfile([]string{"bob"}); err != nil {
			t.Errorf("cmdProfile(bob) returned error: %v", err)
		}
	})
	if !clientContains(out, "bob") {
		t.Errorf("cmdProfile output %q does not contain 'bob'", out)
	}
}

func TestCmdProfile_FromUserContext(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"slug":"carol"}`))
	}))
	defer srv.Close()

	c := &client{server: srv.URL, http: &http.Client{}, user: "@carol"}
	out := captureClientStdout(t, func() {
		if err := c.cmdProfile([]string{}); err != nil {
			t.Errorf("cmdProfile() from user context returned error: %v", err)
		}
	})
	if !clientContains(out, "carol") {
		t.Errorf("cmdProfile output %q does not contain 'carol'", out)
	}
}

func TestCmdProfile_ServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "not found", http.StatusNotFound)
	}))
	defer srv.Close()

	c := &client{server: srv.URL, http: &http.Client{}}
	err := c.cmdProfile([]string{"missing-slug"})
	if err == nil {
		t.Fatal("cmdProfile with server 404 should return an error")
	}
}

// ---------------------------------------------------------------------------
// cmdLinks — httptest server branches
// ---------------------------------------------------------------------------

func TestCmdLinks_WithProfileFlag(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/users/profiles/42/links" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`[{"url":"https://links.invalid"}]`))
	}))
	defer srv.Close()

	c := &client{server: srv.URL, http: &http.Client{}}
	out := captureClientStdout(t, func() {
		if err := c.cmdLinks([]string{"--profile", "42"}); err != nil {
			t.Errorf("cmdLinks(--profile 42) returned error: %v", err)
		}
	})
	if !clientContains(out, "links.invalid") {
		t.Errorf("cmdLinks output %q does not contain 'links.invalid'", out)
	}
}

func TestCmdLinks_WithPositionalArg(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`[{"url":"https://profile.invalid"}]`))
	}))
	defer srv.Close()

	c := &client{server: srv.URL, http: &http.Client{}}
	out := captureClientStdout(t, func() {
		if err := c.cmdLinks([]string{"99"}); err != nil {
			t.Errorf("cmdLinks(99) returned error: %v", err)
		}
	})
	if !clientContains(out, "profile.invalid") {
		t.Errorf("cmdLinks output %q does not contain 'profile.invalid'", out)
	}
}

func TestCmdLinks_ServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "internal error", http.StatusInternalServerError)
	}))
	defer srv.Close()

	c := &client{server: srv.URL, http: &http.Client{}}
	err := c.cmdLinks([]string{"some-id"})
	if err == nil {
		t.Fatal("cmdLinks with server 500 should return an error")
	}
}

// ---------------------------------------------------------------------------
// cmdShortlink — httptest server branches for list, create, delete
// ---------------------------------------------------------------------------

func TestCmdShortlink_List(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/users/shortlinks" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`[{"code":"abc"}]`))
	}))
	defer srv.Close()

	c := &client{server: srv.URL, http: &http.Client{}}
	out := captureClientStdout(t, func() {
		if err := c.cmdShortlink([]string{"list"}); err != nil {
			t.Errorf("cmdShortlink(list) returned error: %v", err)
		}
	})
	if !clientContains(out, "abc") {
		t.Errorf("cmdShortlink list output %q does not contain 'abc'", out)
	}
}

func TestCmdShortlink_Create_WithURLFlag(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/users/shortlinks" {
			http.Error(w, "wrong method", http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"code":"xyz"}`))
	}))
	defer srv.Close()

	c := &client{server: srv.URL, http: &http.Client{}}
	out := captureClientStdout(t, func() {
		if err := c.cmdShortlink([]string{"create", "--url", "https://cassocial.invalid", "--profile", "profile-id"}); err != nil {
			t.Errorf("cmdShortlink(create --url) returned error: %v", err)
		}
	})
	if !clientContains(out, "xyz") {
		t.Errorf("cmdShortlink create output %q does not contain 'xyz'", out)
	}
}

func TestCmdShortlink_Create_WithPositionalURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"code":"pos"}`))
	}))
	defer srv.Close()

	c := &client{server: srv.URL, http: &http.Client{}}
	out := captureClientStdout(t, func() {
		if err := c.cmdShortlink([]string{"create", "--profile", "profile-id", "https://positional.invalid"}); err != nil {
			t.Errorf("cmdShortlink(create positional) returned error: %v", err)
		}
	})
	if !clientContains(out, "pos") {
		t.Errorf("cmdShortlink create positional output %q does not contain 'pos'", out)
	}
}

func TestCmdShortlink_Create_WithCustomCode(t *testing.T) {
	var gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 512)
		n, _ := r.Body.Read(buf)
		gotBody = string(buf[:n])
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"code":"mycode"}`))
	}))
	defer srv.Close()

	c := &client{server: srv.URL, http: &http.Client{}}
	if err := c.cmdShortlink([]string{"create", "--url", "https://cassocial.invalid", "--code", "mycode", "--profile", "profile-id"}); err != nil {
		t.Errorf("cmdShortlink(create --code) returned error: %v", err)
	}
	if !clientContains(gotBody, "mycode") || !clientContains(gotBody, "profile-id") {
		t.Errorf("create request body %q does not contain custom_code", gotBody)
	}
}

func TestCmdShortlink_Delete_WithCodeFlag(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete {
			http.Error(w, "wrong method", http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"deleted":true}`))
	}))
	defer srv.Close()

	c := &client{server: srv.URL, http: &http.Client{}}
	out := captureClientStdout(t, func() {
		if err := c.cmdShortlink([]string{"delete", "--code", "abc"}); err != nil {
			t.Errorf("cmdShortlink(delete --code) returned error: %v", err)
		}
	})
	if !clientContains(out, "deleted") {
		t.Errorf("cmdShortlink delete output %q does not contain 'deleted'", out)
	}
}

func TestCmdShortlink_Delete_WithPositionalCode(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"deleted":true}`))
	}))
	defer srv.Close()

	c := &client{server: srv.URL, http: &http.Client{}}
	out := captureClientStdout(t, func() {
		if err := c.cmdShortlink([]string{"delete", "xyz"}); err != nil {
			t.Errorf("cmdShortlink(delete positional) returned error: %v", err)
		}
	})
	if !clientContains(out, "deleted") {
		t.Errorf("cmdShortlink delete positional output %q does not contain 'deleted'", out)
	}
}

func TestCmdShortlink_List_ServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "gone", http.StatusGone)
	}))
	defer srv.Close()

	c := &client{server: srv.URL, http: &http.Client{}}
	err := c.cmdShortlink([]string{"list"})
	if err == nil {
		t.Fatal("cmdShortlink list with server error should return an error")
	}
}

func TestCmdShortlink_Create_ServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "bad request", http.StatusBadRequest)
	}))
	defer srv.Close()

	c := &client{server: srv.URL, http: &http.Client{}}
	err := c.cmdShortlink([]string{"create", "--profile", "profile-id", "--url", "https://links.invalid"})
	if err == nil {
		t.Fatal("cmdShortlink create with server error should return an error")
	}
}

func TestCmdShortlink_Delete_ServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "not found", http.StatusNotFound)
	}))
	defer srv.Close()

	c := &client{server: srv.URL, http: &http.Client{}}
	err := c.cmdShortlink([]string{"delete", "--code", "xyz"})
	if err == nil {
		t.Fatal("cmdShortlink delete with server error should return an error")
	}
}

// ---------------------------------------------------------------------------
// do — 4xx non-401 error body included in message
// ---------------------------------------------------------------------------

func TestClientDo_400_ErrorBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "bad request detail", http.StatusBadRequest)
	}))
	defer srv.Close()

	c := &client{server: srv.URL, http: &http.Client{}}
	_, err := c.get("/test")
	if err == nil {
		t.Fatal("do() with 400 should return an error")
	}
	if !clientContains(err.Error(), "400") {
		t.Errorf("error message %q does not contain status code 400", err.Error())
	}
}

func TestClientPost_InvalidServer(t *testing.T) {
	// Unreachable URL — http.Client.Do should fail.
	c := &client{server: "http://127.0.0.1:1", http: &http.Client{}}
	_, err := c.post("/test", map[string]string{"k": "v"})
	if err == nil {
		t.Fatal("post() to unreachable server should return an error")
	}
}

func TestClientDelete_InvalidServer(t *testing.T) {
	c := &client{server: "http://127.0.0.1:1", http: &http.Client{}}
	_, err := c.delete("/test")
	if err == nil {
		t.Fatal("delete() to unreachable server should return an error")
	}
}

// ---------------------------------------------------------------------------
// get / post / delete — http.NewRequest error path (invalid URL)
// ---------------------------------------------------------------------------

func TestClientGet_InvalidURL(t *testing.T) {
	c := &client{
		server: "http://\x00invalid",
		http:   &http.Client{},
	}
	_, err := c.get("/path")
	if err == nil {
		t.Fatal("get() with invalid server URL should return an error")
	}
}

func TestClientPost_InvalidURL(t *testing.T) {
	c := &client{
		server: "http://\x00invalid",
		http:   &http.Client{},
	}
	_, err := c.post("/path", map[string]string{"k": "v"})
	if err == nil {
		t.Fatal("post() with invalid server URL should return an error")
	}
}

func TestClientPost_MarshalError(t *testing.T) {
	c := &client{server: "http://localhost", http: &http.Client{}}
	// Channels cannot be marshalled to JSON — json.Marshal will return an error.
	_, err := c.post("/path", make(chan int))
	if err == nil {
		t.Fatal("post() with un-marshallable body should return an error")
	}
}

func TestClientDelete_InvalidURL(t *testing.T) {
	c := &client{
		server: "http://\x00invalid",
		http:   &http.Client{},
	}
	_, err := c.delete("/path")
	if err == nil {
		t.Fatal("delete() with invalid server URL should return an error")
	}
}

// ---------------------------------------------------------------------------
// do — no token branch (Authorization header not set)
// ---------------------------------------------------------------------------

func TestClientDo_NoToken(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	c := &client{server: srv.URL, http: &http.Client{}, token: ""}
	_, err := c.get("/test")
	if err != nil {
		t.Fatalf("get() with no token: %v", err)
	}
	if gotAuth != "" {
		t.Errorf("Authorization header should be empty when token is empty, got %q", gotAuth)
	}
}

// ---------------------------------------------------------------------------
// cmdProfile — fs.Parse error (unknown flag)
// ---------------------------------------------------------------------------

func TestCmdProfile_ParseError(t *testing.T) {
	c := &client{server: "http://localhost", http: &http.Client{}}
	err := c.cmdProfile([]string{"--unknown-flag-xyz"})
	if err == nil {
		t.Fatal("cmdProfile with unknown flag should return an error")
	}
}

// ---------------------------------------------------------------------------
// cmdLinks — fs.Parse error (unknown flag)
// ---------------------------------------------------------------------------

func TestCmdLinks_ParseError(t *testing.T) {
	c := &client{server: "http://localhost", http: &http.Client{}}
	err := c.cmdLinks([]string{"--unknown-flag-xyz"})
	if err == nil {
		t.Fatal("cmdLinks with unknown flag should return an error")
	}
}

// ---------------------------------------------------------------------------
// cmdShortlink create — fs.Parse error (unknown flag)
// ---------------------------------------------------------------------------

func TestCmdShortlink_Create_ParseError(t *testing.T) {
	c := &client{server: "http://localhost", http: &http.Client{}}
	err := c.cmdShortlink([]string{"create", "--unknown-flag-xyz"})
	if err == nil {
		t.Fatal("cmdShortlink create with unknown flag should return an error")
	}
}

// ---------------------------------------------------------------------------
// cmdShortlink delete — fs.Parse error (unknown flag)
// ---------------------------------------------------------------------------

func TestCmdShortlink_Delete_ParseError(t *testing.T) {
	c := &client{server: "http://localhost", http: &http.Client{}}
	err := c.cmdShortlink([]string{"delete", "--unknown-flag-xyz"})
	if err == nil {
		t.Fatal("cmdShortlink delete with unknown flag should return an error")
	}
}

// ---------------------------------------------------------------------------
// runCLI — tests for the top-level flag-parsing entry point
// ---------------------------------------------------------------------------

func TestRunCLI_NoArgs_HeadlessError(t *testing.T) {
	if code := runCLI([]string{}); code != 78 {
		t.Errorf("runCLI() without an interactive terminal returned code %d, want 78", code)
	}
}

func TestNoCommandUsesTUI(t *testing.T) {
	disabled := false
	tests := []struct {
		name      string
		mode      string
		enabled   *bool
		stdinTTY  bool
		stdoutTTY bool
		wantTUI   bool
		wantErr   bool
	}{
		{name: "auto with terminal", mode: "auto", stdinTTY: true, stdoutTTY: true, wantTUI: true},
		{name: "default with terminal", stdinTTY: true, stdoutTTY: true, wantTUI: true},
		{name: "disabled means command only", mode: "auto", enabled: &disabled},
		{name: "headless requires command", mode: "auto", wantErr: true},
		{name: "forced TUI requires terminal", mode: "tui", wantErr: true},
		{name: "forced GUI reports unavailable", mode: "gui", stdinTTY: true, stdoutTTY: true, wantErr: true},
		{name: "unknown mode rejected", mode: "window", wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := noCommandUsesTUI(test.mode, test.enabled, test.stdinTTY, test.stdoutTTY)
			if (err != nil) != test.wantErr {
				t.Fatalf("noCommandUsesTUI() error = %v, wantErr %t", err, test.wantErr)
			}
			if got != test.wantTUI {
				t.Errorf("noCommandUsesTUI() = %t, want %t", got, test.wantTUI)
			}
		})
	}
}

func TestResolveClientOutputColorPriority(t *testing.T) {
	configured := true
	for _, test := range []struct {
		name        string
		environment string
		envSet      bool
		configured  interface{}
		want        *bool
		wantErr     bool
	}{
		{name: "environment yes wins", environment: "yes", envSet: true, configured: false, want: boolPointer(true)},
		{name: "environment auto ignores config", environment: "auto", envSet: true, configured: configured},
		{name: "config used when env absent", configured: false, want: boolPointer(false)},
		{name: "invalid environment rejected", environment: "sometimes", envSet: true, configured: false, wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := resolveClientOutputColor(test.environment, test.envSet, test.configured)
			if (err != nil) != test.wantErr {
				t.Fatalf("resolveClientOutputColor() error = %v, wantErr %t", err, test.wantErr)
			}
			if !test.wantErr && !sameBoolPointer(got, test.want) {
				t.Errorf("resolveClientOutputColor() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestResolveClientDebugPriority(t *testing.T) {
	for _, test := range []struct {
		name        string
		flag        bool
		environment string
		configured  bool
		want        bool
		wantErr     bool
	}{
		{name: "flag wins", flag: true, environment: "no", configured: false, want: true},
		{name: "environment wins", environment: "yes", configured: false, want: true},
		{name: "config fallback", configured: true, want: true},
		{name: "invalid environment rejected", environment: "sometimes", configured: false, wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := resolveClientDebug(test.flag, test.environment, test.configured)
			if (err != nil) != test.wantErr {
				t.Fatalf("resolveClientDebug() error = %v, wantErr %t", err, test.wantErr)
			}
			if !test.wantErr && got != test.want {
				t.Errorf("resolveClientDebug() = %t, want %t", got, test.want)
			}
		})
	}
}

func sameBoolPointer(left, right *bool) bool {
	return left == nil && right == nil || left != nil && right != nil && *left == *right
}

func TestBuildServerCandidatesUsesSpecifiedPriority(t *testing.T) {
	got := buildServerCandidates("flag", "environment", "domain", "config", []string{"cluster-a", "cluster-b"}, "official")
	want := []string{"--server", "CASSOCIAL_SERVER_PRIMARY", "DOMAIN/PORT", "server.primary", "server.cluster", "server.cluster", "OfficialSite"}
	if len(got) != len(want) {
		t.Fatalf("candidate count = %d, want %d", len(got), len(want))
	}
	for index, source := range want {
		if got[index].source != source {
			t.Errorf("candidate %d source = %q, want %q", index, got[index].source, source)
		}
	}
}

func TestResolveServerCandidateChecksDiscoveryAndFallsBack(t *testing.T) {
	wrong := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"other-app"}}`))
	}))
	defer wrong.Close()
	correct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/autodiscover" {
			t.Errorf("discovery path = %q", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"cassocial"}}`))
	}))
	defer correct.Close()
	candidates := []serverCandidate{
		{url: wrong.URL, source: "server.primary"},
		{url: correct.URL, source: "server.cluster"},
	}
	got, tried, err := resolveServerCandidate(candidates, correct.Client())
	if err != nil || got != correct.URL || len(tried) != 2 {
		t.Fatalf("resolveServerCandidate() = %q, %v, tried=%v", got, err, tried)
	}
}

func TestResolveServerCandidateRejectsExplicitWrongServer(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"other-app"}}`))
	}))
	defer other.Close()
	_, _, err := resolveServerCandidate([]serverCandidate{{url: other.URL, source: "--server", explicit: true}}, other.Client())
	if err == nil || !strings.Contains(err.Error(), "--server") {
		t.Fatalf("explicit wrong server error = %v", err)
	}
}

func TestResolveDomainServerURL(t *testing.T) {
	for _, test := range []struct {
		domain string
		port   string
		want   string
		bad    bool
	}{
		{"social.example", "", "https://social.example", false},
		{"social.example", "80", "http://social.example:80", false},
		{"https://social.example", "8443", "https://social.example:8443", false},
		{"2001:db8::1", "", "", true},
		{"https://social.example/path", "", "https://social.example", false},
		{"https://Social.example/path,other.example", "", "https://social.example", false},
		{"ftp://social.example", "", "", true},
		{"social.example", "bad", "", true},
	} {
		got, err := resolveDomainServerURL(test.domain, test.port)
		if (err != nil) != test.bad || !test.bad && got != test.want {
			t.Errorf("resolveDomainServerURL(%q, %q) = %q, %v; want %q, error=%t", test.domain, test.port, got, err, test.want, test.bad)
		}
	}
}

func TestClientTUITitleUsesExecutableAndServer(t *testing.T) {
	actualName := filepath.Base(os.Args[0])
	title := clientTUITitle(&client{server: "https://social.example", user: "target-user"})
	if !strings.Contains(title, actualName+" · "+Version) || !strings.Contains(title, "Server: https://social.example") {
		t.Fatalf("TUI title = %q, want executable, version, and server", title)
	}
	if strings.Contains(title, "target-user") {
		t.Fatal("TUI title included the --user target")
	}
}

func TestClientTUITitleLocalizesServerLabel(t *testing.T) {
	title := clientTUITitle(&client{server: "https://social.example", lang: "fr_FR.UTF-8"})
	if !strings.Contains(title, "Serveur: https://social.example") {
		t.Fatalf("localized TUI title = %q", title)
	}
}

func TestResolveClientColorFlag(t *testing.T) {
	for _, test := range []struct {
		value string
		want  *bool
		bad   bool
	}{
		{value: "auto"},
		{value: "on", want: clientBoolPointer(true)},
		{value: "off", want: clientBoolPointer(false)},
		{value: "1", want: clientBoolPointer(true)},
		{value: "0", want: clientBoolPointer(false)},
		{value: "sometimes", bad: true},
	} {
		got, err := resolveClientColorFlag(test.value)
		if (err != nil) != test.bad {
			t.Fatalf("resolveClientColorFlag(%q) error = %v, want error %t", test.value, err, test.bad)
		}
		if test.bad {
			continue
		}
		if (got == nil) != (test.want == nil) || got != nil && *got != *test.want {
			t.Errorf("resolveClientColorFlag(%q) = %v, want %v", test.value, got, test.want)
		}
	}
}

func clientBoolPointer(value bool) *bool { return &value }

func TestValidServerURLRequiresAnHTTPOrigin(t *testing.T) {
	for _, test := range []struct {
		value string
		valid bool
	}{
		{value: "https://cassocial.example", valid: true},
		{value: "http://127.0.0.1:64500", valid: true},
		{value: "https://cassocial.example/", valid: true},
		{value: "ftp://cassocial.example", valid: false},
		{value: "https://user@cassocial.example", valid: false},
		{value: "https://cassocial.example/api", valid: false},
		{value: "https://cassocial.example?token=x", valid: false},
		{value: "", valid: false},
	} {
		if got := validServerURL(test.value); got != test.valid {
			t.Errorf("validServerURL(%q) = %t, want %t", test.value, got, test.valid)
		}
	}
}

func TestRunCLI_HelpFlag(t *testing.T) {
	out := captureClientStdout(t, func() {
		code := runCLI([]string{"--help"})
		if code != 0 {
			t.Errorf("runCLI(--help) returned code %d, want 0", code)
		}
	})
	for _, required := range []string{"--help", "Screen-reader users: use the CLI commands", "not an accessible reading path"} {
		if !clientContains(out, required) {
			t.Errorf("runCLI(--help) output missing %q, got: %q", required, out)
		}
	}
}

func TestRunCLI_HelpPrecedesInvalidColorMode(t *testing.T) {
	out := captureClientStdout(t, func() {
		if code := runCLI([]string{"--color", "invalid", "--help"}); code != 0 {
			t.Errorf("help with an irrelevant invalid color override returned %d, want 0", code)
		}
	})
	if !clientContains(out, "Usage:") {
		t.Fatalf("help output = %q", out)
	}
}

func TestRunCLI_ShortHelpFlag(t *testing.T) {
	out := captureClientStdout(t, func() {
		code := runCLI([]string{"-h"})
		if code != 0 {
			t.Errorf("runCLI(-h) returned code %d, want 0", code)
		}
	})
	if out == "" {
		t.Error("runCLI(-h) produced no output")
	}
}

func TestRunCLI_VersionFlag(t *testing.T) {
	out := captureClientStdout(t, func() {
		code := runCLI([]string{"--version"})
		if code != 0 {
			t.Errorf("runCLI(--version) returned code %d, want 0", code)
		}
	})
	if !clientContains(out, Version) {
		t.Errorf("runCLI(--version) output %q does not contain version %q", out, Version)
	}
}

func TestRunCLI_ShortVersionFlag(t *testing.T) {
	out := captureClientStdout(t, func() {
		code := runCLI([]string{"-v"})
		if code != 0 {
			t.Errorf("runCLI(-v) returned code %d, want 0", code)
		}
	})
	if out == "" {
		t.Error("runCLI(-v) produced no output")
	}
}

func TestRunCLI_NoServerURL_ReturnsConfigurationError(t *testing.T) {
	// Clear server env and provide no --server flag
	t.Setenv("HOME", t.TempDir())
	_ = os.Unsetenv("CASSOCIAL_SERVER_PRIMARY")
	t.Setenv("CASSOCIAL_SERVER", "http://127.0.0.1:1")
	code := runCLI([]string{"profile", "alice"})
	if code != 78 {
		t.Errorf("runCLI without server URL returned code %d, want 78", code)
	}
}

func TestRunCLI_ServerFromEnv_CommandFails_ReturnsConnectionError(t *testing.T) {
	// Provide server via env; command fails because the server is unreachable.
	t.Setenv("CASSOCIAL_SERVER_PRIMARY", "http://127.0.0.1:1")
	code := runCLI([]string{"profile", "alice"})
	if code != 69 {
		t.Errorf("runCLI with unreachable server returned code %d, want 69", code)
	}
}

func TestRunCLI_ServerFromFlag_CommandSucceeds(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/autodiscover" {
			_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"cassocial"}}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"slug":"alice"}`))
	}))
	defer srv.Close()

	_ = os.Unsetenv("CASSOCIAL_SERVER_PRIMARY")
	out := captureClientStdout(t, func() {
		code := runCLI([]string{"--server", srv.URL, "--token", "usr_flag-token", "profile", "alice", "--output", "json"})
		if code != 0 {
			t.Errorf("runCLI with valid server returned code %d, want 0", code)
		}
	})
	if !clientContains(out, `"slug": "alice"`) {
		t.Errorf("runCLI trailing --output json result %q is not JSON", out)
	}
	cfg, err := loadClientConfig(filepath.Join(cliConfigDir(), "cli.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Primary != srv.URL {
		t.Errorf("saved server primary = %q, want %q", cfg.Server.Primary, srv.URL)
	}
	if cfg.Auth.Token != "usr_flag-token" {
		t.Errorf("saved auth token = %q, want flag token", cfg.Auth.Token)
	}
}

func TestRunCLI_ColorOffDoesNotMutateNO_COLOR(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	_ = os.Unsetenv("CASSOCIAL_SERVER_PRIMARY")

	runCLI([]string{"--color", "no"})

	if value, exists := os.LookupEnv("NO_COLOR"); !exists || value != "" {
		t.Errorf("runCLI(--color off) changed NO_COLOR: value=%q exists=%t", value, exists)
	}
}

func TestRunCLI_LangAutoDetect(t *testing.T) {
	t.Setenv("LANG", "es_MX.UTF-8")
	_ = os.Unsetenv("CASSOCIAL_SERVER_PRIMARY")

	// Just verify runCLI runs without panic when LANG is set
	code := runCLI([]string{"--help"})
	if code != 0 {
		t.Errorf("runCLI(--help) with LANG set returned code %d, want 0", code)
	}
}

func TestRunCLI_TokenFromFlag(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/autodiscover" {
			_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"cassocial"}}`))
			return
		}
		// Verify Authorization header is set
		if r.Header.Get("Authorization") != "Bearer mytoken" {
			http.Error(w, "no auth", http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"slug":"alice"}`))
	}))
	defer srv.Close()

	_ = os.Unsetenv("CASSOCIAL_SERVER_PRIMARY")
	captureClientStdout(t, func() {
		runCLI([]string{"--server", srv.URL, "--token", "mytoken", "profile", "alice"})
	})
}

func TestRunCLIDoesNotPersistFlagTokenWithoutValidation(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("CASSOCIAL_SERVER_PRIMARY", "")
	t.Setenv("DOMAIN", "")
	t.Setenv("PORT", "")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/autodiscover":
			_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"cassocial"}}`))
		case "/api/v1/server/auth/check":
			w.WriteHeader(http.StatusUnauthorized)
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"slug":"alice"}`))
		}
	}))
	defer srv.Close()

	_ = captureClientStdout(t, func() {
		if code := runCLI([]string{"--server", srv.URL, "--token", "invalid-token", "profile", "alice"}); code != 0 {
			t.Errorf("runCLI returned %d, want 0", code)
		}
	})
	cfg, err := loadClientConfig(filepath.Join(cliConfigDir(), "cli.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Auth.Token != "" {
		t.Fatalf("saved auth token = %q, want empty for an unverified token", cfg.Auth.Token)
	}
}

func TestRunCLIReplacesFlagTokenOnlyWhenStoredTokenIsInvalid(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("CASSOCIAL_SERVER_PRIMARY", "")
	t.Setenv("DOMAIN", "")
	t.Setenv("PORT", "")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/autodiscover":
			_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"cassocial"}}`))
		case "/api/v1/server/auth/check":
			if r.Header.Get("Authorization") == "Bearer stored-invalid" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"slug":"alice"}`))
		}
	}))
	defer srv.Close()
	configPath := filepath.Join(cliConfigDir(), "cli.yml")
	if err := saveClientTokenConfig(configPath, "stored-invalid", srv.URL, nil); err != nil {
		t.Fatalf("save initial token: %v", err)
	}

	_ = captureClientStdout(t, func() {
		if code := runCLI([]string{"--server", srv.URL, "--token", "replacement", "profile", "alice"}); code != 0 {
			t.Errorf("runCLI returned %d, want 0", code)
		}
	})
	cfg, err := loadClientConfig(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Auth.Token != "replacement" {
		t.Fatalf("saved auth token = %q, want replacement", cfg.Auth.Token)
	}
}

func TestRunCLILeavesStoredTokenOnIndeterminateReplacementCheck(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("CASSOCIAL_SERVER_PRIMARY", "")
	t.Setenv("DOMAIN", "")
	t.Setenv("PORT", "")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/autodiscover":
			_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"cassocial"}}`))
		case "/api/v1/server/auth/check":
			if r.Header.Get("Authorization") == "Bearer replacement" {
				w.WriteHeader(http.StatusOK)
				return
			}
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"slug":"alice"}`))
		}
	}))
	defer srv.Close()
	configPath := filepath.Join(cliConfigDir(), "cli.yml")
	if err := saveClientTokenConfig(configPath, "stored-indeterminate", srv.URL, nil); err != nil {
		t.Fatalf("save initial token: %v", err)
	}

	_ = captureClientStdout(t, func() {
		if code := runCLI([]string{"--server", srv.URL, "--token", "replacement", "profile", "alice"}); code != 0 {
			t.Errorf("runCLI returned %d, want 0", code)
		}
	})
	cfg, err := loadClientConfig(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Auth.Token != "stored-indeterminate" {
		t.Fatalf("saved auth token = %q, want stored token unchanged", cfg.Auth.Token)
	}
}

func TestRunCLI_UserFlag(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/autodiscover" {
			_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"cassocial"}}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"slug":"alice"}`))
	}))
	defer srv.Close()

	_ = os.Unsetenv("CASSOCIAL_SERVER_PRIMARY")
	out := captureClientStdout(t, func() {
		code := runCLI([]string{"--server", srv.URL, "--user", "@alice", "profile"})
		if code != 0 {
			t.Errorf("runCLI with --user flag returned code %d, want 0", code)
		}
	})
	if !clientContains(out, "alice") {
		t.Errorf("runCLI --user output %q does not contain 'alice'", out)
	}
}

func TestRunCLI_ParseError_ReturnsTwo(t *testing.T) {
	code := runCLI([]string{"--unknown-flag-that-does-not-exist"})
	if code != 2 {
		t.Errorf("runCLI with unknown flag returned code %d, want 2", code)
	}
}

// ---------------------------------------------------------------------------
// do — io.ReadAll error path (body read failure)
// ---------------------------------------------------------------------------

// errReader is a ReadCloser whose Read always returns an error.
type errReader struct{}

func (errReader) Read(_ []byte) (int, error) { return 0, errors.New("read error injected") }
func (errReader) Close() error               { return nil }

func TestClientDo_ReadBodyError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Send headers with 200 but the test will inject a bad body via a
		// custom RoundTripper, so this server just needs to be reachable.
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`ok`))
	}))
	defer srv.Close()

	// Use a custom RoundTripper that returns a response with a body that errors on read.
	rt := &errorBodyTransport{delegate: http.DefaultTransport, serverURL: srv.URL}
	c := &client{
		server: srv.URL,
		http:   &http.Client{Transport: rt},
	}

	_, err := c.get("/test")
	if err == nil {
		t.Fatal("do() with read-error body should return an error")
	}
}

// errorBodyTransport wraps a RoundTripper and replaces the response body with
// an errReader so that io.ReadAll in do() returns an error.
type errorBodyTransport struct {
	delegate  http.RoundTripper
	serverURL string
}

func (t *errorBodyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.delegate.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	_ = resp.Body.Close()
	resp.Body = errReader{}
	return resp, nil
}

// ---------------------------------------------------------------------------
// do — 401 Unauthorized path
// ---------------------------------------------------------------------------

func TestClientDo_401_ReturnsAuthenticationExitCode(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
	}))
	defer srv.Close()

	c := &client{server: srv.URL, http: &http.Client{}, token: "badtoken"}
	_, err := c.get("/test")
	var coded *cliExitError
	if !errors.As(err, &coded) || coded.code != 77 {
		t.Errorf("do() on 401 error = %v, want authentication exit code 77", err)
	}
}

func TestClientDo_RevokedTokenClearsCachedCredentials(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	configPath := filepath.Join(cliConfigDir(), "cli.yml")
	if err := os.MkdirAll(filepath.Dir(configPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, []byte("auth:\n  token: dead-token\n"), 0600); err != nil {
		t.Fatal(err)
	}
	tokenPath := defaultTokenFilePath()
	if err := os.WriteFile(tokenPath, []byte("dead-token\n"), 0600); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"TOKEN_REVOKED"}`))
	}))
	defer srv.Close()

	c := &client{server: srv.URL, http: &http.Client{}, token: "dead-token", configPath: configPath, cachedTokenFile: tokenPath, cachedTokenConfigKey: "token"}
	_, err := c.get("/test")
	var coded *cliExitError
	if !errors.As(err, &coded) || coded.code != 77 || !clientContains(err.Error(), "cassocial-cli login") {
		t.Fatalf("revoked token error = %v, want reauthentication message with exit code 77", err)
	}
	if _, err := os.Stat(tokenPath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("cached token still exists, stat error = %v", err)
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if clientContains(string(data), "dead-token") {
		t.Errorf("cached config still contains revoked token: %s", data)
	}
}

func TestClientLogin_WithTwoFactor(t *testing.T) {
	var loginSeen, twoFactorSeen bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/server/auth/login":
			loginSeen = true
			var request map[string]string
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil || request["username"] != "alice" || request["password"] != "secret" {
				t.Errorf("login request = %#v, decode error = %v", request, err)
			}
			_, _ = w.Write([]byte(`{"requires_2fa":true,"partial_token":"partial-1"}`))
		case "/api/v1/server/auth/2fa":
			var request map[string]string
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil || request["partial_token"] != "partial-1" || request["code"] != "123456" {
				t.Errorf("second-factor request = %#v, decode error = %v", request, err)
			}
			twoFactorSeen = true
			_, _ = w.Write([]byte(`{"token":"usr_secure-token"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := &client{server: srv.URL, apiVersion: "v1", http: srv.Client()}
	token, err := c.login("alice", "secret", func() (string, error) { return "123456", nil })
	if err != nil || token != "usr_secure-token" {
		t.Fatalf("login() = %q, %v; want token", token, err)
	}
	if !loginSeen || !twoFactorSeen {
		t.Fatalf("login endpoints seen: login=%v two_factor=%v", loginSeen, twoFactorSeen)
	}
}

func TestClientDo_FailsOverToConfiguredClusterNode(t *testing.T) {
	backup := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"status":"healthy"}`))
	}))
	defer backup.Close()
	c := &client{
		server:  "http://127.0.0.1:1",
		cluster: []string{backup.URL},
		http:    backup.Client(),
	}
	body, err := c.get("/api/v1/server/healthz")
	if err != nil || !clientContains(string(body), "healthy") {
		t.Fatalf("cluster failover request = %q, %v", body, err)
	}
	if c.server != backup.URL {
		t.Errorf("preferred server = %q, want %q", c.server, backup.URL)
	}
}

func TestClientDo_FailsOverMutationWithReplayableBody(t *testing.T) {
	var backupSeen bool
	backup := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backupSeen = true
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body["value"] != "replayed" {
			t.Errorf("failover request body = %#v, decode error = %v", body, err)
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer backup.Close()
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer primary.Close()
	c := &client{server: primary.URL, cluster: []string{backup.URL}, http: primary.Client()}
	response, err := c.post("/api/v1/users", map[string]string{"value": "replayed"})
	if err != nil || !clientContains(string(response), `"ok":true`) {
		t.Fatalf("mutation failover response = %q, %v", response, err)
	}
	if !backupSeen || c.server != backup.URL {
		t.Fatalf("mutation failover state: backupSeen=%v, preferred=%q", backupSeen, c.server)
	}
}

func TestClientDoSavesOwnerTokenWithoutReturningIt(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "cli.yml")
	requestCount := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestCount++
		if requestCount == 1 && r.Header.Get("Authorization") != "" {
			t.Errorf("initial request unexpectedly had authorization: %q", r.Header.Get("Authorization"))
		}
		if requestCount == 2 && r.Header.Get("Authorization") != "Bearer owner-secret" {
			t.Errorf("later request authorization = %q, want saved owner token", r.Header.Get("Authorization"))
		}
		issued := "owner-secret"
		if requestCount > 1 {
			issued = "new-secret"
		}
		_, _ = fmt.Fprintf(w, `{"ok":true,"data":{"id":"link-%d","owner_token":%q}}`, requestCount, issued)
	}))
	defer server.Close()
	c := &client{server: server.URL, configPath: configPath, apiVersion: "v1", http: server.Client()}
	body, err := c.post("/api/v1/users/links", map[string]string{"url": "https://example.test"})
	if err != nil {
		t.Fatalf("post() error = %v", err)
	}
	if strings.Contains(string(body), "owner-secret") {
		t.Fatalf("response exposed saved owner token: %s", body)
	}
	if c.token != "owner-secret" {
		t.Fatalf("client token = %q, want persisted owner token", c.token)
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read client config: %v", err)
	}
	var saved map[string]map[string]string
	if err := yaml.Unmarshal(data, &saved); err != nil {
		t.Fatalf("decode client config: %v", err)
	}
	if saved["auth"]["token"] != "owner-secret" {
		t.Fatalf("saved auth token = %q", saved["auth"]["token"])
	}
	info, err := os.Stat(configPath)
	if err != nil {
		t.Fatalf("stat client config: %v", err)
	}
	if mode := info.Mode().Perm(); mode != 0600 {
		t.Fatalf("client config mode = %#o, want 0600", mode)
	}
	second, err := c.post("/api/v1/users/links", map[string]string{"url": "https://example.test/second"})
	if err != nil {
		t.Fatalf("second post() error = %v", err)
	}
	if strings.Contains(string(second), "new-secret") {
		t.Fatalf("second response exposed another owner token: %s", second)
	}
	if c.token != "owner-secret" {
		t.Fatalf("second owner token replaced saved token: %q", c.token)
	}
}

func TestClientDoDoesNotFailOverAuthenticationErrors(t *testing.T) {
	backupSeen := false
	backup := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backupSeen = true
	}))
	defer backup.Close()
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
	}))
	defer primary.Close()
	c := &client{server: primary.URL, cluster: []string{backup.URL}, http: primary.Client()}
	_, err := c.get("/api/v1/users")
	var coded *cliExitError
	if !errors.As(err, &coded) || coded.code != 77 {
		t.Fatalf("authentication error = %v, want exit 77", err)
	}
	if backupSeen {
		t.Fatal("authentication failure was retried against a cluster node")
	}
}

func TestClientRefreshCluster_CachesAndClearsHealthNodes(t *testing.T) {
	var response string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(response))
	}))
	defer srv.Close()
	configPath := filepath.Join(t.TempDir(), "cli.yml")
	c := &client{server: srv.URL, configPath: configPath, http: srv.Client(), apiVersion: "v1"}
	response = `{"cluster":{"enabled":true,"primary":"` + srv.URL + `","nodes":["` + srv.URL + `","https://node-two.invalid"]}}`
	if err := c.refreshCluster(); err != nil {
		t.Fatalf("refreshCluster: %v", err)
	}
	if len(c.cluster) != 2 || c.server != srv.URL {
		t.Fatalf("refreshed cluster = %#v, primary %q", c.cluster, c.server)
	}
	cfg, err := loadClientConfig(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Primary != srv.URL || len(cfg.Server.Cluster) != 2 {
		t.Fatalf("saved server config = %#v, want discovered cluster", cfg.Server)
	}
	response = `{"cluster":{"enabled":false}}`
	if err := c.refreshCluster(); err != nil {
		t.Fatalf("refreshCluster single node: %v", err)
	}
	if len(c.cluster) != 0 {
		t.Fatalf("single-node health retained stale cluster: %#v", c.cluster)
	}
	cfg, err = loadClientConfig(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Server.Cluster) != 0 {
		t.Fatalf("saved config retained stale cluster: %#v", cfg.Server.Cluster)
	}
}

func TestSaveLoginToken_RestrictiveFile(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	if err := saveLoginToken("usr_saved-token"); err != nil {
		t.Fatal(err)
	}
	path := defaultTokenFilePath()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Errorf("token permissions = %o, want 600", info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "usr_saved-token\n" {
		t.Errorf("saved token = %q, error = %v", data, err)
	}
}

// clientContains checks whether s contains sub.
func clientContains(s, sub string) bool {
	if len(sub) == 0 {
		return true
	}
	for i := 0; i <= len(s)-len(sub); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
