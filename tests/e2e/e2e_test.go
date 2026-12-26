//go:build e2e

package e2e

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	htmlstd "html"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/log"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/remote"
	"gopkg.in/yaml.v3"
	_ "modernc.org/sqlite"
)

var htmlResourcePattern = regexp.MustCompile(`(?i)(?:href|src)\s*=\s*["']([^"']+)["']`)

var (
	baseURL          string
	browserBaseURL   string
	browserProxyPort int
	profileSlug      string
	profileName      string
	profileID        string
	linkTitle        string
	userToken        string
	operatorToken    string
	shortlinkCode    string
	serverCommand    *exec.Cmd
	setupTokenReady  chan string
)

func TestMain(m *testing.M) {
	exitCode := runSuite(m)
	os.Exit(exitCode)
}

func runSuite(m *testing.M) int {
	appBinary := os.Getenv("E2E_APP_BIN")
	runtimeRoot := os.Getenv("E2E_RUNTIME_DIR")
	chromeEndpoint := os.Getenv("E2E_CHROME_WS")
	browserHost := os.Getenv("E2E_TEST_HOST")
	browserOriginHost := os.Getenv("E2E_BROWSER_HOST")
	if appBinary == "" || runtimeRoot == "" || chromeEndpoint == "" || browserHost == "" {
		fmt.Fprintln(os.Stderr, "E2E_APP_BIN, E2E_RUNTIME_DIR, E2E_CHROME_WS, and E2E_TEST_HOST are required")
		return 2
	}
	if browserOriginHost == "" {
		browserOriginHost = browserHost
	}
	if browserOriginHost != "localhost" && net.ParseIP(browserOriginHost) == nil {
		fmt.Fprintln(os.Stderr, "E2E_BROWSER_HOST must be localhost or an IP address")
		return 2
	}
	chromeURL, err := url.Parse(chromeEndpoint)
	if err != nil || chromeURL.Hostname() == "" {
		fmt.Fprintln(os.Stderr, "E2E_CHROME_WS must contain a browser sidecar address")
		return 2
	}
	trustedAddresses := []string{"127.0.0.1"}
	for _, address := range []string{browserHost, chromeURL.Hostname()} {
		if net.ParseIP(address) == nil {
			fmt.Fprintln(os.Stderr, "E2E_TEST_HOST and E2E_CHROME_WS must use IP addresses")
			return 2
		}
		trustedAddresses = append(trustedAddresses, address)
	}
	allowlist := make([]string, 0, len(trustedAddresses))
	seenAllowlist := make(map[string]struct{}, len(trustedAddresses))
	for _, address := range trustedAddresses {
		ip := net.ParseIP(address)
		prefix := 128
		if ip.To4() != nil {
			prefix = 32
		}
		cidr := fmt.Sprintf("%s/%d", ip.String(), prefix)
		if _, exists := seenAllowlist[cidr]; exists {
			continue
		}
		seenAllowlist[cidr] = struct{}{}
		allowlist = append(allowlist, fmt.Sprintf("      - cidr: %q\n        description: E2E test client", cidr))
	}

	port, err := configuredPort(os.Getenv("E2E_SERVER_PORT"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "choose test port:", err)
		return 1
	}
	browserProxyPort, err = configuredPort(os.Getenv("E2E_PROXY_PORT"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "choose browser proxy port:", err)
		return 1
	}
	if err := os.Chmod(runtimeRoot, 0711); err != nil {
		fmt.Fprintln(os.Stderr, "make test runtime parent traversable:", err)
		return 1
	}
	externalStub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer externalStub.Close()
	root := filepath.Join(runtimeRoot, "server")
	for _, name := range []string{"config", "data", "logs"} {
		if err := os.MkdirAll(filepath.Join(root, name), 0700); err != nil {
			fmt.Fprintln(os.Stderr, "create runtime directory:", err)
			return 1
		}
		if err := os.Chmod(filepath.Join(root, name), 0700); err != nil {
			fmt.Fprintln(os.Stderr, "secure runtime directory:", err)
			return 1
		}
	}
	configFile := filepath.Join(root, "config", "server.yml")
	configYAML := []byte(fmt.Sprintf("server:\n  security:\n    allowlist:\n%s\nrate_limit:\n  global_burst: 1000000\n  auth:\n    login:\n      requests: 100\n      window: 900\n    auth_failures:\n      requests: 100\n      window: 900\n", strings.Join(allowlist, "\n")))
	if err := os.WriteFile(configFile, configYAML, 0600); err != nil {
		fmt.Fprintln(os.Stderr, "write E2E server config:", err)
		return 1
	}
	if err := os.Chmod(configFile, 0600); err != nil {
		fmt.Fprintln(os.Stderr, "secure E2E server config:", err)
		return 1
	}
	accountsDir := filepath.Join(root, "config", "server.d")
	if err := os.MkdirAll(accountsDir, 0700); err != nil {
		fmt.Fprintln(os.Stderr, "create E2E account configuration directory:", err)
		return 1
	}
	accountsConfig := []byte("server:\n  users:\n    registration:\n      require_email_verification: false\n")
	accountsFile := filepath.Join(accountsDir, "accounts.yml")
	if err := os.WriteFile(accountsFile, accountsConfig, 0600); err != nil {
		fmt.Fprintln(os.Stderr, "write E2E account configuration:", err)
		return 1
	}
	if err := os.Chmod(accountsFile, 0600); err != nil {
		fmt.Fprintln(os.Stderr, "secure E2E account configuration:", err)
		return 1
	}
	if err := os.Chmod(root, 0711); err != nil {
		fmt.Fprintln(os.Stderr, "make runtime parent traversable:", err)
		return 1
	}
	logFile, err := os.OpenFile(filepath.Join(root, "logs", "server.log"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		fmt.Fprintln(os.Stderr, "create server log:", err)
		return 1
	}
	defer func() {
		if err := logFile.Close(); err != nil {
			fmt.Fprintln(os.Stderr, "close server log:", err)
		}
	}()
	serverArgs := []string{
		"--config", filepath.Join(root, "config"),
		"--data", filepath.Join(root, "data"),
		"--log", filepath.Join(root, "logs"),
		"--pid", filepath.Join(root, "data", "cassocial.pid"),
		"--address", "0.0.0.0", "--port", fmt.Sprint(port), "--mode", "development", "--debug",
	}
	commandLine := "exec " + shellQuote(appBinary)
	for _, arg := range serverArgs {
		commandLine += " " + shellQuote(arg)
	}
	serverCommand = exec.Command("script", "-qefc", commandLine, "/dev/null")
	serverCommand.Env = withEnvironment(os.Environ(), map[string]string{
		"HTTP_PROXY":  externalStub.URL,
		"HTTPS_PROXY": externalStub.URL,
		"ALL_PROXY":   externalStub.URL,
		"NO_PROXY":    "localhost,127.0.0.1,::1",
		"http_proxy":  externalStub.URL,
		"https_proxy": externalStub.URL,
		"all_proxy":   externalStub.URL,
		"no_proxy":    "localhost,127.0.0.1,::1",
		"DOMAIN":      "",
		"PORT":        "",
	})
	stdout, err := serverCommand.StdoutPipe()
	if err != nil {
		fmt.Fprintln(os.Stderr, "capture server output:", err)
		return 1
	}
	serverCommand.Stderr = logFile
	if err := serverCommand.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "start test server:", err)
		return 1
	}
	setupTokenReady = make(chan string, 1)
	go captureServerOutput(stdout, logFile, setupTokenReady)
	defer stopServer()

	baseURL = fmt.Sprintf("http://127.0.0.1:%d", port)
	browserBaseURL = fmt.Sprintf("http://%s:%d", browserOriginHost, port)
	profileSlug = fmt.Sprintf("e2e-%d", time.Now().UnixNano())
	profileName = "E2E Public Profile"
	linkTitle = "E2E Website"
	shortlinkCode = fmt.Sprintf("e2e%x", time.Now().UnixNano())
	if err := waitForServer(baseURL + "/api/v1/server/healthz"); err != nil {
		fmt.Fprintln(os.Stderr, "wait for test server:", err)
		return 1
	}
	secretsData, err := os.ReadFile(filepath.Join(root, "config", "secrets.yml"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "read E2E operator secret:", err)
		return 1
	}
	var secrets struct {
		Server struct {
			Token string `yaml:"token"`
		} `yaml:"server"`
	}
	if err := yaml.Unmarshal(secretsData, &secrets); err != nil || secrets.Server.Token == "" {
		fmt.Fprintln(os.Stderr, "E2E server token is missing or invalid")
		return 1
	}
	operatorToken = secrets.Server.Token
	accountsYAML, err := os.ReadFile(accountsFile)
	if err != nil || !strings.Contains(string(accountsYAML), "require_email_verification: false") {
		fmt.Fprintln(os.Stderr, "E2E account configuration changed before setup completed")
		return 1
	}
	if err := seedProfile(root); err != nil {
		fmt.Fprintln(os.Stderr, "seed E2E profile:", err)
		return 1
	}
	return m.Run()
}

func withEnvironment(environment []string, replacements map[string]string) []string {
	result := make([]string, 0, len(environment)+len(replacements))
	for _, value := range environment {
		name, _, found := strings.Cut(value, "=")
		if _, replaced := replacements[name]; !found || !replaced {
			result = append(result, value)
		}
	}
	for name, value := range replacements {
		result = append(result, name+"="+value)
	}
	return result
}

func captureServerOutput(output io.Reader, logFile *os.File, setupToken chan<- string) {
	scanner := bufio.NewScanner(output)
	scanner.Buffer(make([]byte, 1024), 64*1024)
	for scanner.Scan() {
		line := strings.TrimSuffix(scanner.Text(), "\r")
		const tokenPrefix = "One-time setup token: "
		if strings.HasPrefix(line, tokenPrefix) {
			token := strings.TrimSpace(strings.TrimPrefix(line, tokenPrefix))
			if len(token) == 32 {
				select {
				case setupToken <- token:
				default:
				}
			}
			continue
		}
		if line != "" {
			_, _ = fmt.Fprintln(logFile, line)
		}
	}
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}

func availablePort() (int, error) {
	for port := 64000; port <= 64999; port++ {
		listener, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			_ = listener.Close()
			return port, nil
		}
	}
	return 0, fmt.Errorf("no free port in 64000-64999")
}

func configuredPort(value string) (int, error) {
	if value == "" {
		return availablePort()
	}
	port, err := strconv.Atoi(value)
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("invalid E2E_SERVER_PORT %q", value)
	}
	listener, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return 0, fmt.Errorf("E2E_SERVER_PORT %d is unavailable: %w", port, err)
	}
	_ = listener.Close()
	return port, nil
}

func waitForServer(endpoint string) error {
	client := &http.Client{Timeout: 2 * time.Second}
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		response, err := client.Get(endpoint)
		if err == nil {
			_ = response.Body.Close()
			if response.StatusCode < http.StatusInternalServerError {
				return nil
			}
		}
		if serverCommand.ProcessState != nil {
			return fmt.Errorf("server exited before becoming ready")
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("server did not answer within 45 seconds")
}

func seedProfile(runtimeRoot string) (resultErr error) {
	var setupToken string
	select {
	case setupToken = <-setupTokenReady:
	case <-time.After(5 * time.Second):
		return fmt.Errorf("server did not disclose its setup token through the test TTY")
	}
	client := bearerClient(setupToken)
	adminAPI := baseURL + "/api/v1/server/administration"
	if err := postJSON(client, adminAPI+"/setup/verify", map[string]string{}, nil); err != nil {
		return fmt.Errorf("verify first-run setup: %w", err)
	}
	if err := postJSON(client, adminAPI+"/setup/account", map[string]string{
		"admin_username": "e2e-admin", "admin_email": "e2e-admin@example.invalid",
		"admin_password": "E2E-Test-Password-482!", "admin_password_confirm": "E2E-Test-Password-482!",
	}, nil); err != nil {
		return fmt.Errorf("create primary admin: %w", err)
	}
	if err := postJSON(client, adminAPI+"/setup/token", map[string]string{}, nil); err != nil {
		return fmt.Errorf("create setup API token: %w", err)
	}
	if err := postJSON(client, adminAPI+"/setup/config", map[string]string{
		"site_name": "Cassocial", "site_description": "E2E server-rendered fixture", "mode": "development",
	}, nil); err != nil {
		return fmt.Errorf("save setup configuration: %w", err)
	}
	if err := postJSON(client, adminAPI+"/setup/security", map[string]string{}, nil); err != nil {
		return fmt.Errorf("save setup security settings: %w", err)
	}
	if err := postJSON(client, adminAPI+"/setup/services", map[string]bool{"enable_multi_user": true}, nil); err != nil {
		return fmt.Errorf("enable Regular User accounts in setup: %w", err)
	}
	if err := postJSON(client, adminAPI+"/setup/complete", map[string]string{}, nil); err != nil {
		return fmt.Errorf("complete setup: %w", err)
	}
	userClient := &http.Client{Timeout: 10 * time.Second}
	var registration struct {
		Status string `json:"status"`
	}
	if err := postJSON(userClient, baseURL+"/api/v1/server/auth/register", map[string]string{
		"username": "e2e-user", "email": "e2e-user@example.invalid",
		"password": "E2E-User-Password-482!", "password_confirm": "E2E-User-Password-482!",
	}, &registration); err != nil {
		return fmt.Errorf("register E2E user: %w", err)
	}
	if registration.Status != "active" {
		return fmt.Errorf("registration returned status %q, want active", registration.Status)
	}
	var user struct {
		Token string `json:"token"`
	}
	if err := postJSON(userClient, baseURL+"/api/v1/server/auth/login", map[string]string{
		"username": "e2e-user", "password": "E2E-User-Password-482!",
	}, &user); err != nil {
		return fmt.Errorf("log in E2E user: %w", err)
	}
	if user.Token == "" {
		return fmt.Errorf("login returned no user token")
	}
	userToken = user.Token
	var profile struct {
		ID string `json:"id"`
	}
	if err := postJSON(bearerClient(user.Token), baseURL+"/api/v1/users/profiles", map[string]any{
		"slug": profileSlug, "display_name": profileName, "bio": "Server-rendered E2E fixture",
		"is_public": true, "show_usernames": true, "meta_title": "E2E Profile Title",
	}, &profile); err != nil {
		return fmt.Errorf("create public profile: %w", err)
	}
	profileID = profile.ID
	var link struct {
		ID string `json:"id"`
	}
	if err := postJSON(bearerClient(user.Token), baseURL+"/api/v1/users/profiles/"+profile.ID+"/links", map[string]string{
		"title": linkTitle, "url": "https://example.com/e2e", "username": "e2e-user",
	}, &link); err != nil {
		return fmt.Errorf("create profile link: %w", err)
	}
	var shortlink struct {
		Code string `json:"code"`
	}
	if err := postJSON(bearerClient(user.Token), baseURL+"/api/v1/users/shortlinks", map[string]string{
		"profile_id": profile.ID, "url": "https://example.com/e2e-destination", "custom_code": shortlinkCode,
	}, &shortlink); err != nil {
		return fmt.Errorf("create E2E shortlink: %w", err)
	}
	if shortlink.Code != shortlinkCode {
		return fmt.Errorf("created shortlink code = %q, want %q", shortlink.Code, shortlinkCode)
	}
	request, err := http.NewRequest(http.MethodGet, baseURL+"/api/v1/profiles/"+profileSlug+"/links", nil)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+user.Token)
	response, err := userClient.Do(request)
	if err != nil {
		return fmt.Errorf("read public profile links: %w", err)
	}
	defer func() {
		if err := response.Body.Close(); err != nil && resultErr == nil {
			resultErr = fmt.Errorf("close public profile links response: %w", err)
		}
	}()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("read public profile links returned HTTP %d", response.StatusCode)
	}
	var links []struct {
		Title string `json:"title"`
	}
	if err := json.NewDecoder(response.Body).Decode(&links); err != nil {
		return fmt.Errorf("decode public profile links: %w", err)
	}
	foundLink := false
	for _, candidate := range links {
		if candidate.Title == linkTitle {
			foundLink = true
			break
		}
	}
	if !foundLink {
		return fmt.Errorf("the created link is absent from the public profile API")
	}
	return nil
}

func postJSON(client *http.Client, endpoint string, payload any, output any) (resultErr error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	request, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer func() {
		if err := response.Body.Close(); err != nil && resultErr == nil {
			resultErr = fmt.Errorf("close %s response body: %w", endpoint, err)
		}
	}()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		errorBody, readErr := io.ReadAll(io.LimitReader(response.Body, 4096))
		if readErr != nil {
			return fmt.Errorf("%s returned HTTP %d; read error response: %w", endpoint, response.StatusCode, readErr)
		}
		return fmt.Errorf("%s returned HTTP %d: %s", endpoint, response.StatusCode, strings.TrimSpace(string(errorBody)))
	}
	if output == nil {
		return nil
	}
	return json.NewDecoder(response.Body).Decode(output)
}

func bearerClient(token string) *http.Client {
	return &http.Client{Timeout: 10 * time.Second, Transport: bearerTransport{token: token, base: http.DefaultTransport}}
}

type bearerTransport struct {
	token string
	base  http.RoundTripper
}

func (transport bearerTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	request = request.Clone(request.Context())
	request.Header.Set("Authorization", "Bearer "+transport.token)
	return transport.base.RoundTrip(request)
}

func stopServer() {
	if serverCommand == nil || serverCommand.Process == nil {
		return
	}
	_ = serverCommand.Process.Signal(os.Interrupt)
	done := make(chan struct{})
	go func() {
		_ = serverCommand.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		_ = serverCommand.Process.Kill()
		<-done
	}
}

func newBrowserContext(t *testing.T, noJavaScript bool) (context.Context, context.CancelFunc) {
	t.Helper()
	ctx, cancelAllocator := remote.NewAllocator(context.Background(), os.Getenv("E2E_CHROME_WS"))
	ctx, cancelBrowser := chromedp.NewContext(ctx)
	ctx, cancelTimeout := context.WithTimeout(ctx, 2*time.Minute)
	if _, err := chromedp.Call(ctx, network.Enable, network.EnableParams{}); err != nil {
		cancelTimeout()
		cancelBrowser()
		cancelAllocator()
		t.Fatalf("enable browser network: %v", err)
	}
	if _, err := chromedp.Call(ctx, network.SetExtraHTTPHeaders, network.SetExtraHTTPHeadersParams{Headers: network.Headers{"X-Forwarded-Host": "cassocial.example"}}); err != nil {
		cancelTimeout()
		cancelBrowser()
		cancelAllocator()
		t.Fatalf("set browser request headers: %v", err)
	}
	cancel := func() {
		cancelTimeout()
		cancelBrowser()
		cancelAllocator()
	}
	t.Cleanup(cancel)
	if noJavaScript {
		if _, err := chromedp.Call(ctx, emulation.SetScriptExecutionDisabled, emulation.SetScriptExecutionDisabledParams{Value: true}); err != nil {
			t.Fatalf("disable JavaScript: %v", err)
		}
	}
	return ctx, cancel
}

func newIsolatedBrowserContext(t *testing.T) (context.Context, context.CancelFunc) {
	t.Helper()
	ctx, cancelAllocator := remote.NewAllocator(context.Background(), os.Getenv("E2E_CHROME_WS"))
	ctx, cancelBrowser := chromedp.NewContext(ctx, chromedp.WithNewBrowserContext())
	ctx, cancelTimeout := context.WithTimeout(ctx, 2*time.Minute)
	if _, err := chromedp.Call(ctx, network.Enable, network.EnableParams{}); err != nil {
		cancelTimeout()
		cancelBrowser()
		cancelAllocator()
		t.Fatalf("enable isolated browser network: %v", err)
	}
	if _, err := chromedp.Call(ctx, network.SetExtraHTTPHeaders, network.SetExtraHTTPHeadersParams{Headers: network.Headers{"X-Forwarded-Host": "cassocial.example"}}); err != nil {
		cancelTimeout()
		cancelBrowser()
		cancelAllocator()
		t.Fatalf("set isolated browser request headers: %v", err)
	}
	cancel := func() {
		cancelTimeout()
		cancelBrowser()
		cancelAllocator()
	}
	t.Cleanup(cancel)
	return ctx, cancel
}

func TestTier1SSRPublicProfile(t *testing.T) {
	request, err := http.NewRequest(http.MethodGet, baseURL+"/"+profileSlug, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Accept", "text/html")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			t.Errorf("close profile response body: %v", err)
		}
	}()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		artifactPath := filepath.Join(os.Getenv("E2E_RUNTIME_DIR"), "ssr-failure.html")
		_ = os.WriteFile(artifactPath, body, 0600)
		t.Fatalf("profile status = %d, want 200; response saved to %s", response.StatusCode, artifactPath)
	}
	html := string(body)
	for _, expected := range []string{profileName, "Server-rendered E2E fixture", linkTitle, "<title>E2E Profile Title | Cassocial</title>", `name="viewport"`, "/" + profileSlug + "/qr"} {
		if !strings.Contains(html, expected) {
			_ = os.WriteFile(filepath.Join(os.Getenv("E2E_RUNTIME_DIR"), "ssr-page.html"), body, 0600)
			t.Errorf("SSR profile is missing %q", expected)
		}
	}
}

func TestTier1SSRFullInternalCrawl(t *testing.T) {
	start, err := url.Parse(baseURL + "/")
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(request *http.Request, via []*http.Request) error {
			if request.URL.Host != start.Host {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	queue := []*url.URL{start}
	visited := make(map[string]struct{})
	htmlPages := 0
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		current.Fragment = ""
		key := current.String()
		if _, ok := visited[key]; ok {
			continue
		}
		visited[key] = struct{}{}

		request, err := http.NewRequest(http.MethodGet, key, nil)
		if err != nil {
			t.Errorf("build GET %s: %v", key, err)
			continue
		}
		request.Header.Set("Accept", "text/html")
		response, err := client.Do(request)
		if err != nil {
			t.Errorf("GET %s: %v", key, err)
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, 4<<20))
		if closeErr := response.Body.Close(); closeErr != nil {
			t.Errorf("close %s response body: %v", key, closeErr)
		}
		if readErr != nil {
			t.Errorf("read %s: %v", key, readErr)
			continue
		}
		if response.StatusCode >= http.StatusBadRequest {
			t.Errorf("GET %s returned %d", key, response.StatusCode)
			continue
		}
		if !strings.Contains(strings.ToLower(response.Header.Get("Content-Type")), "text/html") {
			continue
		}
		htmlPages++
		page := string(body)
		for _, required := range []string{"<title", "<html", "name=\"viewport\"", "charset="} {
			if !strings.Contains(strings.ToLower(page), required) {
				t.Errorf("HTML page %s is missing %q", key, required)
			}
		}
		for _, match := range htmlResourcePattern.FindAllStringSubmatch(page, -1) {
			raw := strings.TrimSpace(htmlstd.UnescapeString(match[1]))
			if raw == "" || strings.HasPrefix(raw, "#") || strings.HasPrefix(raw, "data:") || strings.HasPrefix(raw, "mailto:") || strings.HasPrefix(raw, "javascript:") {
				continue
			}
			resource, err := current.Parse(raw)
			if err != nil || resource.Host != "" && resource.Host != start.Host || resource.Scheme != "" && resource.Scheme != start.Scheme {
				continue
			}
			resource.Fragment = ""
			queue = append(queue, resource)
		}
	}
	if htmlPages < 2 {
		t.Errorf("internal crawl visited only %d HTML pages", htmlPages)
	}
}

func TestTier1SSRProfileQRCode(t *testing.T) {
	request, err := http.NewRequest(http.MethodGet, baseURL+"/"+profileSlug+"/qr", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("X-Forwarded-Host", "cassocial.example")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			t.Errorf("close profile QR response body: %v", err)
		}
	}()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("profile QR status = %d, want 200", response.StatusCode)
	}
	if contentType := response.Header.Get("Content-Type"); !strings.HasPrefix(contentType, "image/png") {
		t.Fatalf("profile QR content type = %q, want image/png", contentType)
	}
	imageBytes, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if len(imageBytes) < 8 || !bytes.Equal(imageBytes[:8], []byte{137, 80, 78, 71, 13, 10, 26, 10}) {
		t.Fatal("profile QR response is not a PNG image")
	}
}

func TestTier1SSRShortlinkRedirectAndTracking(t *testing.T) {
	client := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	response, err := client.Get(baseURL + "/s/" + shortlinkCode)
	if err != nil {
		t.Fatal(err)
	}
	if err := response.Body.Close(); err != nil {
		t.Errorf("close shortlink response body: %v", err)
	}
	if response.StatusCode != http.StatusTemporaryRedirect {
		t.Fatalf("shortlink status = %d, want %d", response.StatusCode, http.StatusTemporaryRedirect)
	}
	if got := response.Header.Get("Location"); got != "https://example.com/e2e-destination" {
		t.Fatalf("shortlink destination = %q", got)
	}
	statsResponse, err := bearerClient(userToken).Get(baseURL + "/api/v1/users/shortlinks")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := statsResponse.Body.Close(); err != nil {
			t.Errorf("close shortlink response body: %v", err)
		}
	}()
	if statsResponse.StatusCode != http.StatusOK {
		t.Fatalf("shortlink list status = %d, want 200", statsResponse.StatusCode)
	}
	var stats struct {
		Shortlinks []struct {
			Code   string `json:"code"`
			Clicks int    `json:"clicks"`
		} `json:"shortlinks"`
	}
	if err := json.NewDecoder(statsResponse.Body).Decode(&stats); err != nil {
		t.Fatal(err)
	}
	for _, entry := range stats.Shortlinks {
		if entry.Code == shortlinkCode {
			if entry.Clicks != 1 {
				t.Fatalf("shortlink clicks = %d, want 1", entry.Clicks)
			}
			return
		}
	}
	t.Fatalf("shortlink %q missing from authenticated shortlink list", shortlinkCode)
}

func TestTier2NoJavaScriptProfile(t *testing.T) {
	ctx, cancel := newBrowserContext(t, true)
	defer cancel()
	if err := chromedp.Do(ctx, chromedp.Navigate(browserBaseURL+"/"+profileSlug)); err != nil {
		t.Fatal(err)
	}
	html, err := chromedp.Run(ctx, chromedp.OuterHTML("html"))
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{profileName, "Server-rendered E2E fixture", linkTitle} {
		if !strings.Contains(html, text) {
			_ = os.WriteFile(filepath.Join(os.Getenv("E2E_RUNTIME_DIR"), "nojs-failure.html"), []byte(html), 0600)
			t.Errorf("no-JS profile is missing %q", text)
		}
	}
	if _, err := chromedp.Run(ctx, chromedp.WaitVisible(".qr-code")); err != nil {
		t.Fatalf("profile QR image is unavailable without JavaScript: %v", err)
	}
	qrLoaded, err := chromedp.Run(ctx, chromedp.Evaluate[bool]("document.querySelector('.qr-code').naturalWidth > 0"))
	if err != nil {
		t.Fatal(err)
	}
	if !qrLoaded {
		t.Error("profile QR code did not load without JavaScript")
	}
}

func TestTier3FullBrowserProfileAndResponsiveLayout(t *testing.T) {
	ctx, cancel := newBrowserContext(t, false)
	defer cancel()
	if _, err := chromedp.Call(ctx, network.Enable, network.EnableParams{}); err != nil {
		t.Fatal(err)
	}
	if _, err := chromedp.Call(ctx, runtime.Enable, cdp.Empty{}); err != nil {
		t.Fatal(err)
	}
	if _, err := chromedp.Call(ctx, log.Enable, cdp.Empty{}); err != nil {
		t.Fatal(err)
	}
	consoleMessages := chromedp.Console(ctx)
	requestFailures := chromedp.Events(ctx, network.LoadingFailed)
	if err := chromedp.Do(ctx,
		chromedp.EmulateViewport(375, 812),
		chromedp.Navigate(browserBaseURL+"/"+profileSlug),
		chromedp.WaitReady("body"),
	); err != nil {
		t.Fatal(err)
	}
	computedBackground := func(theme string) (string, error) {
		script := fmt.Sprintf(`(() => {
			const root = document.documentElement;
			root.classList.remove("theme-dark", "theme-light", "theme-auto");
			root.classList.add("theme-%s");
			root.setAttribute("data-theme", "%s");
			return getComputedStyle(root).getPropertyValue("--color-bg").trim();
		})()`, theme, theme)
		return chromedp.Run(ctx, chromedp.Evaluate[string](script))
	}
	darkBackground, err := computedBackground("dark")
	if err != nil {
		t.Fatal(err)
	}
	lightBackground, err := computedBackground("light")
	if err != nil {
		t.Fatal(err)
	}
	if darkBackground == "" || lightBackground == "" || darkBackground == lightBackground {
		t.Errorf("dark and light themes did not produce distinct computed backgrounds: dark=%q light=%q", darkBackground, lightBackground)
	}
	for _, preference := range []struct{ scheme, expected string }{{"dark", darkBackground}, {"light", lightBackground}} {
		params := emulation.SetEmulatedMediaParams{Features: []*emulation.MediaFeature{{Name: "prefers-color-scheme", Value: preference.scheme}}}
		if _, err := chromedp.Call(ctx, emulation.SetEmulatedMedia, params); err != nil {
			t.Fatalf("emulate %s color scheme: %v", preference.scheme, err)
		}
		autoBackground, err := computedBackground("auto")
		if err != nil {
			t.Fatal(err)
		}
		if autoBackground != preference.expected {
			t.Errorf("auto theme under %s color scheme = %q, want %q", preference.scheme, autoBackground, preference.expected)
		}
	}
	time.Sleep(300 * time.Millisecond)
	html, err := chromedp.Run(ctx, chromedp.OuterHTML("html"))
	if err != nil {
		t.Fatal(err)
	}
	horizontalOverflow, err := chromedp.Run(ctx, chromedp.Evaluate[bool]("document.documentElement.scrollWidth > window.innerWidth"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(html, profileName) || !strings.Contains(html, linkTitle) {
		t.Fatal("full-browser profile did not render its seeded data")
	}
	qrLoaded, err := chromedp.Run(ctx, chromedp.Evaluate[bool]("document.querySelector('.qr-code').naturalWidth > 0"))
	if err != nil {
		t.Fatal(err)
	}
	if !qrLoaded {
		t.Error("profile QR code did not load in the full browser")
	}
	if horizontalOverflow {
		overflowDetails, evalErr := chromedp.Run(ctx, chromedp.Evaluate[string](`JSON.stringify({viewport: {inner: window.innerWidth, client: document.documentElement.clientWidth}, document: {width: document.documentElement.scrollWidth}, header: [...document.querySelectorAll("header *")].map((element) => ({tag: element.tagName, class: element.className, left: element.getBoundingClientRect().left, right: element.getBoundingClientRect().right, width: element.getBoundingClientRect().width, scrollWidth: element.scrollWidth, clientWidth: element.clientWidth, overflow: getComputedStyle(element).overflow})), elements: [...document.querySelectorAll("body *")].filter((element) => {const rect = element.getBoundingClientRect(); return rect.left < -1 || rect.right > window.innerWidth + 1 || element.scrollWidth > element.clientWidth + 1}).map((element) => ({tag: element.tagName, class: element.className, left: element.getBoundingClientRect().left, right: element.getBoundingClientRect().right, width: element.getBoundingClientRect().width, scrollWidth: element.scrollWidth, clientWidth: element.clientWidth}))})`))
		if evalErr != nil {
			t.Errorf("profile has horizontal overflow at 375x812 (diagnostic failed: %v)", evalErr)
		} else {
			t.Errorf("profile has horizontal overflow at 375x812: %s", overflowDetails)
		}
	}
	cancel()
	var consoleErrors []string
	for message, err := range consoleMessages {
		if err != nil {
			break
		}
		if message.IsException() || message.Type == chromedp.ConsoleError {
			consoleErrors = append(consoleErrors, message.String())
		}
	}
	var failedRequests []string
	for event, err := range requestFailures {
		if err != nil {
			break
		}
		failedRequests = append(failedRequests, event.ErrorText)
	}
	if len(consoleErrors) > 0 {
		t.Errorf("browser console errors: %s", strings.Join(consoleErrors, "; "))
	}
	if len(failedRequests) > 0 {
		t.Errorf("failed browser requests: %s", strings.Join(failedRequests, "; "))
	}
}

func TestTier3ComponentGalleryThemesDirectionsAndResponsiveLayout(t *testing.T) {
	if operatorToken == "" {
		t.Fatal("operator token is required for the protected component gallery")
	}

	for _, theme := range []string{"dark", "light"} {
		for _, direction := range []string{"ltr", "rtl"} {
			for _, width := range []int64{320, 768, 1280} {
				name := fmt.Sprintf("%s/%s/%d", theme, direction, width)
				t.Run(name, func(t *testing.T) {
					ctx, cancel := newBrowserContext(t, false)
					defer cancel()
					if _, err := chromedp.Call(ctx, network.Enable, network.EnableParams{}); err != nil {
						t.Fatal(err)
					}
					if _, err := chromedp.Call(ctx, network.SetExtraHTTPHeaders, network.SetExtraHTTPHeadersParams{Headers: network.Headers{"Authorization": "Bearer " + operatorToken}}); err != nil {
						t.Fatalf("set operator authorization header: %v", err)
					}
					if err := chromedp.Do(ctx,
						chromedp.EmulateViewport(width, 900),
						chromedp.Navigate(fmt.Sprintf("%s/debug/components?theme=%s&dir=%s&embedded=1", browserBaseURL, theme, direction)),
						chromedp.WaitReady("body"),
					); err != nil {
						t.Fatalf("navigate to component gallery: %v", err)
					}
					var layout struct {
						Overflow         bool   `json:"overflow"`
						Theme            string `json:"theme"`
						Direction        string `json:"direction"`
						ResultCount      int    `json:"resultCount"`
						CurrentPageCount int    `json:"currentPageCount"`
					}
					layoutJSON, err := chromedp.Run(ctx, chromedp.Evaluate[string](`JSON.stringify({
						overflow: document.documentElement.scrollWidth > window.innerWidth,
						theme: document.documentElement.dataset.theme,
						direction: document.documentElement.dir,
						resultCount: document.querySelectorAll('.result-list .result-item').length,
						currentPageCount: document.querySelectorAll('.pagination-link[aria-current="page"]').length
					})`))
					if err != nil {
						t.Fatalf("read component gallery layout: %v", err)
					}
					if err := json.Unmarshal([]byte(layoutJSON), &layout); err != nil {
						t.Fatalf("decode component gallery layout: %v", err)
					}
					if layout.Overflow {
						t.Errorf("component gallery overflows at %dpx", width)
					}
					if layout.Theme != theme || layout.Direction != direction {
						t.Errorf("gallery theme/direction = %s/%s, want %s/%s", layout.Theme, layout.Direction, theme, direction)
					}
					if layout.ResultCount != 1 || layout.CurrentPageCount != 3 {
						t.Errorf("gallery results/current pages = %d/%d, want 1/3", layout.ResultCount, layout.CurrentPageCount)
					}
				})
			}
		}
	}
}

func TestTier3ComponentGalleryStateMatrix(t *testing.T) {
	if operatorToken == "" {
		t.Fatal("operator token is required for the protected component gallery")
	}

	for _, theme := range []string{"dark", "light"} {
		for _, direction := range []string{"ltr", "rtl"} {
			name := fmt.Sprintf("%s/%s", theme, direction)
			t.Run(name, func(t *testing.T) {
				ctx, cancel := newBrowserContext(t, false)
				defer cancel()
				if _, err := chromedp.Call(ctx, network.Enable, network.EnableParams{}); err != nil {
					t.Fatal(err)
				}
				if _, err := chromedp.Call(ctx, network.SetExtraHTTPHeaders, network.SetExtraHTTPHeadersParams{Headers: network.Headers{"Authorization": "Bearer " + operatorToken}}); err != nil {
					t.Fatalf("set operator authorization header: %v", err)
				}
				if err := chromedp.Do(ctx,
					chromedp.EmulateViewport(320, 900),
					chromedp.Navigate(fmt.Sprintf("%s/debug/components?theme=%s&dir=%s&embedded=1", browserBaseURL, theme, direction)),
					chromedp.WaitReady("body"),
					chromedp.Focus(`dialog[data-matrix-component="modal"] .btn-primary`),
				); err != nil {
					t.Fatalf("open and exercise component gallery: %v", err)
				}

				matrix := struct {
					Coverage                 map[string][]string `json:"coverage"`
					Overflow                 bool                `json:"overflow"`
					Theme                    string              `json:"theme"`
					Direction                string              `json:"direction"`
					DialogModal              bool                `json:"dialogModal"`
					DialogFocusInside        bool                `json:"dialogFocusInside"`
					DialogBackdrop           string              `json:"dialogBackdrop"`
					PopoverOpen              bool                `json:"popoverOpen"`
					IndeterminateCheckbox    bool                `json:"indeterminateCheckbox"`
					ReadOnlySelectHasValue   bool                `json:"readOnlySelectHasValue"`
					InvalidFieldsHaveMessage bool                `json:"invalidFieldsHaveMessage"`
					HiddenSinglePageOmitted  bool                `json:"hiddenSinglePageOmitted"`
					LongTitleWraps           bool                `json:"longTitleWraps"`
					LongURLWraps             bool                `json:"longURLWraps"`
					LoadingWidths            []float64           `json:"loadingWidths"`
					UnstyledStates           []string            `json:"unstyledStates"`
				}{
					Coverage: make(map[string][]string),
				}
				matrixJSON, err := chromedp.Run(ctx, chromedp.Evaluate[string](`JSON.stringify((() => {
					const coverage = {};
					const unstyledStates = [];
					for (const animation of document.getAnimations()) animation.cancel();
					const read = (selector) => document.querySelector(selector);
					const computed = (element) => getComputedStyle(element);
					const defaultSpecimen = (component, size) => document.querySelector('[data-matrix-component="' + component + '"][data-matrix-size="' + size + '"][data-matrix-state="default"]') || document.querySelector('[data-matrix-component="' + component + '"][data-matrix-state="default"]');
					const changedFromDefault = (element, component, size, property) => {
						const baseline = defaultSpecimen(component, size);
						return Boolean(baseline && computed(element)[property] !== computed(baseline)[property]);
					};
					const hasFocusStyle = (element) => {
						const current = computed(element);
						return current.boxShadow !== 'none' || current.outlineStyle !== 'none';
					};
					const visible = (element) => element.getClientRects().length > 0 && computed(element).display !== 'none';
					const stateIsStyled = (element, component, size, state) => {
						const current = computed(element);
						const field = element.matches('.input') ? element : element.querySelector('.input');
						const control = element.matches('input,select,textarea,button') ? element : element.querySelector('input,select,textarea,button');
						const disabled = (candidate) => Boolean(candidate && candidate.disabled && Number.parseFloat(computed(candidate).opacity) < 1);
						const track = element.querySelector('.toggle-track');
						const checkbox = element.matches('.check-box') ? element : element.querySelector('.check-box');
						switch (component) {
						case 'button':
							if (state === 'default') return visible(element) && current.borderStyle !== 'none' && current.minHeight !== '0px';
							if (state === 'hover') return changedFromDefault(element, component, size, 'backgroundColor');
							if (state === 'active') return current.transform !== 'none';
							if (state === 'focus-visible') return hasFocusStyle(element);
							if (state === 'disabled') return disabled(element);
							if (state === 'loading') return element.getAttribute('aria-busy') === 'true' && getComputedStyle(element, '::before').content !== 'none' && Number.parseFloat(current.minWidth) > 0;
							break;
						case 'link':
							if (state === 'default') return visible(element) && current.color !== '' && current.textDecorationLine !== 'none';
							if (state === 'hover') return changedFromDefault(element, component, size, 'backgroundColor');
							if (state === 'focus-visible') return hasFocusStyle(element);
							if (state === 'current-page') return element.getAttribute('aria-current') === 'page' && current.textDecorationLine !== 'none';
							break;
						case 'input': case 'select': case 'textarea':
							if (!field) return false;
						if (state === 'default') return visible(field) && computed(field).borderStyle !== 'none';
							if (state === 'hover') return changedFromDefault(field, component, size, 'borderColor') || changedFromDefault(field, component, size, 'backgroundColor');
							if (state === 'focus') return hasFocusStyle(field);
							if (state === 'invalid') return field.getAttribute('aria-invalid') === 'true' && field.getAttribute('aria-describedby') && document.getElementById(field.getAttribute('aria-describedby')) && changedFromDefault(field, component, size, 'borderColor');
							if (state === 'disabled') return disabled(field);
							if (state === 'read-only') return field.readOnly && changedFromDefault(field, component, size, 'backgroundColor');
							break;
						case 'toggle':
							if (!track || !control) return false;
							if (state === 'off') return !control.checked && computed(track).borderStyle !== 'none';
							if (state === 'on') {
								const offTrack = document.querySelector('[data-matrix-component="toggle"][data-matrix-size="' + size + '"][data-matrix-state="off"] .toggle-track');
								return control.checked && offTrack && computed(track).backgroundColor !== computed(offTrack).backgroundColor && element.querySelector('.toggle-thumb').getClientRects().length > 0;
							}
							if (state === 'focus-visible') return hasFocusStyle(track);
							if (state === 'disabled-off' || state === 'disabled-on') return control.disabled && Number.parseFloat(computed(track).opacity) < 1;
							break;
						case 'checkbox': case 'radio':
							if (!checkbox) return false;
							if (state === 'off') return !checkbox.checked && computed(checkbox).accentColor !== 'auto';
							if (state === 'on') return checkbox.checked && computed(checkbox).accentColor !== 'auto';
							if (state === 'focus-visible') return hasFocusStyle(checkbox);
							if (state === 'disabled-off' || state === 'disabled-on') return disabled(checkbox);
							if (state === 'indeterminate') return checkbox.indeterminate && computed(checkbox).accentColor !== 'auto';
							break;
						case 'tile':
							if (state === 'default') return visible(element) && current.borderStyle !== 'none';
							if (state === 'hover') return changedFromDefault(element, component, size, 'backgroundColor');
							if (state === 'selected') return element.getAttribute('aria-checked') === 'true' && current.boxShadow !== 'none';
							if (state === 'focus-visible') return hasFocusStyle(element);
							if (state === 'disabled') return disabled(element);
							break;
						case 'badge': case 'status': {
							if (!visible(element) || element.dataset.matrixState !== state || element.textContent.trim().length === 0 || current.color === '' || current.backgroundColor === '') return false;
							if (state === 'neutral') return true;
							const neutral = document.querySelector('[data-matrix-component="' + component + '"][data-matrix-size="' + size + '"][data-matrix-state="neutral"]');
							return Boolean(neutral && (current.color !== computed(neutral).color || current.backgroundColor !== computed(neutral).backgroundColor));
						}
						case 'alert':
							if (!visible(element) || !element.classList.contains('alert-' + state) || element.textContent.trim().length === 0 || (element.getAttribute('role') !== 'status' && element.getAttribute('role') !== 'alert') || current.borderInlineStartStyle === 'none') return false;
							if (state === 'info') return true;
							const infoAlert = document.querySelector('[data-matrix-component="alert"][data-matrix-state="info"]');
							return Boolean(infoAlert && (current.borderInlineStartColor !== computed(infoAlert).borderInlineStartColor || current.backgroundColor !== computed(infoAlert).backgroundColor));
						case 'toast':
							if (state === 'closing') return element.classList.contains('toast-removing') && Number.parseFloat(current.opacity) < 1 && current.transform !== 'none';
							if (!visible(element) || !element.classList.contains('toast-' + state) || !element.querySelector('.toast-icon') || !element.querySelector('.toast-message') || current.borderInlineStartStyle === 'none') return false;
							if (state === 'info') return true;
							const infoToast = document.querySelector('[data-matrix-component="toast"][data-matrix-state="info"]');
							return Boolean(infoToast && current.borderInlineStartColor !== computed(infoToast).borderInlineStartColor);
						case 'table':
							if (current.overflowX !== 'auto') return false;
							if (state === 'empty') return Boolean(element.querySelector('.empty-state')) || element.querySelectorAll('tbody tr').length === 1;
							if (state === 'one') return element.querySelectorAll('tbody tr').length === 1 && Boolean(element.querySelector('caption'));
							if (state === 'many') return element.querySelectorAll('tbody tr').length >= 3;
							if (state === 'sorted') return Boolean(element.querySelector('th[aria-sort]')) && computed(element.querySelector('th[aria-sort]')).cursor === 'pointer';
							break;
						case 'modal':
							if (state === 'open') return visible(element) && current.borderStyle !== 'none' && current.backgroundColor !== 'rgba(0, 0, 0, 0)';
							if (state === 'closing') return Number.parseFloat(current.opacity) < 1 && current.transform !== 'none';
							if (state === 'focus-trapped') return element.matches('dialog:modal');
							if (state === 'backdrop') return element.matches('dialog:modal') && getComputedStyle(element, '::backdrop').backgroundColor !== 'rgba(0, 0, 0, 0)';
							break;
						case 'popover':
							if (state === 'open') return visible(element) && (element.matches(':popover-open') || current.borderStyle !== 'none');
							if (state === 'closing') return Number.parseFloat(current.opacity) < 1 && current.transform !== 'none';
							break;
						case 'hub':
							if (state === 'default') return visible(element) && current.borderStyle !== 'none';
							if (state === 'hover') return changedFromDefault(element, component, size, 'backgroundColor');
							if (state === 'focus-visible') return hasFocusStyle(element);
							break;
						case 'search-form': return visible(element) && current.display === 'grid' && current.width !== '0px';
						case 'search-submit':
							if (state === 'ready') return visible(element) && current.borderStyle !== 'none';
							if (state === 'disabled') return disabled(element);
							if (state === 'submitting') return element.getAttribute('aria-busy') === 'true' && element.getAttribute('aria-disabled') === 'true' && getComputedStyle(element, '::before').content !== 'none';
							break;
						case 'search-query': return state === 'invalid' && element.getAttribute('aria-invalid') === 'true' && Boolean(document.getElementById(element.getAttribute('aria-describedby'))) && changedFromDefault(element, 'input', size, 'borderColor');
						case 'filter-bar': return current.display === 'flex' && visible(element);
						case 'search-results': return element.classList.contains('empty-state') && current.display === 'grid' && element.textContent.trim().length > 0;
						case 'result-item':
							if (state === 'default') return visible(element) && current.borderStyle !== 'none';
							if (state === 'hover') return changedFromDefault(element, component, size, 'borderColor');
							if (state === 'focus-visible') return hasFocusStyle(element);
							if (state === 'long-title') return computed(element).overflowWrap === 'anywhere' && element.textContent.trim().length > 40;
							if (state === 'long-url') return computed(element).overflowWrap === 'anywhere' && element.textContent.trim().length > 40;
							break;
						case 'pagination':
							if (state === 'first') return Boolean(element.querySelector('[aria-disabled="true"]')) && Number.parseFloat(computed(element.querySelector('[aria-disabled="true"]')).opacity) < 1;
							if (state === 'middle') return Boolean(element.querySelector('[aria-current="page"]')) && current.display === 'flex';
							if (state === 'last') return Boolean(element.querySelector('[aria-disabled="true"]')) && Number.parseFloat(computed(element.querySelector('[aria-disabled="true"]')).opacity) < 1;
							if (state === 'one-page-not-shown') return element.hidden && current.display === 'none';
							if (state === 'focus-visible') return hasFocusStyle(element);
							break;
						case 'tag':
							if (state === 'default') return visible(element) && current.borderStyle !== 'none';
							if (state === 'hover') return changedFromDefault(element, component, size, 'backgroundColor');
							if (state === 'focus-visible') return hasFocusStyle(element);
							if (state === 'removable') return element.classList.contains('tag--removable') && element.querySelector('form[action="#"] button[type="button"]');
							break;
						case 'stat': {
							const value = element.querySelector('.stat-value');
							if (!value || computed(value).overflowWrap !== 'anywhere') return false;
							return state === 'short-value' ? value.textContent.trim().length <= 4 : value.textContent.trim().length > 4;
						}
						case 'progress':
							return computed(element).accentColor !== 'auto' && (state === 'indeterminate' ? element.matches(':indeterminate') : element.value > 0 && element.value < element.max);
					}
					return false;
				};
					for (const element of document.querySelectorAll('[data-matrix-component]')) {
						const component = element.dataset.matrixComponent;
						const size = element.dataset.matrixSize || element.closest('[data-matrix-size]')?.dataset.matrixSize || 'md';
						const key = component + '/' + size;
						const states = new Set((element.dataset.matrixStates || '').split(' ').filter(Boolean));
						if (element.dataset.matrixState) states.add(element.dataset.matrixState);
						coverage[key] = [...new Set([...(coverage[key] || []), ...states])];
						for (const state of states) {
							if (!stateIsStyled(element, component, size, state)) unstyledStates.push(key + '/' + state + ' (' + element.tagName.toLowerCase() + ')');
						}
					}
					const result = read('.result-list .result-title');
					const description = read('.result-list .result-desc');
					const dialog = read('dialog[data-matrix-component="modal"]');
					const invalid = [...document.querySelectorAll('[data-matrix-state="invalid"]')];
					return {
						coverage,
						unstyledStates,
						overflow: document.documentElement.scrollWidth > window.innerWidth,
						theme: document.documentElement.dataset.theme,
						direction: document.documentElement.dir,
						dialogModal: dialog.matches(':modal'),
						dialogFocusInside: dialog.contains(document.activeElement),
						dialogBackdrop: getComputedStyle(dialog, '::backdrop').backgroundColor,
						popoverOpen: read('[data-matrix-component="popover"][popover]').matches(':popover-open'),
						indeterminateCheckbox: read('[data-matrix-component="checkbox"][data-matrix-state="indeterminate"] input').indeterminate,
						readOnlySelectHasValue: read('[data-matrix-component="select"][data-matrix-state="read-only"][readonly]').value === 'Public profile' && Boolean(read('input[type="hidden"][name="matrix-select-md"]')),
						invalidFieldsHaveMessage: invalid.length > 0 && invalid.every((field) => field.getAttribute('aria-describedby') && document.getElementById(field.getAttribute('aria-describedby'))),
						hiddenSinglePageOmitted: read('[data-matrix-state="one-page-not-shown"]').hidden,
						longTitleWraps: result.scrollWidth <= result.clientWidth,
						longURLWraps: description.scrollWidth <= description.clientWidth,
						loadingWidths: [...document.querySelectorAll('[data-matrix-component="button"][data-matrix-state="loading"]')].map((element) => Number.parseFloat(getComputedStyle(element).minWidth)),
					};
				})())`))
				if err != nil {
					t.Fatalf("read component state matrix: %v", err)
				}
				if err := json.Unmarshal([]byte(matrixJSON), &matrix); err != nil {
					t.Fatalf("decode component state matrix: %v", err)
				}

				required := map[string][]string{
					"button/sm":         {"default", "hover", "active", "focus-visible", "disabled", "loading"},
					"button/md":         {"default", "hover", "active", "focus-visible", "disabled", "loading"},
					"button/lg":         {"default", "hover", "active", "focus-visible", "disabled", "loading"},
					"button/xl":         {"default", "hover", "active", "focus-visible", "disabled", "loading"},
					"link/md":           {"default", "hover", "focus-visible", "current-page"},
					"hub/md":            {"default", "hover", "focus-visible"},
					"input/sm":          {"default", "hover", "focus", "invalid", "disabled", "read-only"},
					"input/md":          {"default", "hover", "focus", "invalid", "disabled", "read-only"},
					"input/lg":          {"default", "hover", "focus", "invalid", "disabled", "read-only"},
					"select/sm":         {"default", "hover", "focus", "invalid", "disabled", "read-only"},
					"select/md":         {"default", "hover", "focus", "invalid", "disabled", "read-only"},
					"select/lg":         {"default", "hover", "focus", "invalid", "disabled", "read-only"},
					"textarea/sm":       {"default", "hover", "focus", "invalid", "disabled", "read-only"},
					"textarea/md":       {"default", "hover", "focus", "invalid", "disabled", "read-only"},
					"textarea/lg":       {"default", "hover", "focus", "invalid", "disabled", "read-only"},
					"toggle/sm":         {"off", "on", "focus-visible", "disabled-off", "disabled-on"},
					"toggle/md":         {"off", "on", "focus-visible", "disabled-off", "disabled-on"},
					"toggle/lg":         {"off", "on", "focus-visible", "disabled-off", "disabled-on"},
					"checkbox/md":       {"off", "on", "focus-visible", "disabled-off", "disabled-on", "indeterminate"},
					"radio/md":          {"off", "on", "focus-visible", "disabled-off", "disabled-on"},
					"tile/sm":           {"default", "hover", "selected", "focus-visible", "disabled"},
					"tile/md":           {"default", "hover", "selected", "focus-visible", "disabled"},
					"tile/lg":           {"default", "hover", "selected", "focus-visible", "disabled"},
					"tile/xl":           {"default", "hover", "selected", "focus-visible", "disabled"},
					"badge/sm":          {"ok", "warning", "error", "info", "neutral"},
					"badge/md":          {"ok", "warning", "error", "info", "neutral"},
					"badge/lg":          {"ok", "warning", "error", "info", "neutral"},
					"status/md":         {"ok", "warning", "error", "info", "neutral"},
					"alert/md":          {"info", "success", "warning", "error"},
					"toast/md":          {"success", "info", "warning", "error", "closing"},
					"table/md":          {"empty", "one", "many", "sorted"},
					"table/sm":          {"empty", "one", "many", "sorted"},
					"modal/md":          {"open", "closing", "focus-trapped", "backdrop"},
					"popover/md":        {"open", "closing"},
					"search-form/md":    {"default"},
					"search-submit/md":  {"ready", "disabled", "submitting"},
					"search-query/md":   {"invalid"},
					"filter-bar/md":     {"default"},
					"search-results/md": {"no-results"},
					"result-item/md":    {"default", "hover", "focus-visible", "long-title", "long-url"},
					"pagination/md":     {"first", "middle", "last", "one-page-not-shown", "focus-visible"},
					"tag/md":            {"default", "hover", "focus-visible", "removable"},
					"stat/md":           {"short-value", "long-value"},
					"progress/sm":       {"determinate", "indeterminate"},
					"progress/md":       {"determinate", "indeterminate"},
					"progress/lg":       {"determinate", "indeterminate"},
				}
				for key, states := range required {
					found := make(map[string]bool, len(matrix.Coverage[key]))
					for _, state := range matrix.Coverage[key] {
						found[state] = true
					}
					for _, state := range states {
						if !found[state] {
							t.Errorf("component state matrix %s is missing state %q", key, state)
						}
					}
				}
				if matrix.Overflow {
					t.Error("component state matrix overflows at 320px")
				}
				if matrix.Theme != theme || matrix.Direction != direction {
					t.Errorf("matrix theme/direction = %s/%s, want %s/%s", matrix.Theme, matrix.Direction, theme, direction)
				}
				if !matrix.DialogModal || !matrix.DialogFocusInside || matrix.DialogBackdrop == "" || matrix.DialogBackdrop == "rgba(0, 0, 0, 0)" {
					t.Errorf("dialog modal/focus/backdrop state = %t/%t/%q", matrix.DialogModal, matrix.DialogFocusInside, matrix.DialogBackdrop)
				}
				if !matrix.PopoverOpen || !matrix.IndeterminateCheckbox || !matrix.ReadOnlySelectHasValue || !matrix.InvalidFieldsHaveMessage || !matrix.HiddenSinglePageOmitted {
					t.Errorf("native component states: popover=%t indeterminate=%t readonly_select=%t invalid_messages=%t one_page_hidden=%t", matrix.PopoverOpen, matrix.IndeterminateCheckbox, matrix.ReadOnlySelectHasValue, matrix.InvalidFieldsHaveMessage, matrix.HiddenSinglePageOmitted)
				}
				if !matrix.LongTitleWraps || !matrix.LongURLWraps {
					t.Errorf("result text overflows: title_wraps=%t url_wraps=%t", matrix.LongTitleWraps, matrix.LongURLWraps)
				}
				for index, width := range matrix.LoadingWidths {
					if width <= 0 {
						t.Errorf("loading button %d has no held minimum width", index)
					}
				}
				for _, state := range matrix.UnstyledStates {
					t.Errorf("component state %s has no appropriate computed style", state)
				}
			})
		}
	}
}

func TestTier3ServiceWorkerRecoversFromPreviousBuildAndOfflineRestart(t *testing.T) {
	currentWorkerResponse, err := http.Get(baseURL + "/sw.js")
	if err != nil {
		t.Fatal(err)
	}
	currentWorker, err := io.ReadAll(currentWorkerResponse.Body)
	if closeErr := currentWorkerResponse.Body.Close(); closeErr != nil {
		t.Errorf("close current service worker response: %v", closeErr)
	}
	if err != nil {
		t.Fatal(err)
	}
	stampMatch := regexp.MustCompile(`CACHE_VERSION = '([^']+)'`).FindSubmatch(currentWorker)
	if len(stampMatch) != 2 {
		t.Fatal("current service worker has no build stamp")
	}
	currentStamp := string(stampMatch[1])
	previousStamp := "previous-" + currentStamp
	previousWorker := bytes.Replace(currentWorker, stampMatch[1], []byte(previousStamp), 1)
	if bytes.Equal(previousWorker, currentWorker) {
		t.Fatal("could not create previous-build service worker")
	}

	target, err := url.Parse(baseURL)
	if err != nil {
		t.Fatalf("parse server URL: %v", err)
	}
	servePreviousWorker := atomic.Bool{}
	servePreviousWorker.Store(true)
	proxy := httputil.NewSingleHostReverseProxy(target)
	director := proxy.Director
	proxy.Director = func(request *http.Request) {
		browserHostHeader := request.Host
		director(request)
		request.Host = browserHostHeader
	}
	proxyHandler := http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/sw.js" && servePreviousWorker.Load() {
			w.Header().Set("Cache-Control", "no-cache")
			w.Header().Set("Content-Type", "application/javascript")
			w.Header().Set("Service-Worker-Allowed", "/")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(previousWorker)
			return
		}
		proxy.ServeHTTP(w, request)
	})
	listener, err := net.Listen("tcp", fmt.Sprintf(":%d", browserProxyPort))
	if err != nil {
		t.Fatalf("listen for E2E service worker proxy: %v", err)
	}
	proxyServer := &http.Server{Handler: proxyHandler, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = proxyServer.Serve(listener) }()
	t.Cleanup(func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = proxyServer.Shutdown(shutdownCtx)
	})
	proxyURL := fmt.Sprintf("http://%s:%d", browserBaseURLHost(), listener.Addr().(*net.TCPAddr).Port)
	profileURL := proxyURL + "/" + profileSlug

	ctx, _ := newBrowserContext(t, false)
	if _, err := chromedp.Call(ctx, page.AddScriptToEvaluateOnNewDocument, page.AddScriptToEvaluateOnNewDocumentParams{
		Source: `Object.defineProperty(navigator, 'standalone', { configurable: true, value: location.search.includes('installed=1') });`,
	}); err != nil {
		t.Fatalf("configure installed-app E2E mode: %v", err)
	}
	installedURL := profileURL + "?installed=1"
	if err := chromedp.Do(ctx, chromedp.Navigate(installedURL), chromedp.WaitReady("body")); err != nil {
		t.Fatalf("load site with previous-build worker: %v", err)
	}
	waitForBrowserCondition(t, ctx, `navigator.serviceWorker.controller && caches.keys().then(names => names.some(name => name.includes(`+fmt.Sprintf("%q", previousStamp)+`)))`, "previous service worker and cache install")

	servePreviousWorker.Store(false)
	if _, err := chromedp.Run(ctx, chromedp.Evaluate[any](`navigator.serviceWorker.ready.then(registration => registration.update())`)); err != nil {
		t.Fatalf("request current service worker update: %v", err)
	}
	waitForBrowserCondition(t, ctx, `navigator.serviceWorker.getRegistration().then(registration => Boolean(registration && registration.waiting))`, "current worker to finish installing")
	if err := chromedp.Do(ctx, chromedp.Navigate(installedURL), chromedp.WaitReady("body")); err != nil {
		t.Fatalf("reload site with waiting current worker: %v", err)
	}
	waitForBrowserCondition(t, ctx, `navigator.serviceWorker.controller && caches.keys().then(names => names.includes(`+fmt.Sprintf("%q", "cassocial-cache-"+currentStamp)+`) && names.filter(name => name.startsWith('cassocial-cache-')).every(name => name === `+fmt.Sprintf("%q", "cassocial-cache-"+currentStamp)+`))`, "current worker cache and removal of previous-build caches")
	var loadedStamp string
	loadedStamp, err = chromedp.Run(ctx, chromedp.Evaluate[string](`document.querySelector('meta[name="build-stamp"]')?.content || ''`))
	if err != nil {
		t.Fatalf("read loaded page build stamp: %v", err)
	}
	if loadedStamp != currentStamp {
		t.Fatalf("loaded HTML build stamp = %q, want current stamp %q", loadedStamp, currentStamp)
	}
	var appURL string
	appURL, err = chromedp.Run(ctx, chromedp.Evaluate[string](`Array.from(document.scripts).find(script => script.src.includes('/static/js/app.js'))?.src || ''`))
	if err != nil {
		t.Fatalf("read loaded app.js URL: %v", err)
	}
	if !strings.Contains(appURL, "?v="+currentStamp) && !strings.Contains(appURL, "&v="+currentStamp) {
		t.Fatalf("loaded app.js URL %q does not use build stamp %q", appURL, currentStamp)
	}
	if err := chromedp.Do(ctx, chromedp.Navigate(installedURL), chromedp.WaitReady("body")); err != nil {
		t.Fatalf("load site a second time with the current worker: %v", err)
	}
	waitForBrowserCondition(t, ctx, `document.querySelector('meta[name="build-stamp"]')?.content === `+fmt.Sprintf("%q", currentStamp), "current HTML and app build stamp on repeated load")
	var pageHasError bool
	pageHasError, err = chromedp.Run(ctx, chromedp.Evaluate[bool](`/offline|site not responding|error occurred/i.test(document.body.innerText)`))
	if err != nil {
		t.Fatalf("inspect repeated-load page: %v", err)
	}
	if pageHasError {
		t.Fatal("repeated load displayed an offline or error page")
	}

	if _, err := chromedp.Call(ctx, network.Enable, network.EnableParams{}); err != nil {
		t.Fatalf("enable browser network controls: %v", err)
	}
	if _, err := chromedp.Call(ctx, network.OverrideNetworkState, network.OverrideNetworkStateParams{Offline: true}); err != nil {
		t.Fatalf("take browser offline: %v", err)
	}
	if err := chromedp.Do(ctx, chromedp.Navigate(installedURL)); err != nil {
		t.Fatalf("load offline fallback page: %v", err)
	}
	time.Sleep(10 * time.Second)
	if _, err := chromedp.Call(ctx, network.OverrideNetworkState, network.OverrideNetworkStateParams{}); err != nil {
		t.Fatalf("restore browser network: %v", err)
	}
	waitForBrowserCondition(t, ctx, `document.querySelector('meta[name="build-stamp"]')?.content === `+fmt.Sprintf("%q", currentStamp)+` && document.body.innerText.includes(`+fmt.Sprintf("%q", profileName)+`)`, "automatic recovery after connectivity returns")

	servePreviousWorker.Store(true)
	normalTabCtx, _ := newIsolatedBrowserContext(t)
	if _, err := chromedp.Call(normalTabCtx, page.AddScriptToEvaluateOnNewDocument, page.AddScriptToEvaluateOnNewDocumentParams{
		Source: `Object.defineProperty(navigator, 'standalone', { configurable: true, value: location.search.includes('installed=1') });`,
	}); err != nil {
		t.Fatalf("configure ordinary-tab installed-app state: %v", err)
	}
	if err := chromedp.Do(normalTabCtx, chromedp.Navigate(installedURL), chromedp.WaitReady("body")); err != nil {
		t.Fatalf("install previous worker before ordinary-tab visit: %v", err)
	}
	waitForBrowserCondition(t, normalTabCtx, `navigator.serviceWorker.controller && caches.keys().then(names => names.some(name => name.includes(`+fmt.Sprintf("%q", previousStamp)+`)))`, "previous worker in second browser context")
	if _, err := chromedp.Run(normalTabCtx, chromedp.Evaluate[any](`navigator.serviceWorker.register('/sw.js', { scope: '/isolated/' }).then(registration => navigator.serviceWorker.ready)`)); err != nil {
		t.Fatalf("register an unrelated service worker scope: %v", err)
	}
	waitForBrowserCondition(t, normalTabCtx, `navigator.serviceWorker.getRegistrations().then(registrations => registrations.some(registration => new URL(registration.scope).pathname === '/isolated/' && registration.active))`, "unrelated service worker scope to activate")
	normalTabURL := profileURL + "?installed=0"
	if err := chromedp.Do(normalTabCtx, chromedp.Navigate(normalTabURL), chromedp.WaitReady("body")); err != nil {
		t.Fatalf("load site in an ordinary browser tab: %v", err)
	}
	waitForBrowserCondition(t, normalTabCtx, `navigator.serviceWorker.getRegistrations().then(registrations => registrations.length === 1 && new URL(registrations[0].scope).pathname === '/isolated/')`, "ordinary tab unregistering only the application's root worker")
	waitForBrowserCondition(t, normalTabCtx, `caches.keys().then(names => !names.some(name => name.startsWith('cassocial-')))`, "ordinary tab deleting project caches")
}

func browserBaseURLHost() string {
	parsed, err := url.Parse(browserBaseURL)
	if err != nil || parsed.Hostname() == "" {
		return "127.0.0.1"
	}
	return parsed.Hostname()
}

func waitForBrowserCondition(t *testing.T, ctx context.Context, expression, description string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		satisfied, err := chromedp.Run(ctx, chromedp.Evaluate[bool](expression, chromedp.EvalAwaitPromise))
		if err == nil && satisfied {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	diagnostic, err := chromedp.Run(ctx, chromedp.Evaluate[string](`(async () => {
		const registrations = 'serviceWorker' in navigator ? await navigator.serviceWorker.getRegistrations() : [];
		const cacheNames = 'caches' in window ? await caches.keys() : [];
		return JSON.stringify({
			origin: location.origin,
			secure: window.isSecureContext,
			serviceWorker: 'serviceWorker' in navigator,
			standalone: navigator.standalone === true,
			controller: 'serviceWorker' in navigator && Boolean(navigator.serviceWorker.controller),
			registrations: registrations.map(registration => ({scope: registration.scope, active: registration.active && registration.active.state, installing: registration.installing && registration.installing.state, waiting: registration.waiting && registration.waiting.state})),
			caches: cacheNames,
			appScript: Boolean(document.querySelector('script[src*="/static/js/app.js"]'))
		});
	})()`, chromedp.EvalAwaitPromise))
	if err != nil {
		diagnostic = "browser state unavailable: " + err.Error()
	}
	t.Fatalf("timed out waiting for browser condition: %s (browser state: %s)", description, diagnostic)
}
