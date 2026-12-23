package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	commonI18n "github.com/webappsgo/cassocial/src/common/i18n"
	commonoutput "github.com/webappsgo/cassocial/src/common/output"
	"github.com/webappsgo/cassocial/src/common/shell"
	"github.com/webappsgo/cassocial/src/common/terminal"
	"github.com/webappsgo/cassocial/src/config"
	"golang.org/x/term"
	"gopkg.in/yaml.v3"
)

// sharedFlags lists the top-level long flags offered to --shell completions.
var sharedFlags = []string{
	"--help", "--version", "--color", "--lang", "--shell", "--debug",
	"--server", "--token", "--token-file", "--config", "--user", "--output", "--update",
}

// Build info - set via -ldflags at build time
var (
	Version      = "dev"
	CommitID     = "unknown"
	BuildEpoch   = "0"
	BuildDate    = "unknown"
	OfficialSite = "" // Empty = users must use --server flag
)

func init() {
	BuildDate = buildDateFromEpoch(BuildEpoch)
}

func buildDateFromEpoch(value string) string {
	epoch, err := strconv.ParseInt(value, 10, 64)
	if err != nil || epoch <= 0 {
		return "unknown"
	}
	return time.Unix(epoch, 0).UTC().Format(time.RFC3339)
}

// projectName is the hardcoded internal project name (never changes even if binary is renamed)
const projectName = "cassocial"

const internalOrg = "casapps"

const projectOrg = "webappsgo"

const internalName = "cassocial"

func main() {
	os.Exit(runCLI(os.Args[1:]))
}

// runCLI parses args and executes the appropriate action, returning an exit code.
// Extracted from main() so it can be tested without exec side-effects.
func runCLI(args []string) int {
	if shell.HelpRequested(args) {
		if err := shell.PrintHelp(filepath.Base(os.Args[0]), os.Stdout); err != nil {
			return 1
		}
		return 0
	}
	fs := flag.NewFlagSet(filepath.Base(os.Args[0]), flag.ContinueOnError)

	var (
		showHelp     = fs.Bool("help", false, "Show help information")
		showHelpS    = fs.Bool("h", false, "Show help information")
		showVersion  = fs.Bool("version", false, "Show version information")
		showVersionS = fs.Bool("v", false, "Show version information")

		// Output control flags (PART 8 — NON-NEGOTIABLE)
		colorMode = fs.String("color", "auto", "Color output mode (auto|on|off)")
		output    = fs.String("output", "", "Output format (table|json|plain)")
		lang      = fs.String("lang", "", "Language code (e.g. en, es, fr); auto-detected from LANG env var")
		debug     = fs.Bool("debug", false, "Enable debug output")
		shellCmd  = fs.String("shell", "", "Shell integration command (completions|init) [SHELL]")

		server     = fs.String("server", "", "Server URL")
		token      = fs.String("token", "", "API token for authentication")
		tokenFile  = fs.String("token-file", "", "Read token from file")
		configFile = fs.String("config", "", "Load client configuration from file")
		user       = fs.String("user", "", "Target user context (@name or name)")
		updateMode = fs.String("update", "", "Check or install a CLI update (check|yes)")
	)

	if err := fs.Parse(args); err != nil {
		return 2
	}
	outputSet := false
	fs.Visit(func(parsed *flag.Flag) {
		if parsed.Name == "output" {
			outputSet = true
		}
	})

	// Apply language preference (auto-detect from LANG env if not set)
	if *lang == "" {
		if l := os.Getenv("LANG"); l != "" {
			*lang = l
		}
	}

	if *showVersion || *showVersionS {
		printVersion()
		return 0
	}

	if *shellCmd != "" {
		return shell.Handle(filepath.Base(os.Args[0]), *shellCmd, fs.Args(), sharedFlags, os.Stdout)
	}

	if *showHelp || *showHelpS {
		printHelp()
		return 0
	}
	forceColor, forceColorErr := resolveClientColorFlag(*colorMode)
	if forceColorErr != nil {
		fmt.Fprintf(os.Stderr, "error: invalid color mode %q; expected auto, on, or off\n", *colorMode)
		return 2
	}
	if *updateMode != "" && *updateMode != "check" && *updateMode != "yes" {
		fmt.Fprintln(os.Stderr, "error: --update expects check or yes")
		return 2
	}
	if *updateMode != "" && fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "error: --update cannot be combined with a command")
		return 2
	}
	if outputSet && strings.TrimSpace(*output) == "" {
		fmt.Fprintln(os.Stderr, "error: --output requires a non-empty format value")
		return 2
	}

	// Resolve explicit color preference without changing the NO_COLOR environment.
	noCommand := fs.NArg() == 0 && *updateMode == ""

	// Resolve token from all sources
	clientConfig, configErr := loadClientConfig(*configFile)
	if configErr != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", configErr)
		return 78
	}
	outputFormat, formatErr := resolveClientOutputFormat(*output,
		os.Getenv(strings.ToUpper(projectName)+"_OUTPUT_FORMAT"), clientConfig.Output.Format)
	if formatErr != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", formatErr)
		if outputSet {
			return 2
		}
		return 78
	}
	environmentColor, environmentColorSet := os.LookupEnv(strings.ToUpper(projectName) + "_OUTPUT_COLOR")
	configuredColor, colorErr := resolveClientOutputColor(environmentColor, environmentColorSet, clientConfig.Output.Color)
	if colorErr != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", colorErr)
		return 78
	}
	debugEnabled, colorErr := resolveClientDebug(*debug, os.Getenv(strings.ToUpper(projectName)+"_DEBUG"), clientConfig.Debug)
	if colorErr != nil {
		fmt.Fprintf(os.Stderr, "error: invalid CASSOCIAL_DEBUG value: %v\n", colorErr)
		return 78
	}
	if debugEnabled {
		_ = os.Setenv("DEBUG", "1")
	}
	colorEnabled := terminal.ColorEnabled(forceColor, configuredColor)
	environmentEmoji, environmentEmojiSet := os.LookupEnv(strings.ToUpper(projectName) + "_OUTPUT_EMOJI")
	configuredEmoji, emojiErr := resolveClientOutputEmoji(environmentEmoji, environmentEmojiSet, clientConfig.Output.Emoji)
	if emojiErr != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", emojiErr)
		return 78
	}
	commonoutput.Configure(configuredColor, configuredEmoji, forceColor)
	if noCommand {
		interactive, modeErr := noCommandUsesTUI(clientConfig.Display.Mode, clientConfig.TUI.Enabled,
			term.IsTerminal(int(os.Stdin.Fd())), term.IsTerminal(int(os.Stdout.Fd())))
		if modeErr != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", modeErr)
			return 78
		}
		if !interactive {
			printHelp()
			return 0
		}
	}
	configPath, configPathErr := resolveClientConfigPath(*configFile)
	if configPathErr != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", configPathErr)
		return 78
	}
	recordPendingCLIUpdate(configPath)
	configTokenFile := resolveConfigTokenFile(clientConfig.Auth.TokenFile, configPath)
	apiToken, tokenErr := resolveTokenWithConfig(*token, *tokenFile, configTokenFile, clientConfig.Auth.Token)
	if tokenErr != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", tokenErr)
		return 78
	}

	serverEnvName := strings.ToUpper(projectName) + "_SERVER_PRIMARY"
	domainURL, domainErr := resolveDomainServerURL(os.Getenv("DOMAIN"), os.Getenv("PORT"))
	if domainErr != nil {
		fmt.Fprintf(os.Stderr, "error: DOMAIN/PORT server address is invalid: %v\n", domainErr)
		return 78
	}
	candidates := buildServerCandidates(
		*server,
		os.Getenv(serverEnvName),
		domainURL,
		clientConfig.Server.Primary,
		clientConfig.Server.Cluster,
		OfficialSite,
	)
	serverURL, triedServers, serverErr := resolveServerCandidate(candidates, &http.Client{Timeout: 5 * time.Second})
	if serverErr != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", serverErr)
		if strings.Contains(serverErr.Error(), "request failed:") || errors.Is(serverErr, context.DeadlineExceeded) {
			return 69
		}
		return 78
	}
	interactive := term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd()))
	if serverURL == "" && !noCommand && !interactive {
		tried := strings.Join(triedServers, ", ")
		if tried == "" {
			tried = "no server candidates were configured"
		}
		fmt.Fprintf(os.Stderr, "error: no verified server is available; tried %s\n\nTo configure a server, run:\n  %s --server https://your-server.example.com health\n", tried, filepath.Base(os.Args[0]))
		return 78
	}
	if *server != "" {
		storedPrimaryValid := validServerURL(clientConfig.Server.Primary) &&
			verifyServerCandidate(clientConfig.Server.Primary, &http.Client{Timeout: 5 * time.Second}) == nil
		if !storedPrimaryValid {
			if err := saveClientServerConfig(configPath, serverURL, clientConfig.Server.Cluster); err != nil {
				fmt.Fprintf(os.Stderr, "error: cannot save server configuration: %v\n", err)
				return 78
			}
		}
	}
	cmd := ""
	var cmdArgs []string
	if !noCommand {
		cmd = fs.Arg(0)
		cmdArgs = fs.Args()[1:]
		var trailingOutput string
		var trailingErr error
		cmdArgs, trailingOutput, trailingErr = extractOutputFormatFlags(cmdArgs)
		if trailingErr != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", trailingErr)
			return 2
		}
		if trailingOutput != "" {
			var formatErr error
			outputFormat, formatErr = resolveClientOutputFormat(trailingOutput, "", "")
			if formatErr != nil {
				fmt.Fprintf(os.Stderr, "error: %v\n", formatErr)
				return 2
			}
		}
	}
	apiVersion := strings.Trim(clientConfig.Server.APIVersion, "/")
	if apiVersion == "" {
		apiVersion = "v1"
	}
	if strings.Contains(apiVersion, "/") {
		fmt.Fprintln(os.Stderr, "error: server.api_version must be a single path segment")
		return 78
	}
	requestTimeout, timeoutErr := resolveClientRequestTimeout(
		os.Getenv(strings.ToUpper(projectName)+"_SERVER_TIMEOUT"), clientConfig.Server.Timeout)
	if timeoutErr != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", timeoutErr)
		return 78
	}
	retryAttempts, retryDelay, retryErr := resolveClientRetrySettings(
		"", "", clientConfig.Server.Retry, clientConfig.Server.RetryDelay)
	if retryErr != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", retryErr)
		return 78
	}

	cachedTokenFile, cachedTokenConfigKey := cachedTokenSource(*token, *tokenFile, configTokenFile, clientConfig.Auth.Token)
	c := &client{
		server:               strings.TrimRight(serverURL, "/"),
		cluster:              append([]string(nil), clientConfig.Server.Cluster...),
		token:                apiToken,
		user:                 *user,
		lang:                 *lang,
		apiVersion:           apiVersion,
		outputFormat:         outputFormat,
		colorEnabled:         colorEnabled,
		themeName:            clientConfig.TUI.Theme,
		configPath:           configPath,
		cachedTokenFile:      cachedTokenFile,
		cachedTokenConfigKey: cachedTokenConfigKey,
		updateAuto:           clientConfig.Update.Auto,
		args:                 append([]string(nil), args...),
		retryAttempts:        retryAttempts,
		retryDelay:           retryDelay,
		http: &http.Client{
			Timeout: requestTimeout,
		},
	}
	if !noCommand && c.server == "" && interactive {
		if err := runClientSetupWizard(c, clientConfig.TUI.Theme, os.Stdin, os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			var coded *cliExitError
			if errors.As(err, &coded) {
				return coded.code
			}
			return 1
		}
	}
	if *token != "" && c.server != "" {
		newTokenValid, validationErr := validateClientToken(c.server, c.apiVersion, *token, c.http)
		if validationErr == nil && newTokenValid {
			saveToken := strings.TrimSpace(clientConfig.Auth.Token) == ""
			if !saveToken && clientConfig.Auth.Token != *token {
				oldTokenValid, oldValidationErr := validateClientToken(c.server, c.apiVersion, clientConfig.Auth.Token, c.http)
				saveToken = oldValidationErr == nil && !oldTokenValid
			}
			if saveToken {
				replaceToken := strings.TrimSpace(clientConfig.Auth.Token) != ""
				if err := saveClientTokenConfigWithPolicy(configPath, *token, c.server, clientConfig.Server.Cluster, replaceToken); err != nil {
					fmt.Fprintf(os.Stderr, "error: cannot save token configuration: %v\n", err)
					return 78
				}
			}
		}
	}
	if *updateMode != "" {
		if err := c.runCLIUpdate(*updateMode); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			var coded *cliExitError
			if errors.As(err, &coded) {
				return coded.code
			}
			return 1
		}
		return 0
	}
	if c.server != "" {
		if err := c.checkCLIUpdateOnStart(interactive); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			var coded *cliExitError
			if errors.As(err, &coded) {
				return coded.code
			}
			return 1
		}
	}
	if c.server != "" {
		if err := c.refreshCluster(); err != nil {
			var coded *cliExitError
			if errors.As(err, &coded) && coded.code == 77 {
				fmt.Fprintf(os.Stderr, "error: %v\n", err)
				return coded.code
			}
		}
	}
	if noCommand {
		mouse, unicode := true, true
		if clientConfig.TUI.Mouse != nil {
			mouse = *clientConfig.TUI.Mouse
		}
		if clientConfig.TUI.Unicode != nil {
			unicode = *clientConfig.TUI.Unicode
		}
		if err := runDefaultTUI(c, clientConfig.TUI.Theme, mouse, unicode); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			var coded *cliExitError
			if errors.As(err, &coded) {
				return coded.code
			}
			return 1
		}
		return 0
	}

	if err := c.run(cmd, cmdArgs); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		var coded *cliExitError
		if errors.As(err, &coded) {
			return coded.code
		}
		return 1
	}
	return 0
}

type serverCandidate struct {
	url      string
	source   string
	explicit bool
}

func buildServerCandidates(flagValue, environmentPrimary, domainURL, configured string, cluster []string, official string) []serverCandidate {
	candidates := make([]serverCandidate, 0, 4+len(cluster))
	for _, candidate := range []serverCandidate{
		{url: flagValue, source: "--server", explicit: true},
		{url: environmentPrimary, source: "" + strings.ToUpper(projectName) + "_SERVER_PRIMARY", explicit: true},
		{url: domainURL, source: "DOMAIN/PORT", explicit: true},
		{url: configured, source: "server.primary"},
	} {
		if strings.TrimSpace(candidate.url) != "" {
			candidates = append(candidates, candidate)
		}
	}
	for _, node := range cluster {
		if strings.TrimSpace(node) != "" {
			candidates = append(candidates, serverCandidate{url: node, source: "server.cluster"})
		}
	}
	if strings.TrimSpace(official) != "" {
		candidates = append(candidates, serverCandidate{url: official, source: "OfficialSite"})
	}
	return candidates
}

func resolveServerCandidate(candidates []serverCandidate, httpClient *http.Client) (string, []string, error) {
	tried := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		value := strings.TrimRight(strings.TrimSpace(candidate.url), "/")
		tried = append(tried, candidate.source+"="+value)
		if !validServerURL(value) {
			err := fmt.Errorf("%s candidate %q is not an http or https origin", candidate.source, value)
			if candidate.explicit {
				return "", tried, err
			}
			continue
		}
		if err := verifyServerCandidate(value, httpClient); err != nil {
			if candidate.explicit {
				return "", tried, fmt.Errorf("%s candidate %q failed /api/autodiscover: %w", candidate.source, value, err)
			}
			continue
		}
		return value, tried, nil
	}
	return "", tried, nil
}

func verifyServerCandidate(serverURL string, httpClient *http.Client) error {
	if !validServerURL(serverURL) {
		return fmt.Errorf("not an http or https origin")
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 5 * time.Second}
	}
	request, err := http.NewRequest(http.MethodGet, strings.TrimRight(serverURL, "/")+"/api/autodiscover", nil)
	if err != nil {
		return fmt.Errorf("create discovery request: %w", err)
	}
	request.Header.Set("User-Agent", fmt.Sprintf("%s-cli/%s", projectName, Version))
	response, err := httpClient.Do(request)
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("read discovery response: %w", err)
	}
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("server returned HTTP %d", response.StatusCode)
	}
	var envelope struct {
		OK   bool `json:"ok"`
		Data struct {
			Name string `json:"name"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return fmt.Errorf("decode discovery response: %w", err)
	}
	if !envelope.OK || envelope.Data.Name != projectName {
		return fmt.Errorf("response is not the %s discovery document", projectName)
	}
	return nil
}

func resolveDomainServerURL(domain, portValue string) (string, error) {
	domain = strings.TrimSpace(domain)
	portValue = strings.TrimSpace(portValue)
	if domain == "" {
		return "", nil
	}
	domains := config.NormalizeDomainList(domain)
	if len(domains) == 0 {
		return "", fmt.Errorf("DOMAIN must contain a valid hostname")
	}
	domain = domains[0]
	if portValue != "" {
		port, err := strconv.Atoi(portValue)
		if err != nil || port < 1 || port > 65535 {
			return "", fmt.Errorf("PORT must be between 1 and 65535")
		}
	}
	scheme := "https"
	if portValue == "80" {
		scheme = "http"
	}
	if net.ParseIP(domain) != nil {
		domain = "[" + domain + "]"
	}
	parsed, err := url.Parse(scheme + "://" + domain)
	if err != nil || parsed.Hostname() == "" {
		return "", fmt.Errorf("DOMAIN must contain a valid hostname")
	}
	if portValue != "" {
		parsed.Host = net.JoinHostPort(parsed.Hostname(), portValue)
	}
	return strings.TrimRight(parsed.String(), "/"), nil
}

func validServerURL(value string) bool {
	parsed, err := url.Parse(value)
	return err == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Host != "" &&
		parsed.User == nil && (parsed.Path == "" || parsed.Path == "/") && parsed.RawQuery == "" && parsed.Fragment == ""
}

func resolveClientRequestTimeout(environment, configured string) (time.Duration, error) {
	value := strings.TrimSpace(environment)
	if value == "" {
		value = strings.TrimSpace(configured)
	}
	if value == "" {
		return 30 * time.Second, nil
	}
	if seconds, err := strconv.Atoi(value); err == nil {
		const maxSeconds = int64((1<<63 - 1) / int64(time.Second))
		if seconds <= 0 || int64(seconds) > maxSeconds {
			return 0, fmt.Errorf("server timeout must be positive")
		}
		return time.Duration(seconds) * time.Second, nil
	}
	duration, err := time.ParseDuration(value)
	if err != nil || duration <= 0 {
		return 0, fmt.Errorf("invalid server timeout %q; use a positive duration such as 30s", value)
	}
	return duration, nil
}

func resolveClientOutputFormat(outputFlag, environment, configured string) (string, error) {
	for _, candidate := range []string{outputFlag, environment, configured} {
		if candidate == "" {
			continue
		}
		format := strings.ToLower(strings.TrimSpace(candidate))
		switch format {
		case "table", "json", "plain":
			return format, nil
		default:
			return "", fmt.Errorf("invalid output format %q; expected table, json, or plain", candidate)
		}
	}
	return "table", nil
}

func resolveClientOutputColor(environment string, environmentSet bool, configured interface{}) (*bool, error) {
	if environmentSet {
		return configuredColorSetting(environment)
	}
	return configuredColorSetting(configured)
}

func resolveClientColorFlag(value string) (*bool, error) {
	if strings.EqualFold(strings.TrimSpace(value), "auto") || strings.TrimSpace(value) == "" {
		return nil, nil
	}
	enabled, err := config.ParseBool(value, false)
	if err != nil {
		return nil, err
	}
	return &enabled, nil
}

func resolveClientOutputEmoji(environment string, environmentSet bool, configured interface{}) (*bool, error) {
	value := configured
	if environmentSet {
		value = environment
	}
	enabled, err := configuredColorSetting(value)
	if err != nil {
		return nil, fmt.Errorf("%s", strings.ReplaceAll(err.Error(), "output.color", "output.emoji"))
	}
	return enabled, nil
}

func resolveClientDebug(flagValue bool, environment string, configured bool) (bool, error) {
	if flagValue {
		return true, nil
	}
	if environment == "" {
		return configured, nil
	}
	return config.ParseBool(environment, configured)
}

func configuredColorSetting(value interface{}) (*bool, error) {
	var enabled bool
	switch setting := value.(type) {
	case nil:
		return nil, nil
	case bool:
		return &setting, nil
	case string:
		switch strings.ToLower(strings.TrimSpace(setting)) {
		case "auto", "":
			return nil, nil
		case "yes":
			enabled = true
		case "no":
			enabled = false
		default:
			return nil, fmt.Errorf("invalid output.color %q; expected auto, yes, or no", setting)
		}
	default:
		return nil, fmt.Errorf("invalid output.color value %T; expected a boolean or auto, yes, or no", value)
	}
	return &enabled, nil
}

type client struct {
	server               string
	cluster              []string
	token                string
	user                 string
	lang                 string
	apiVersion           string
	outputFormat         string
	colorEnabled         bool
	themeName            string
	configPath           string
	cachedTokenFile      string
	cachedTokenConfigKey string
	primaryDownSince     time.Time
	http                 *http.Client
	retryAttempts        int
	retryDelay           time.Duration
	waitRetry            func(context.Context, time.Duration) error
	updateAuto           bool
	args                 []string
	ownerTokenSaved      bool
}

type clientConfig struct {
	Display struct {
		Mode string `yaml:"mode"`
	} `yaml:"display"`
	Server struct {
		Primary    string   `yaml:"primary"`
		Cluster    []string `yaml:"cluster"`
		APIVersion string   `yaml:"api_version"`
		Timeout    string   `yaml:"timeout"`
		Retry      *int     `yaml:"retry"`
		RetryDelay string   `yaml:"retry_delay"`
	} `yaml:"server"`
	Debug  bool `yaml:"debug"`
	Output struct {
		Format string      `yaml:"format"`
		Color  interface{} `yaml:"color"`
		Emoji  interface{} `yaml:"emoji"`
	} `yaml:"output"`
	Auth struct {
		Token     string `yaml:"token"`
		TokenFile string `yaml:"token_file"`
	} `yaml:"auth"`
	TUI struct {
		Enabled *bool  `yaml:"enabled"`
		Theme   string `yaml:"theme"`
		Mouse   *bool  `yaml:"mouse"`
		Unicode *bool  `yaml:"unicode"`
	} `yaml:"tui"`
	Update struct {
		Auto          bool   `yaml:"auto"`
		CheckInterval string `yaml:"check_interval"`
		Channel       string `yaml:"channel"`
	} `yaml:"update"`
}

func noCommandUsesTUI(mode string, enabled *bool, stdinTTY, stdoutTTY bool) (bool, error) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		mode = "auto"
	}
	if mode != "auto" && mode != "tui" && mode != "gui" {
		return false, fmt.Errorf("invalid display.mode %q; expected auto, tui, or gui", mode)
	}
	if mode == "gui" {
		return false, fmt.Errorf("gui_unavailable: native GUI support is not built in")
	}
	if enabled != nil && !*enabled {
		return false, nil
	}
	if !stdinTTY || !stdoutTTY {
		return false, fmt.Errorf("an interactive terminal is required when no command is provided")
	}
	return true, nil
}

type cliExitError struct {
	code int
	err  error
}

func (e *cliExitError) Error() string {
	return e.err.Error()
}

func (e *cliExitError) Unwrap() error {
	return e.err
}

func (c *client) apiPath(path string) string {
	version := c.apiVersion
	if version == "" {
		version = "v1"
	}
	return "/api/" + url.PathEscape(version) + path
}

func usageError(err error) error {
	return &cliExitError{code: 2, err: err}
}

func (c *client) run(cmd string, args []string) error {
	switch cmd {
	case "health":
		return c.cmdHealth()
	case "login":
		return c.cmdLogin(args)
	case "profile":
		return c.cmdProfile(args)
	case "links":
		return c.cmdLinks(args)
	case "shortlink", "sl":
		return c.cmdShortlink(args)
	default:
		return &cliExitError{code: 2, err: fmt.Errorf("unknown command: %s (run --help for usage)", cmd)}
	}
}

func (c *client) cmdLogin(args []string) error {
	if len(args) != 0 {
		return usageError(fmt.Errorf("login does not accept arguments; credentials are prompted securely"))
	}
	reader := bufio.NewReader(os.Stdin)
	if _, err := fmt.Fprint(os.Stderr, "Username: "); err != nil {
		return err
	}
	username, err := reader.ReadString('\n')
	if err != nil {
		return fmt.Errorf("read username: %w", err)
	}
	username = strings.TrimSpace(username)
	if username == "" {
		return usageError(fmt.Errorf("username cannot be empty"))
	}
	if _, err := fmt.Fprint(os.Stderr, "Password: "); err != nil {
		return err
	}
	password, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return fmt.Errorf("read password without echo: %w", err)
	}
	if len(password) == 0 {
		return usageError(fmt.Errorf("password cannot be empty"))
	}
	token, err := c.login(username, string(password), func() (string, error) {
		if _, promptErr := fmt.Fprint(os.Stderr, "Two-factor code: "); promptErr != nil {
			return "", promptErr
		}
		code, readErr := reader.ReadString('\n')
		return strings.TrimSpace(code), readErr
	})
	for i := range password {
		password[i] = 0
	}
	if err != nil {
		return err
	}
	if err := saveLoginToken(token); err != nil {
		return fmt.Errorf("save login token: %w", err)
	}
	if err := saveClientServerConfig(c.configPath, c.server, c.cluster); err != nil {
		return fmt.Errorf("save server configuration: %w", err)
	}
	if _, err := fmt.Fprintf(os.Stdout, "Credentials saved to %s\n", defaultTokenFilePath()); err != nil {
		return fmt.Errorf("write credentials confirmation: %w", err)
	}
	return nil
}

func (c *client) login(username, password string, promptCode func() (string, error)) (string, error) {
	body, err := c.post(c.apiPath("/server/auth/login"), map[string]string{"username": username, "password": password})
	if err != nil {
		return "", err
	}
	var response struct {
		Token         string `json:"token"`
		Requires2FA   bool   `json:"requires_2fa"`
		PartialToken  string `json:"partial_token"`
		OIDCSessionID string `json:"oidc_session_id,omitempty"`
		Error         string `json:"error"`
	}
	if err := json.Unmarshal(body, &response); err != nil {
		return "", fmt.Errorf("decode login response: %w", err)
	}
	if response.Requires2FA {
		if promptCode == nil {
			return "", fmt.Errorf("server requires a two-factor code")
		}
		code, err := promptCode()
		if err != nil {
			return "", fmt.Errorf("read two-factor code: %w", err)
		}
		body, err = c.post(c.apiPath("/server/auth/2fa"), map[string]string{
			"partial_token":   response.PartialToken,
			"code":            code,
			"oidc_session_id": response.OIDCSessionID,
		})
		if err != nil {
			return "", err
		}
		if err := json.Unmarshal(body, &response); err != nil {
			return "", fmt.Errorf("decode two-factor login response: %w", err)
		}
	}
	if response.Token == "" {
		if response.Error != "" {
			return "", fmt.Errorf("login failed: %s", response.Error)
		}
		return "", fmt.Errorf("login response did not contain an API token")
	}
	return response.Token, nil
}

func saveLoginToken(token string) error {
	path := defaultTokenFilePath()
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0700); err != nil && runtime.GOOS != "windows" {
		return err
	}
	if err := os.WriteFile(path, []byte(strings.TrimSpace(token)+"\n"), 0600); err != nil {
		return err
	}
	if err := os.Chmod(path, 0600); err != nil && runtime.GOOS != "windows" {
		return err
	}
	return secureCredentialFile(path)
}

func saveClientServerConfig(path, primary string, cluster []string) error {
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	values := make(map[string]interface{})
	if errors.Is(err, os.ErrNotExist) || len(data) == 0 {
		values = map[string]interface{}{
			"server": map[string]interface{}{
				"api_version": "v1", "admin_path": "administration", "timeout": "30s", "retry": 3, "retry_delay": "1s",
			},
			"auth":     map[string]interface{}{"token": "", "token_file": ""},
			"output":   map[string]interface{}{"format": "table", "color": "auto", "pager": "auto", "quiet": false, "verbose": false},
			"display":  map[string]interface{}{"mode": "auto"},
			"tui":      map[string]interface{}{"enabled": true, "theme": "dark", "mouse": true, "unicode": true},
			"logging":  map[string]interface{}{"level": "warn", "file": "", "max_size": "10MB", "max_files": 5},
			"cache":    map[string]interface{}{"enabled": true, "ttl": "5m", "max_size": "100MB"},
			"update":   map[string]interface{}{"auto": false, "check_interval": "per_invocation", "channel": "stable"},
			"debug":    false,
			"defaults": map[string]interface{}{},
		}
	}
	if len(data) > 0 {
		if err := yaml.Unmarshal(data, &values); err != nil {
			return err
		}
	}
	serverValues, ok := values["server"].(map[string]interface{})
	if !ok {
		serverValues = make(map[string]interface{})
	}
	serverValues["primary"] = strings.TrimRight(primary, "/")
	if cluster == nil {
		cluster = []string{}
	}
	serverValues["cluster"] = cluster
	values["server"] = serverValues
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	serialized, err := yaml.Marshal(values)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, serialized, 0600); err != nil {
		return err
	}
	if err := os.Chmod(path, 0600); err != nil && runtime.GOOS != "windows" {
		return err
	}
	return secureCredentialFile(path)
}

func saveClientAPIVersionConfig(path, apiVersion string) error {
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	values := make(map[string]interface{})
	if len(data) > 0 {
		if err := yaml.Unmarshal(data, &values); err != nil {
			return err
		}
	}
	serverValues, ok := values["server"].(map[string]interface{})
	if !ok {
		serverValues = make(map[string]interface{})
	}
	serverValues["api_version"] = apiVersion
	values["server"] = serverValues
	serialized, err := yaml.Marshal(values)
	if err != nil {
		return err
	}
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	if err := os.WriteFile(path, serialized, 0600); err != nil {
		return err
	}
	if err := os.Chmod(path, 0600); err != nil && runtime.GOOS != "windows" {
		return err
	}
	return secureCredentialFile(path)
}

func saveClientTokenConfig(path, token, primary string, cluster []string) error {
	return saveClientTokenConfigWithPolicy(path, token, primary, cluster, false)
}

func saveClientTokenConfigWithPolicy(path, token, primary string, cluster []string, replaceExisting bool) error {
	if strings.TrimSpace(token) == "" {
		return fmt.Errorf("token cannot be empty")
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		if err := saveClientServerConfig(path, primary, cluster); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	values := make(map[string]interface{})
	if len(data) > 0 {
		if err := yaml.Unmarshal(data, &values); err != nil {
			return err
		}
	}
	authValues, ok := values["auth"].(map[string]interface{})
	if !ok {
		authValues = make(map[string]interface{})
	}
	if configuredToken, ok := authValues["token"].(string); ok && strings.TrimSpace(configuredToken) != "" && !replaceExisting {
		return nil
	}
	authValues["token"] = token
	values["auth"] = authValues
	serialized, err := yaml.Marshal(values)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, serialized, 0600); err != nil {
		return err
	}
	if err := os.Chmod(path, 0600); err != nil && runtime.GOOS != "windows" {
		return err
	}
	return secureCredentialFile(path)
}

func validateClientToken(serverURL, apiVersion, token string, httpClient *http.Client) (bool, error) {
	if strings.TrimSpace(token) == "" {
		return false, fmt.Errorf("token cannot be empty")
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 5 * time.Second}
	}
	checkedClient := *httpClient
	checkedClient.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	path := strings.TrimRight(serverURL, "/") + "/api/" + strings.Trim(apiVersion, "/") + "/server/auth/check"
	request, err := http.NewRequest(http.MethodGet, path, nil)
	if err != nil {
		return false, fmt.Errorf("create token validation request: %w", err)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	response, err := checkedClient.Do(request)
	if err != nil {
		return false, fmt.Errorf("validate API token: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	switch response.StatusCode {
	case http.StatusOK:
		return true, nil
	case http.StatusUnauthorized:
		return false, nil
	default:
		return false, fmt.Errorf("token validation returned HTTP %d", response.StatusCode)
	}
}

func (c *client) refreshCluster() error {
	body, err := c.get(c.apiPath("/server/healthz"))
	if err != nil {
		return err
	}
	var health struct {
		Cluster json.RawMessage `json:"cluster"`
	}
	if err := json.Unmarshal(body, &health); err != nil {
		return fmt.Errorf("decode health response for cluster discovery: %w", err)
	}
	if len(health.Cluster) == 0 || string(health.Cluster) == "null" {
		return nil
	}
	var clusterInfo struct {
		Enabled bool     `json:"enabled"`
		Primary string   `json:"primary"`
		Nodes   []string `json:"nodes"`
	}
	if err := json.Unmarshal(health.Cluster, &clusterInfo); err != nil {
		return fmt.Errorf("decode cluster details from health response: %w", err)
	}
	if clusterInfo.Enabled && len(clusterInfo.Nodes) > 0 {
		for _, node := range clusterInfo.Nodes {
			parsed, err := url.Parse(node)
			if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
				return fmt.Errorf("health response contains an invalid cluster URL")
			}
		}
		c.cluster = append([]string(nil), clusterInfo.Nodes...)
	} else if !clusterInfo.Enabled {
		c.cluster = nil
	}
	if clusterInfo.Primary != "" {
		parsed, err := url.Parse(clusterInfo.Primary)
		if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
			return fmt.Errorf("health response contains an invalid primary cluster URL")
		}
		c.server = strings.TrimRight(clusterInfo.Primary, "/")
	}
	primary := clusterInfo.Primary
	if primary == "" {
		primary = c.server
	}
	return saveClientServerConfig(c.configPath, primary, c.cluster)
}

func (c *client) cmdHealth() error {
	body, err := c.get(c.apiPath("/server/healthz"))
	if err != nil {
		return err
	}
	return c.printResponse(body)
}

func (c *client) cmdProfile(args []string) error {
	if strings.HasPrefix(c.user, "+") {
		return usageError(fmt.Errorf("organization contexts are not enabled for this project"))
	}
	fs := flag.NewFlagSet("profile", flag.ContinueOnError)
	slug := fs.String("slug", "", "Profile slug")
	if err := fs.Parse(args); err != nil {
		return usageError(err)
	}

	target := *slug
	if target == "" && fs.NArg() > 0 {
		target = fs.Arg(0)
	}
	if target == "" && c.user != "" {
		target = strings.TrimPrefix(c.user, "@")
	}
	if target == "" {
		return usageError(fmt.Errorf("profile slug required"))
	}

	body, err := c.get(c.apiPath("/profiles/" + url.PathEscape(target)))
	if err != nil {
		return err
	}
	return c.printResponse(body)
}

func (c *client) cmdLinks(args []string) error {
	fs := flag.NewFlagSet("links", flag.ContinueOnError)
	profileID := fs.String("profile", "", "Profile ID")
	if err := fs.Parse(args); err != nil {
		return usageError(err)
	}

	id := *profileID
	if id == "" && fs.NArg() > 0 {
		id = fs.Arg(0)
	}
	if id == "" {
		return usageError(fmt.Errorf("profile ID required"))
	}

	body, err := c.get(c.apiPath("/users/profiles/" + url.PathEscape(id) + "/links"))
	if err != nil {
		return err
	}
	return c.printResponse(body)
}

func (c *client) cmdShortlink(args []string) error {
	if len(args) == 0 {
		return usageError(fmt.Errorf("shortlink subcommand required: create, list, delete"))
	}

	switch args[0] {
	case "list":
		body, err := c.get(c.apiPath("/users/shortlinks"))
		if err != nil {
			return err
		}
		return c.printResponse(body)

	case "create":
		fs := flag.NewFlagSet("shortlink create", flag.ContinueOnError)
		url := fs.String("url", "", "Target URL")
		code := fs.String("code", "", "Custom short code (optional)")
		profileID := fs.String("profile", "", "Profile ID that owns the short link")
		if err := fs.Parse(args[1:]); err != nil {
			return usageError(err)
		}
		if *url == "" && fs.NArg() > 0 {
			*url = fs.Arg(0)
		}
		if *url == "" {
			return usageError(fmt.Errorf("--url required"))
		}
		if *profileID == "" {
			return usageError(fmt.Errorf("--profile required"))
		}
		payload := map[string]interface{}{"profile_id": *profileID, "url": *url}
		if *code != "" {
			payload["custom_code"] = *code
		}
		body, err := c.post(c.apiPath("/users/shortlinks"), payload)
		if err != nil {
			return err
		}
		return c.printResponse(body)

	case "delete":
		fs := flag.NewFlagSet("shortlink delete", flag.ContinueOnError)
		code := fs.String("code", "", "Short code to delete")
		if err := fs.Parse(args[1:]); err != nil {
			return usageError(err)
		}
		if *code == "" && fs.NArg() > 0 {
			*code = fs.Arg(0)
		}
		if *code == "" {
			return usageError(fmt.Errorf("--code required"))
		}
		body, err := c.delete(c.apiPath("/users/shortlinks/" + url.PathEscape(*code)))
		if err != nil {
			return err
		}
		return c.printMutationResponse(body)

	default:
		return usageError(fmt.Errorf("unknown shortlink subcommand: %s", args[0]))
	}
}

func (c *client) get(path string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, c.server+path, nil)
	if err != nil {
		return nil, err
	}
	return c.do(req)
}

func (c *client) post(path string, body interface{}) ([]byte, error) {
	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodPost, c.server+path, strings.NewReader(string(data)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	return c.do(req)
}

func (c *client) delete(path string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodDelete, c.server+path, nil)
	if err != nil {
		return nil, err
	}
	return c.do(req)
}

func (c *client) printMutationResponse(body []byte) error {
	if strings.TrimSpace(string(body)) == "" {
		return nil
	}
	return c.printResponse(body)
}

func (c *client) do(req *http.Request) ([]byte, error) {
	req.Header.Set("User-Agent", fmt.Sprintf("%s-cli/%s", projectName, Version))
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	// Wire --lang/LANG through to the server's DetectLanguage (AI.md PART 8, PART 31).
	if c.lang != "" {
		req.Header.Set("Accept-Language", c.lang)
	}
	requestContext := req.Context()
	cancel := func() {}
	if c.http.Timeout > 0 {
		requestContext, cancel = context.WithTimeout(requestContext, c.http.Timeout)
	}
	defer cancel()
	req = req.WithContext(requestContext)

	resp, err := c.sendWithRetry(req)
	primaryFailed := isRetryableClientTransportError(err) || resp != nil && isRetryableClientStatus(resp.StatusCode)
	if primaryFailed && len(c.cluster) > 0 {
		if c.primaryDownSince.IsZero() {
			c.primaryDownSince = time.Now()
		}
		if resp != nil {
			_ = resp.Body.Close()
		}
		originalError := err
		if resp != nil {
			originalError = fmt.Errorf("server returned %d", resp.StatusCode)
		}
		lastError := originalError
		tried := make(map[string]bool)
		tried[strings.TrimRight(c.server, "/")] = true
		for _, candidate := range c.cluster {
			candidate = strings.TrimRight(strings.TrimSpace(candidate), "/")
			if candidate == "" || tried[candidate] {
				continue
			}
			tried[candidate] = true
			retry, retryErr := requestForServer(req, candidate)
			if retryErr != nil {
				lastError = retryErr
				continue
			}
			retry = retry.WithContext(requestContext)
			resp, err = c.sendWithRetry(retry)
			if err != nil {
				lastError = err
				continue
			}
			if resp == nil {
				lastError = fmt.Errorf("cluster node returned no response")
				continue
			}
			if isRetryableClientStatus(resp.StatusCode) {
				lastError = fmt.Errorf("server returned %d", resp.StatusCode)
				_ = resp.Body.Close()
				continue
			}
			c.server = candidate
			if time.Since(c.primaryDownSince) >= 5*time.Minute {
				_ = saveClientServerConfig(c.configPath, c.server, c.cluster)
			}
			break
		}
		if err != nil || resp == nil || isRetryableClientStatus(resp.StatusCode) {
			return nil, &cliExitError{code: 69, err: fmt.Errorf("cannot reach %s server at any of %d configured URLs (last error: %v)", projectName, len(tried), lastError)}
		}
	}
	if err != nil {
		return nil, &cliExitError{code: 69, err: fmt.Errorf("cannot connect to server: %w", err)}
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, &cliExitError{code: 69, err: fmt.Errorf("failed to read server response: %w", err)}
	}
	if !c.primaryDownSince.IsZero() && time.Since(c.primaryDownSince) >= 5*time.Minute {
		if err := saveClientServerConfig(c.configPath, c.server, c.cluster); err != nil {
			fmt.Fprintf(os.Stderr, "warning: could not promote working cluster node in client config: %v\n", err)
		}
	}

	if resp.StatusCode >= 400 {
		responseText := strings.TrimSpace(string(body))
		if resp.StatusCode == http.StatusUnauthorized && isRevokedOrExpiredToken(responseText) {
			if err := c.clearCachedToken(); err != nil {
				fmt.Fprintf(os.Stderr, "warning: could not remove cached credentials: %v\n", err)
			}
			return nil, &cliExitError{code: 77, err: fmt.Errorf("your API token has been revoked or expired. Run '%s-cli login' to re-authenticate", projectName)}
		}
		message := fmt.Errorf("server returned %d: %s", resp.StatusCode, responseText)
		switch resp.StatusCode {
		case http.StatusUnauthorized, http.StatusForbidden:
			return nil, &cliExitError{code: 77, err: message}
		case http.StatusNotFound:
			return nil, &cliExitError{code: 66, err: message}
		case http.StatusBadRequest, http.StatusUnprocessableEntity:
			return nil, &cliExitError{code: 65, err: message}
		default:
			return nil, message
		}
	}

	return c.captureOwnerToken(body)
}

func (c *client) captureOwnerToken(body []byte) ([]byte, error) {
	var response interface{}
	if err := json.Unmarshal(body, &response); err != nil {
		return body, nil
	}
	token := removeOwnerToken(&response)
	if token == "" {
		return body, nil
	}
	redacted, err := json.Marshal(response)
	if err != nil {
		return nil, fmt.Errorf("redact owner token: %w", err)
	}
	if c.token != "" || c.ownerTokenSaved {
		return redacted, nil
	}
	saved, err := saveOwnerTokenConfig(c.configPath, token)
	if err != nil {
		return nil, fmt.Errorf("save owner token to client config: %w", err)
	}
	if !saved {
		return redacted, nil
	}
	c.token = token
	c.cachedTokenConfigKey = "token"
	c.ownerTokenSaved = true
	if _, err := fmt.Fprintf(os.Stderr, "Saved your owner token to %s\n", c.configPath); err != nil {
		return nil, err
	}
	return redacted, nil
}

func removeOwnerToken(value *interface{}) string {
	switch current := (*value).(type) {
	case map[string]interface{}:
		var token string
		for key, child := range current {
			if key == "owner_token" {
				if candidate, ok := child.(string); ok && candidate != "" {
					token = candidate
				}
				delete(current, key)
				continue
			}
			childValue := child
			if nested := removeOwnerToken(&childValue); nested != "" {
				token = nested
				current[key] = childValue
			}
		}
		return token
	case []interface{}:
		for index, child := range current {
			childValue := child
			if token := removeOwnerToken(&childValue); token != "" {
				current[index] = childValue
				return token
			}
		}
	}
	return ""
}

func saveOwnerTokenConfig(path, token string) (bool, error) {
	if strings.TrimSpace(path) == "" || strings.TrimSpace(token) == "" {
		return false, fmt.Errorf("client config path and owner token are required")
	}
	values := make(map[string]interface{})
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if len(data) > 0 {
		if err := yaml.Unmarshal(data, &values); err != nil {
			return false, err
		}
	}
	auth, ok := values["auth"].(map[string]interface{})
	if !ok {
		auth = make(map[string]interface{})
	}
	if existing, ok := auth["token"].(string); ok && strings.TrimSpace(existing) != "" {
		return false, nil
	}
	auth["token"] = token
	values["auth"] = auth
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return false, err
	}
	serialized, err := yaml.Marshal(values)
	if err != nil {
		return false, err
	}
	if err := os.WriteFile(path, serialized, 0600); err != nil {
		return false, err
	}
	if err := secureCredentialFile(path); err != nil {
		return false, err
	}
	return true, nil
}

func requestForServer(request *http.Request, serverURL string) (*http.Request, error) {
	base, err := url.Parse(serverURL)
	if err != nil || base.Scheme == "" || base.Host == "" {
		return nil, fmt.Errorf("invalid cluster URL %q", serverURL)
	}
	clone := request.Clone(request.Context())
	clone.URL.Scheme = base.Scheme
	clone.URL.Host = base.Host
	clone.Host = base.Host
	if request.Body != nil {
		if request.GetBody == nil {
			return nil, fmt.Errorf("request body cannot be replayed for cluster failover")
		}
		clone.Body, err = request.GetBody()
		if err != nil {
			return nil, err
		}
	}
	return clone, nil
}

func isRevokedOrExpiredToken(response string) bool {
	response = strings.ToUpper(response)
	return strings.Contains(response, "TOKEN_REVOKED") || strings.Contains(response, "TOKEN_EXPIRED")
}

func (c *client) clearCachedToken() error {
	var firstErr error
	if c.cachedTokenFile != "" {
		if err := os.Remove(c.cachedTokenFile); err != nil && !errors.Is(err, os.ErrNotExist) {
			firstErr = err
		}
	}
	if c.cachedTokenConfigKey != "" && c.configPath != "" {
		data, err := os.ReadFile(c.configPath)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return errors.Join(firstErr, err)
		}
		if len(data) > 0 {
			var cfg map[string]interface{}
			if err := yaml.Unmarshal(data, &cfg); err != nil {
				return errors.Join(firstErr, err)
			}
			if auth, ok := cfg["auth"].(map[string]interface{}); ok {
				delete(auth, c.cachedTokenConfigKey)
			}
			updated, err := yaml.Marshal(cfg)
			if err == nil {
				err = os.WriteFile(c.configPath, updated, 0600)
			}
			if err == nil {
				err = secureCredentialFile(c.configPath)
			}
			if err != nil {
				firstErr = errors.Join(firstErr, err)
			}
		}
	}
	return firstErr
}

func resolveToken(flagToken, flagTokenFile string) string {
	token, _ := resolveTokenForCLI(flagToken, flagTokenFile)
	return token
}

func resolveTokenForCLI(flagToken, flagTokenFile string) (string, error) {
	return resolveTokenWithConfig(flagToken, flagTokenFile, "", "")
}

func resolveTokenWithConfig(flagToken, flagTokenFile, configTokenFile, configToken string) (string, error) {
	if flagToken != "" {
		return flagToken, nil
	}
	if flagTokenFile != "" {
		return readTokenFile(flagTokenFile)
	}
	if t := os.Getenv(strings.ToUpper(projectName) + "_TOKEN"); t != "" {
		return t, nil
	}
	if configToken != "" {
		return configToken, nil
	}
	if configTokenFile != "" {
		return readTokenFile(configTokenFile)
	}
	_, err := os.Stat(defaultTokenFilePath())
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err == nil {
		return readTokenFile(defaultTokenFilePath())
	}
	return "", fmt.Errorf("cannot inspect default token file: %w", err)
}

func resolveConfigTokenFile(reference, configPath string) string {
	if reference == "" {
		return ""
	}
	path := expandConfigReference(reference)
	if !filepath.IsAbs(path) {
		path = filepath.Join(filepath.Dir(configPath), path)
	}
	return path
}

func cachedTokenSource(flagToken, flagTokenFile, configTokenFile, configToken string) (string, string) {
	if flagTokenFile != "" {
		return expandConfigReference(flagTokenFile), ""
	}
	if flagToken != "" || os.Getenv(strings.ToUpper(projectName)+"_TOKEN") != "" {
		return "", ""
	}
	if configToken != "" {
		return "", "token"
	}
	if configTokenFile != "" {
		return configTokenFile, "token_file"
	}
	return defaultTokenFilePath(), ""
}

func loadClientConfig(configFlag string) (*clientConfig, error) {
	configPath, err := resolveClientConfigPath(configFlag)
	if err != nil {
		return nil, err
	}
	_, err = os.Stat(configPath)
	if errors.Is(err, os.ErrNotExist) && configFlag == "" {
		return &clientConfig{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("cannot inspect client config %s: %w", configPath, err)
	}
	if err := validateCredentialFile(configPath); err != nil {
		fmt.Fprintf(os.Stderr, "warning: %v\n", err)
		return nil, err
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		return nil, fmt.Errorf("cannot read client config %s: %w", configPath, err)
	}
	var cfg clientConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("invalid client config %s: %w", configPath, err)
	}
	return &cfg, nil
}

func resolveClientConfigPath(configFlag string) (string, error) {
	if configFlag == "" {
		return filepath.Join(cliConfigDir(), "cli.yml"), nil
	}
	configFlag = expandConfigReference(configFlag)
	if !filepath.IsAbs(configFlag) {
		configFlag = filepath.Join(cliConfigDir(), configFlag)
	}
	ext := filepath.Ext(configFlag)
	if ext == ".yml" || ext == ".yaml" {
		return configFlag, nil
	}
	if ext != "" {
		return configFlag, nil
	}
	if _, err := os.Stat(configFlag + ".yml"); err == nil {
		return configFlag + ".yml", nil
	}
	if _, err := os.Stat(configFlag + ".yaml"); err == nil {
		return configFlag + ".yaml", nil
	}
	return configFlag + ".yml", nil
}

func cliConfigDir() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(os.Getenv("APPDATA"), internalOrg, projectName)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(internalOrg, projectName)
	}
	return filepath.Join(home, ".config", internalOrg, projectName)
}

func expandConfigReference(path string) string {
	if strings.HasPrefix(path, "~/") {
		home, err := os.UserHomeDir()
		if err == nil {
			return filepath.Join(home, path[2:])
		}
	}
	return path
}

func defaultTokenFilePath() string {
	if runtime.GOOS == "windows" {
		configDir, err := os.UserConfigDir()
		if err == nil {
			return filepath.Join(configDir, internalOrg, projectName, "token")
		}
		return filepath.Join(os.Getenv("APPDATA"), internalOrg, projectName, "token")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(internalOrg, projectName, "token")
	}
	return filepath.Join(home, ".config", internalOrg, projectName, "token")
}

func readTokenFile(path string) (string, error) {
	_, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("cannot read token file %s: %w", path, err)
	}
	if err := validateCredentialFile(path); err != nil {
		fmt.Fprintf(os.Stderr, "warning: %v\n", err)
		return "", err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("cannot read token file %s: %w", path, err)
	}
	return strings.TrimSpace(string(data)), nil
}

func printVersion() {
	binaryName := filepath.Base(os.Args[0])
	fmt.Printf("%s %s (%s)\n", binaryName, Version, shortCommitID())
	fmt.Printf("Built: %s\n", BuildDate)
	fmt.Printf("Go: %s\n", runtime.Version()[2:])
	fmt.Printf("OS/Arch: %s/%s\n", runtime.GOOS, runtime.GOARCH)
}

func shortCommitID() string {
	commit := strings.TrimSpace(CommitID)
	if len(commit) > 7 {
		return commit[:7]
	}
	if commit == "" {
		return "unknown"
	}
	return commit
}

func printHelp() {
	binaryName := filepath.Base(os.Args[0])
	fmt.Printf("%s - Command-line interface for Cassocial\n", binaryName)
	fmt.Println()
	fmt.Println("Usage:")
	fmt.Printf("  %s [options] <command> [arguments]\n", binaryName)
	fmt.Println()
	fmt.Println("Options:")
	if strings.TrimSpace(OfficialSite) != "" {
		fmt.Printf("  --server default: %s\n", strings.TrimRight(OfficialSite, "/"))
	}
	fmt.Println("  -h, --help                     Show this help message")
	fmt.Println("  -v, --version                  Show version information")
	fmt.Println("  --color {auto|on|off}          Color output (default: auto; respects NO_COLOR)")
	fmt.Println("  --output FORMAT               Response format (table|json|plain)")
	fmt.Println("  --lang CODE                    Language code (default: auto from LANG env)")
	fmt.Printf("  Supported languages: %s\n", strings.Join(commonI18n.LanguageCodes(), ", "))
	fmt.Println("  --debug                        Enable debug output")
	fmt.Println("  --shell {completions|init} [SHELL]  Shell integration (auto-detect if SHELL omitted)")
	fmt.Println("  --shell --help                 Show shell integration help")
	fmt.Println("  --server URL                   Cassocial server URL")
	fmt.Println("  --token TOKEN                  API token for authentication")
	fmt.Println("  --token-file FILE              Read token from file")
	fmt.Println("  --config FILE                  Read protected client YAML configuration")
	fmt.Println("  --user NAME                    Target user context (@name or name)")
	fmt.Println("  --update MODE                  Check or install a CLI update (check|yes)")
	fmt.Println()
	fmt.Println("Commands:")
	fmt.Println("  login                      Sign in and save a protected API token")
	fmt.Println("  health                     Check the connected server health")
	fmt.Println("  profile [slug]             Get profile information")
	fmt.Println("  links [profile-id]         List profile links")
	fmt.Println("  shortlink create --url URL Create a short link")
	fmt.Println("  shortlink list             List your short links")
	fmt.Println("  shortlink delete --code X  Delete a short link")
	fmt.Println("  Alias: sl for shortlink")
	fmt.Println("  Screen-reader users: use the CLI commands; the full-screen TUI redraws the screen and is not an accessible reading path.")
	fmt.Println()
	fmt.Println("Environment:")
	fmt.Printf("  %s_TOKEN   API token\n", strings.ToUpper(projectName))
	fmt.Printf("  %s_SERVER_PRIMARY  Server URL\n", strings.ToUpper(projectName))
	fmt.Printf("  %s_SERVER_TIMEOUT  HTTP timeout in seconds or duration syntax\n", strings.ToUpper(projectName))
	fmt.Printf("  %s_OUTPUT_FORMAT  Response format\n", strings.ToUpper(projectName))
	fmt.Printf("  %s_OUTPUT_COLOR  Color mode (auto|on|off)\n", strings.ToUpper(projectName))
	fmt.Printf("  %s_OUTPUT_EMOJI  Emoji output preference\n", strings.ToUpper(projectName))
	fmt.Printf("  %s_DEBUG  Enable debug output\n", strings.ToUpper(projectName))
	fmt.Println()
	fmt.Println("Shells: completions for bash, zsh, fish, powershell, pwsh; init for those and also sh, dash, ksh (sh, dash and ksh have no programmable completion, so completions with them is a usage error, exit 2)")
	fmt.Println()
	fmt.Printf("Run '%s <flag> --help' (for example `--shell --help`) for detailed help on any command flag.\n", binaryName)
	fmt.Println()
	fmt.Println("Exit Codes (0 success, 1 error, 2 usage; codes above 2 this binary can return):")
	fmt.Println("65  invalid input data              66  input not found")
	fmt.Println("69  server unreachable              74  I/O error")
	fmt.Println("75  temporary failure, retry        77  permission denied or invalid token")
	fmt.Println("78  configuration cannot be used")
}
