package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	commonbanner "github.com/webappsgo/cassocial/src/common/banner"
	commonI18n "github.com/webappsgo/cassocial/src/common/i18n"
	"github.com/webappsgo/cassocial/src/common/logging"
	"github.com/webappsgo/cassocial/src/common/output"
	"github.com/webappsgo/cassocial/src/common/shell"
	"github.com/webappsgo/cassocial/src/config"
	appPaths "github.com/webappsgo/cassocial/src/path"
	"github.com/webappsgo/cassocial/src/server"
	serverbanner "github.com/webappsgo/cassocial/src/server/banner"
	"github.com/webappsgo/cassocial/src/server/handler"
	serverservice "github.com/webappsgo/cassocial/src/server/service"
	"github.com/webappsgo/cassocial/src/server/store"
	"github.com/webappsgo/cassocial/src/svcmgr"
	"golang.org/x/term"
)

// sharedFlags lists the top-level long flags offered to --shell completions.
var sharedFlags = []string{
	"--help", "--version", "--color", "--lang", "--shell",
	"--config", "--data", "--cache", "--log", "--backup", "--pid",
	"--address", "--port", "--baseurl", "--mode", "--debug", "--status", "--i2p",
	"--daemon", "--service", "--maintenance", "--update",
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
	server.BuildCommitID = CommitID
	server.BuildDate = BuildDate
	logging.InstallStandardLogger()
}

func buildDateFromEpoch(value string) string {
	epoch, err := strconv.ParseInt(value, 10, 64)
	if err != nil || epoch <= 0 {
		return "unknown"
	}
	return time.Unix(epoch, 0).UTC().Format(time.RFC3339)
}

func supervisedRestartAvailable(goos, manager string, platformService bool, getenv func(string) string) bool {
	if platformService {
		return true
	}
	switch goos {
	case "linux":
		switch manager {
		case "systemd":
			return getenv("INVOCATION_ID") != ""
		case "runit":
			return getenv("SVDIR") != "" || getenv("RUNSVDIR") != ""
		case "s6":
			return getenv("S6_SERVICE_DIR") != "" || getenv("S6_SERVICES_DIR") != ""
		}
	case "darwin":
		return getenv("LAUNCH_JOBKEY_LABEL") != "" || getenv("XPC_SERVICE_NAME") != ""
	}
	return false
}

func detectSupervisedRestart() bool {
	return supervisedRestartAvailable(runtime.GOOS, svcmgr.DetectLinuxManager(), platformServiceMode, os.Getenv)
}

func duplicateStartupListener(listener net.Listener) (net.Listener, error) {
	if listener == nil {
		return nil, nil
	}
	tcpListener, ok := listener.(*net.TCPListener)
	if !ok {
		return nil, fmt.Errorf("startup listener type %T cannot be duplicated", listener)
	}
	file, err := tcpListener.File()
	if err != nil {
		return nil, fmt.Errorf("duplicate startup listener: %w", err)
	}
	defer file.Close()
	duplicate, err := net.FileListener(file)
	if err != nil {
		return nil, fmt.Errorf("open duplicated startup listener: %w", err)
	}
	return duplicate, nil
}

func startStartupDatabaseMaintenance(cfg *config.Config, listener, httpsListener net.Listener, serviceSignals <-chan os.Signal, recover func(context.Context) error) (bool, error) {
	maintenanceListener, err := duplicateStartupListener(listener)
	if err != nil {
		return false, err
	}
	maintenanceHTTPSListener, err := duplicateStartupListener(httpsListener)
	if err != nil {
		if maintenanceListener != nil {
			_ = maintenanceListener.Close()
		}
		return false, err
	}
	maintenanceServer, err := server.NewStartupMaintenanceServer(cfg, Version, "database_connection")
	if err != nil {
		if maintenanceListener != nil {
			_ = maintenanceListener.Close()
		}
		if maintenanceHTTPSListener != nil {
			_ = maintenanceHTTPSListener.Close()
		}
		return false, err
	}
	maintenanceServer.SetStartupMaintenanceDashboard(handler.NewStartupMaintenanceDashboard(cfg))
	return maintenanceServer.StartStartupMaintenance(maintenanceListener, maintenanceHTTPSListener, serviceSignals, recover)
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func synchronizeClusterConfig(ctx context.Context, db *store.DB, cfg *config.Config) error {
	switch db.Driver {
	case "mysql", "mariadb", "pgx", "postgres", "sqlserver":
	default:
		return nil
	}
	shared, err := cfg.ClusterSharedSettings()
	if err != nil {
		return err
	}
	shared = config.FilterClusterSharedSettings(shared)
	encoded := make(map[string]string, len(shared))
	for key, value := range shared {
		data, err := json.Marshal(value)
		if err != nil {
			return fmt.Errorf("encode shared configuration key %q: %w", key, err)
		}
		encoded[key] = string(data)
	}
	if _, err := db.InitializeClusterConfig(ctx, encoded, cfg.Cluster.NodeID); err != nil {
		return fmt.Errorf("initialize shared cluster configuration: %w", err)
	}
	secrets, err := config.ClusterSharedSecretValues(cfg.ConfigDir)
	if err != nil {
		return fmt.Errorf("read shared cluster secrets: %w", err)
	}
	if _, err := db.InitializeClusterSecrets(ctx, secrets, cfg.Server.Security.EncryptionKey, cfg.Cluster.NodeID); err != nil {
		return fmt.Errorf("initialize shared cluster secrets: %w", err)
	}
	return server.SynchronizeClusterConfig(ctx, db, cfg)
}

func isSharedClusterDatabase(driver string) bool {
	switch driver {
	case "mysql", "mariadb", "pgx", "postgres", "sqlserver":
		return true
	default:
		return false
	}
}

// run parses args and executes the appropriate action, returning an exit code.
// Extracted from main() so it can be tested without exec side-effects.
func run(args []string) int {
	if shell.HelpRequested(args) {
		if err := shell.PrintHelp(filepath.Base(os.Args[0]), os.Stdout); err != nil {
			return 1
		}
		return 0
	}
	if updateHelpRequested(args) {
		return handleUpdate("--help", nil, nil)
	}
	if !platformServiceMode {
		if handled, code := runAsPlatformService(args); handled {
			return code
		}
	}
	fs := flag.NewFlagSet("cassocial", flag.ContinueOnError)

	// CLI flags (following TEMPLATE.md NON-NEGOTIABLE specification)
	var (
		showHelp     = fs.Bool("help", false, "Show help information")
		showHelpS    = fs.Bool("h", false, "Show help information")
		showVersion  = fs.Bool("version", false, "Show version information")
		showVersionS = fs.Bool("v", false, "Show version information")

		// Output control flags (PART 8 — NON-NEGOTIABLE)
		colorMode = fs.String("color", "auto", "Color output mode (auto|on|off)")
		lang      = fs.String("lang", "", "Language code (e.g. en, es, fr); auto-detected from LANG env var")
		shellCmd  = fs.String("shell", "", "Shell integration command (completions|init) [SHELL]")

		// Directory flags
		configDir = fs.String("config", "", "Configuration directory")
		dataDir   = fs.String("data", "", "Data directory")
		cacheDir  = fs.String("cache", "", "Cache directory")
		logDir    = fs.String("log", "", "Log directory")
		backupDir = fs.String("backup", "", "Backup directory")
		pidFile   = fs.String("pid", "", "PID file path")

		// Server flags
		address = fs.String("address", "", "Listen address")
		port    = fs.String("port", "", "Listen port or HTTP,HTTPS pair")
		mode    = fs.String("mode", "", "Application mode (production|development)")
		baseURL = fs.String("baseurl", "", "URL path prefix (default: /)")

		// Operation flags
		showStatus = fs.Bool("status", false, "Show status and health")
		daemon     = fs.Bool("daemon", false, "Run as daemon")

		// Service management
		service = fs.String("service", "", "Service command (start|stop|restart|reload|--install|--uninstall)")

		// Maintenance
		maintenance = fs.String("maintenance", "", "Maintenance command (backup|restore|update|mode|setup)")
		update      = fs.String("update", "", "Update command (check|yes|branch)")
	)

	// --debug is tri-state (config.TriBoolFlag) so `--debug=false` can be
	// expressed as an explicit override, distinct from "flag not passed"
	// (AI.md PART 5 — flags > env > file > defaults precedence).
	var debugFlag config.TriBoolFlag
	var i2pFlag config.TriBoolFlag
	fs.Var(&debugFlag, "debug", "Enable debug mode")
	fs.Var(&i2pFlag, "i2p", "Enable the I2P eepsite")

	if err := fs.Parse(args); err != nil {
		// flag.ContinueOnError writes usage to os.Stderr automatically on error
		return 1
	}

	if _, colorErr := resolveServerOutputSetting(*colorMode, nil); colorErr != nil {
		fmt.Fprintf(os.Stderr, "error: invalid color mode %q; expected auto, on, or off\n", *colorMode)
		return 2
	}

	// Handle version
	if *showVersion || *showVersionS {
		printVersion()
		return 0
	}

	// Handle help
	if *showHelp || *showHelpS {
		printHelp()
		return 0
	}

	// Handle --shell completions/init (AI.md PART 33 — NON-NEGOTIABLE)
	if *shellCmd != "" {
		return shell.Handle(filepath.Base(os.Args[0]), *shellCmd, fs.Args(), sharedFlags, os.Stdout)
	}

	// Apply language preference (auto-detect from LANG env if not set)
	if *lang == "" {
		if l := os.Getenv("LANG"); l != "" {
			*lang = l
		}
	}

	if shouldDropCommandPrivileges(runtime.GOOS, os.Geteuid(), isGoTestProcess(), *service != "", *showStatus, *maintenance, *update) {
		paths, err := config.ResolveDirectories(*configDir, *dataDir, *cacheDir, *logDir, *backupDir)
		if err != nil {
			log.Printf("Failed to resolve command directories: %v", err)
			return 78
		}
		if err := ensureServiceAccount(paths, strings.ToLower(appPaths.InternalName())); err != nil {
			log.Printf("Failed to prepare service account for command: %v", err)
			return 1
		}
		rootInvokedCommand = true
		if err := dropServicePrivileges(paths.DataDir); err != nil {
			log.Printf("Failed to drop command privileges: %v", err)
			return 1
		}
		*configDir, *dataDir, *cacheDir, *logDir, *backupDir = paths.ConfigDir, paths.DataDir, paths.CacheDir, paths.LogDir, paths.BackupDir
	}
	if shouldPrepareSystemServicePaths(runtime.GOOS, os.Geteuid(), isGoTestProcess(), *service != "", *showStatus, *maintenance, *update) {
		paths, err := config.ResolveDirectories(*configDir, *dataDir, *cacheDir, *logDir, *backupDir)
		if err != nil {
			log.Printf("Failed to resolve server directories: %v", err)
			return 78
		}
		if err := ensureServiceAccount(paths, strings.ToLower(appPaths.InternalName())); err != nil {
			log.Printf("Failed to prepare service account before configuration load: %v", err)
			return 1
		}
		*configDir, *dataDir, *cacheDir, *logDir, *backupDir = paths.ConfigDir, paths.DataDir, paths.CacheDir, paths.LogDir, paths.BackupDir
	}

	// Load configuration
	cfg, err := config.LoadWithDirectories(*configDir, *dataDir, *cacheDir, *logDir, *backupDir)
	if err != nil {
		log.Printf("Failed to load configuration: %v", err)
		return 1
	}
	colorSetting, colorErr := resolveServerOutputSetting(os.Getenv("CASSOCIAL_OUTPUT_COLOR"), cfg.Server.Output.Color)
	if colorErr != nil {
		log.Printf("Invalid output.color setting: %v", colorErr)
		return 78
	}
	emojiSetting, emojiErr := resolveServerOutputSetting(os.Getenv("CASSOCIAL_OUTPUT_EMOJI"), cfg.Server.Output.Emoji)
	if emojiErr != nil {
		log.Printf("Invalid output.emoji setting: %v", emojiErr)
		return 78
	}
	forceColor, _ := resolveServerOutputSetting(*colorMode, nil)
	output.Configure(colorSetting, emojiSetting, forceColor)
	// Apply CLI-flag overrides — highest-precedence layer over env/file/defaults
	// (AI.md PART 5 — flags > env > file > defaults precedence).
	overrides := config.Overrides{Debug: debugFlag.Pointer(), I2PEnabled: i2pFlag.Pointer()}
	if *address != "" {
		overrides.Address = address
	}
	if *port != "" {
		if _, _, _, err := config.ParseServerPorts(*port); err != nil {
			fmt.Fprintf(os.Stderr, "cassocial: invalid --port value %q: %v\n", *port, err)
			return 2
		}
		overrides.Port = port
	}
	if *mode != "" {
		normalizedMode := strings.ToLower(strings.TrimSpace(*mode))
		switch normalizedMode {
		case "production", "prod":
			normalizedMode = "production"
		case "development", "dev", "devel":
			normalizedMode = "development"
		case "debug":
			if debugFlag.Pointer() == nil {
				debugEnabled := true
				overrides.Debug = &debugEnabled
			}
		default:
			fmt.Fprintf(os.Stderr, "cassocial: invalid mode %q\n", *mode)
			return 2
		}
		overrides.Mode = &normalizedMode
	}
	if *baseURL != "" {
		overrides.BaseURL = baseURL
	}
	cfg.ApplyOverrides(overrides)
	if err := cfg.Validate(); err != nil {
		log.Printf("Invalid configuration: %v", err)
		return 78
	}
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		if err := validateUnprivilegedPort(cfg.Server.Port); err != nil {
			log.Print(err)
			return 78
		}
		if cfg.Server.SSL.Enabled && cfg.Server.PortPair {
			if err := validateUnprivilegedPort(cfg.Server.HTTPSPort); err != nil {
				log.Print(err)
				return 78
			}
		}
	}

	// Determine PID file path
	pidFilePath := config.DeterminePIDFile(*pidFile)

	// Handle status
	if *showStatus {
		if !cfg.Server.PIDFile {
			pidFilePath = ""
		}
		return handleStatus(cfg, pidFilePath, *lang)
	}

	if *daemon {
		return handleDaemon(args)
	}

	if *service != "" {
		return handleService(*service, cfg)
	}

	if *maintenance != "" {
		// Pass any trailing positional args (e.g. filename for restore, enable/disable for mode)
		return handleMaintenance(*maintenance, cfg, Version, pidFilePath, fs.Args(), *lang)
	}

	if *update != "" {
		return handleUpdate(*update, fs.Args(), cfg)
	}

	self, err := os.Executable()
	if err != nil {
		log.Printf("Failed to resolve executable for update recovery: %v", err)
		return 1
	}
	self, err = filepath.EvalSymlinks(self)
	if err != nil {
		log.Printf("Failed to resolve executable path for update recovery: %v", err)
		return 1
	}
	updateAttemptVersion, err := detectUpdateAttempt(self, cfg.DataDir, Version, runtime.GOOS == "windows" && windowsServiceActive())
	if err != nil {
		log.Printf("Update recovery required: %v", err)
		return 1
	}
	var updateWatchdog *time.Timer
	if updateAttemptVersion != "" && !isGoTestProcess() {
		updateWatchdog = time.AfterFunc(60*time.Second, func() {
			log.Printf("Update candidate failed the 60-second startup readiness deadline")
			os.Exit(1)
		})
		defer updateWatchdog.Stop()
	}
	startedElevated := platformIsElevated()
	if !isGoTestProcess() {
		if runtime.GOOS != "windows" || startedElevated || canReplaceCurrentBinary() {
			if err := recoverPendingUpdate(self, cfg.DataDir, Version, updateAttemptVersion, cfg); err != nil {
				log.Printf("Update recovery failed: %v", err)
				return 1
			}
		}
		if runtime.GOOS != "windows" {
			stageVersion := readStagedUpdateVersion(cfg.DataDir)
			attempted, err := applyStagedUpdate(cfg, self)
			if err != nil {
				log.Printf("Staged update failed; continuing with the current server: %v", err)
				if stageVersion != "unknown" {
					if suppressErr := suppressFailedStagedVersion(cfg.DataDir, stageVersion); suppressErr != nil {
						log.Printf("Could not suppress the failed update version: %v", suppressErr)
					}
				}
				if auditErr := recordUpdateEvent(cfg, "update.failed", map[string]string{"previous_version": Version, "attempted_version": stageVersion, "failure_stage": "verification", "reason": "staged_update_failed"}, true); auditErr != nil {
					log.Printf("Could not report failed staged update: %v", auditErr)
				}
				if errors.Is(err, errUpdateRecoveryRequired) {
					return 1
				}
			}
			if attempted && err == nil {
				return 1
			}
		}
	}

	var privilegedListener net.Listener
	var privilegedHTTPSListener net.Listener
	if startedElevated && runtime.GOOS != "windows" && !isGoTestProcess() {
		if err := ensureServiceAccount(cfg, strings.ToLower(appPaths.InternalName())); err != nil {
			log.Printf("Failed to prepare service account: %v", err)
			return 1
		}
		address := fmt.Sprintf("%s:%d", cfg.Server.Address, cfg.Server.Port)
		privilegedListener, err = net.Listen("tcp", address)
		if err != nil {
			log.Printf("Failed to bind server listener before dropping privileges: %v", err)
			return 1
		}
		if cfg.Server.SSL.Enabled && cfg.Server.PortPair {
			httpsAddress := fmt.Sprintf("%s:%d", cfg.Server.Address, cfg.Server.HTTPSPort)
			privilegedHTTPSListener, err = net.Listen("tcp", httpsAddress)
			if err != nil {
				_ = privilegedListener.Close()
				log.Printf("Failed to bind HTTPS listener before dropping privileges: %v", err)
				return 1
			}
		}
		if err := dropServicePrivileges(cfg.DataDir); err != nil {
			_ = privilegedListener.Close()
			if privilegedHTTPSListener != nil {
				_ = privilegedHTTPSListener.Close()
			}
			log.Printf("Failed to drop service privileges: %v", err)
			return 1
		}
		if err := checkBackupDirectory(cfg.BackupDir); err != nil {
			logBackupDirectoryFailure(cfg.BackupDir, err)
		}
	}

	// Write PID file
	pidMode := os.FileMode(0600)
	if startedElevated {
		pidMode = 0644
	}
	if pidFilePath != "" && cfg.Server.PIDFile {
		if err := server.WritePIDFile(pidFilePath, pidMode); err != nil {
			log.Printf("Failed to write PID file: %v", err)
			return 1
		}
		// Ensure PID file is removed on exit
		defer func() { _ = server.RemovePIDFile(pidFilePath) }()
	}

	// Initialize database
	log.Printf("Connecting to database (driver: %s)...", cfg.Database.Driver)
	dbPath := filepath.Join(cfg.DataDir, "db")
	db, dbErr := store.ConnectWithDBDir(cfg.Database.Driver, cfg.Database.ConnectionString(), dbPath, cfg.Database.Token, cfg.BackupDir)
	if dbErr != nil {
		log.Printf("Database connection failed; entering startup maintenance: %v", dbErr)
		recovered, maintenanceErr := startStartupDatabaseMaintenance(cfg, privilegedListener, privilegedHTTPSListener, platformServiceSignals, func(ctx context.Context) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			candidate, err := store.ConnectWithDBDir(cfg.Database.Driver, cfg.Database.ConnectionString(), dbPath, cfg.Database.Token, cfg.BackupDir)
			if err != nil {
				return err
			}
			if err := ctx.Err(); err != nil {
				_ = candidate.Close()
				return err
			}
			if err := candidate.EnsureSchema(); err != nil {
				_ = candidate.Close()
				return err
			}
			db = candidate
			return nil
		})
		if maintenanceErr != nil {
			log.Printf("Startup maintenance recovery failed: %v", maintenanceErr)
			return 1
		}
		if !recovered {
			return 0
		}
	} else {
		log.Println("Ensuring database schema...")
		if schemaErr := db.EnsureSchema(); schemaErr != nil {
			log.Printf("Database schema initialization failed; entering startup maintenance: %v", schemaErr)
			recovered, maintenanceErr := startStartupDatabaseMaintenance(cfg, privilegedListener, privilegedHTTPSListener, platformServiceSignals, func(ctx context.Context) error {
				if err := ctx.Err(); err != nil {
					return err
				}
				if err := db.Ping(); err != nil {
					return err
				}
				return db.EnsureSchema()
			})
			if maintenanceErr != nil {
				log.Printf("Startup maintenance recovery failed: %v", maintenanceErr)
				_ = db.Close()
				return 1
			}
			if !recovered {
				_ = db.Close()
				return 0
			}
		}
	}
	clusterLeaveCompleted := false
	recoverClusterLeave := func(ctx context.Context) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := db.Ping(); err != nil {
			return err
		}
		var recoveryErr error
		clusterLeaveCompleted, recoveryErr = serverservice.RecoverStandaloneClusterLeave(db, cfg.ConfigDir, cfg.DataDir, cfg.LogDir)
		return recoveryErr
	}
	if recoveryErr := recoverClusterLeave(context.Background()); recoveryErr != nil {
		log.Printf("Cluster self-removal recovery failed; entering startup maintenance: %v", recoveryErr)
		recovered, maintenanceErr := startStartupDatabaseMaintenance(cfg, privilegedListener, privilegedHTTPSListener, platformServiceSignals, recoverClusterLeave)
		if maintenanceErr != nil {
			log.Printf("Startup maintenance recovery failed: %v", maintenanceErr)
			return 1
		}
		if !recovered {
			return 0
		}
	}
	if clusterLeaveCompleted {
		if closeErr := db.Close(); closeErr != nil {
			log.Printf("Failed to close shared database after cluster self-removal: %v", closeErr)
			return 1
		}
		cfg, err = config.LoadWithDirectories(*configDir, *dataDir, *cacheDir, *logDir, *backupDir)
		if err != nil {
			log.Printf("Failed to reload standalone configuration after cluster self-removal: %v", err)
			return 1
		}
		db, err = store.ConnectWithDBDir(cfg.Database.Driver, cfg.Database.ConnectionString(), filepath.Join(cfg.DataDir, "db"), cfg.Database.Token, cfg.BackupDir)
		if err != nil {
			log.Printf("Standalone database open failed after cluster self-removal; entering startup maintenance: %v", err)
			dbPath := filepath.Join(cfg.DataDir, "db")
			recovered, maintenanceErr := startStartupDatabaseMaintenance(cfg, privilegedListener, privilegedHTTPSListener, platformServiceSignals, func(ctx context.Context) error {
				if err := ctx.Err(); err != nil {
					return err
				}
				candidate, err := store.ConnectWithDBDir(cfg.Database.Driver, cfg.Database.ConnectionString(), dbPath, cfg.Database.Token, cfg.BackupDir)
				if err != nil {
					return err
				}
				if err := candidate.EnsureSchema(); err != nil {
					_ = candidate.Close()
					return err
				}
				db = candidate
				return nil
			})
			if maintenanceErr != nil {
				log.Printf("Startup maintenance recovery failed: %v", maintenanceErr)
				return 1
			}
			if !recovered {
				return 0
			}
		}
		if err := db.EnsureSchema(); err != nil {
			log.Printf("Standalone database schema check failed after cluster self-removal; entering startup maintenance: %v", err)
			recovered, maintenanceErr := startStartupDatabaseMaintenance(cfg, privilegedListener, privilegedHTTPSListener, platformServiceSignals, func(ctx context.Context) error {
				if err := ctx.Err(); err != nil {
					return err
				}
				if err := db.Ping(); err != nil {
					return err
				}
				return db.EnsureSchema()
			})
			if maintenanceErr != nil {
				log.Printf("Startup maintenance recovery failed: %v", maintenanceErr)
				_ = db.Close()
				return 1
			}
			if !recovered {
				_ = db.Close()
				return 0
			}
		}
	}
	if isSharedClusterDatabase(db.Driver) {
		reloadClusterConfig := func(ctx context.Context) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := synchronizeClusterConfig(ctx, db, cfg); err != nil {
				return err
			}
			reloaded, err := config.LoadWithDirectories(*configDir, *dataDir, *cacheDir, *logDir, *backupDir)
			if err != nil {
				return fmt.Errorf("reload synchronized cluster configuration: %w", err)
			}
			reloaded.ApplyOverrides(overrides)
			if err := reloaded.Validate(); err != nil {
				return fmt.Errorf("validate synchronized cluster configuration: %w", err)
			}
			cfg = reloaded
			return nil
		}
		if err := reloadClusterConfig(context.Background()); err != nil {
			log.Printf("Shared cluster configuration failed; entering startup maintenance: %v", err)
			recovered, maintenanceErr := startStartupDatabaseMaintenance(cfg, privilegedListener, privilegedHTTPSListener, platformServiceSignals, func(ctx context.Context) error {
				if err := db.Ping(); err != nil {
					return err
				}
				return reloadClusterConfig(ctx)
			})
			if maintenanceErr != nil {
				log.Printf("Startup maintenance recovery failed: %v", maintenanceErr)
				return 1
			}
			if !recovered {
				return 0
			}
		}
		colorSetting, colorErr = resolveServerOutputSetting(os.Getenv("CASSOCIAL_OUTPUT_COLOR"), cfg.Server.Output.Color)
		if colorErr != nil {
			log.Printf("Invalid output.color setting: %v", colorErr)
			return 78
		}
		emojiSetting, emojiErr = resolveServerOutputSetting(os.Getenv("CASSOCIAL_OUTPUT_EMOJI"), cfg.Server.Output.Emoji)
		if emojiErr != nil {
			log.Printf("Invalid output.emoji setting: %v", emojiErr)
			return 78
		}
		output.Configure(colorSetting, emojiSetting, forceColor)
	}
	defer func() { _ = db.Close() }()
	if err := serverservice.RecoverEncryptionKeyRotation(cfg, db); err != nil {
		log.Printf("Encryption key recovery failed; entering startup maintenance: %v", err)
		recovered, maintenanceErr := startStartupDatabaseMaintenance(cfg, privilegedListener, privilegedHTTPSListener, platformServiceSignals, func(ctx context.Context) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := db.Ping(); err != nil {
				return err
			}
			return serverservice.RecoverEncryptionKeyRotation(cfg, db)
		})
		if maintenanceErr != nil {
			log.Printf("Startup maintenance recovery failed: %v", maintenanceErr)
			return 1
		}
		if !recovered {
			return 0
		}
	}
	if err := db.MigrateLegacyMFACredentials(cfg.Server.Security.EncryptionKey); err != nil {
		log.Printf("Legacy TOTP migration failed; entering startup maintenance: %v", err)
		recovered, maintenanceErr := startStartupDatabaseMaintenance(cfg, privilegedListener, privilegedHTTPSListener, platformServiceSignals, func(ctx context.Context) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := db.Ping(); err != nil {
				return err
			}
			return db.MigrateLegacyMFACredentials(cfg.Server.Security.EncryptionKey)
		})
		if maintenanceErr != nil {
			log.Printf("Startup maintenance recovery failed: %v", maintenanceErr)
			return 1
		}
		if !recovered {
			return 0
		}
	}
	if err := serverservice.RecoverInstallationSecretRotation(cfg.ConfigDir, cfg.LogDir, db); err != nil {
		log.Printf("Installation secret recovery failed; entering startup maintenance: %v", err)
		recovered, maintenanceErr := startStartupDatabaseMaintenance(cfg, privilegedListener, privilegedHTTPSListener, platformServiceSignals, func(ctx context.Context) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := db.Ping(); err != nil {
				return err
			}
			return serverservice.RecoverInstallationSecretRotation(cfg.ConfigDir, cfg.LogDir, db)
		})
		if maintenanceErr != nil {
			log.Printf("Startup maintenance recovery failed: %v", maintenanceErr)
			return 1
		}
		if !recovered {
			return 0
		}
	}
	if err := serverservice.AdoptPGPKeypairMetadata(cfg.ConfigDir, db, time.Now().UTC()); err != nil {
		log.Printf("PGP metadata recovery failed; entering startup maintenance: %v", err)
		recovered, maintenanceErr := startStartupDatabaseMaintenance(cfg, privilegedListener, privilegedHTTPSListener, platformServiceSignals, func(ctx context.Context) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := db.Ping(); err != nil {
				return err
			}
			return serverservice.AdoptPGPKeypairMetadata(cfg.ConfigDir, db, time.Now().UTC())
		})
		if maintenanceErr != nil {
			log.Printf("Startup maintenance recovery failed: %v", maintenanceErr)
			return 1
		}
		if !recovered {
			return 0
		}
	}
	var primaryAdminErr error
	var initialized string
	loadSetupState := func(ctx context.Context) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := db.Ping(); err != nil {
			return err
		}
		_, primaryAdminErr = db.GetPrimaryAdmin()
		if primaryAdminErr != nil && !errors.Is(primaryAdminErr, sql.ErrNoRows) {
			return primaryAdminErr
		}
		var setupStateErr error
		initialized, setupStateErr = db.GetSetting("initialized")
		if setupStateErr != nil && !errors.Is(setupStateErr, sql.ErrNoRows) {
			return setupStateErr
		}
		return nil
	}
	if err := loadSetupState(context.Background()); err != nil {
		log.Printf("Database setup-state check failed; entering startup maintenance: %v", err)
		recovered, maintenanceErr := startStartupDatabaseMaintenance(cfg, privilegedListener, privilegedHTTPSListener, platformServiceSignals, loadSetupState)
		if maintenanceErr != nil {
			log.Printf("Startup maintenance recovery failed: %v", maintenanceErr)
			return 1
		}
		if !recovered {
			return 0
		}
	}
	var setupTokenStore *server.SetupTokenStore
	setupTokenToDisclose := ""
	setupTokenPendingMessage := ""
	if config.IsTruthy(initialized) {
		if existing, err := server.OpenSetupTokenStore(cfg.ConfigDir); err == nil {
			if err := existing.Invalidate(); err != nil {
				log.Printf("Warning: could not remove completed setup token: %v", err)
			}
		}
		setupTokenStore = nil
	} else {
		var setupToken string
		var setupTokenErr error
		setupTokenStore, setupToken, setupTokenErr = server.EnsureSetupToken(cfg.ConfigDir)
		if setupTokenErr != nil {
			log.Printf("Failed to initialize first-run setup token: %v", setupTokenErr)
			return 1
		}
		if setupToken != "" {
			if term.IsTerminal(int(os.Stdout.Fd())) {
				setupTokenToDisclose = setupToken
			} else {
				setupTokenPendingMessage = "First-run setup token is pending; no interactive TTY was available for secure disclosure"
			}
		} else {
			setupTokenPendingMessage = fmt.Sprintf("First-run setup is incomplete. Enter the previously issued setup token at /server/%s.", cfg.Server.AdminPath)
		}
	}

	// Create and start server.
	authSvc := server.NewAuth(db, "")
	authSvc.SetPasswordPolicy(cfg.Server.Security.Password)
	router := handler.NewRouterWithSetupToken(db, authSvc, cfg, *lang, setupTokenStore)
	h := router.SetupRoutes()

	srv, err := server.New(cfg, db, h, Version)
	if err != nil {
		log.Printf("Failed to create server: %v", err)
		return 1
	}
	updateRestartSupported := runtime.GOOS != "linux"
	if runtime.GOOS == "linux" {
		switch svcmgr.DetectLinuxManager() {
		case "systemd", "runit", "s6":
			updateRestartSupported = true
		}
	}
	restartSupported := detectSupervisedRestart()
	srv.SetAutoInstallPolicy(startedElevated && runtime.GOOS != "windows", updateRestartSupported)
	srv.SetRestartSupported(restartSupported)
	router.SetRestartRequester(srv.RequestRestart, restartSupported)
	var startupOutputMu sync.Mutex
	startupBannerPrinted := false
	startupOverlayAddresses := make(map[string]string, 2)
	announceOverlay := func(network string) func(string) {
		return func(address string) {
			startupOutputMu.Lock()
			defer startupOutputMu.Unlock()
			if address == "" || startupOverlayAddresses[network] == address {
				return
			}
			startupOverlayAddresses[network] = address
			if startupBannerPrinted {
				log.Printf("%s: %s", network, address)
			}
		}
	}
	srv.TorService().SetAddressLogger(announceOverlay("Tor"))
	srv.I2PManager().SetAddressLogger(announceOverlay("I2P"))
	srv.SetStartupBannerHook(func() {
		info := serverStartupBanner(cfg, srv, router, *lang, setupTokenStore != nil, time.Now())
		if err := serverbanner.Validate(info); err != nil {
			log.Printf("Could not render startup banner: %v", err)
			return
		}
		startupOutputMu.Lock()
		defer startupOutputMu.Unlock()
		commonbanner.Print(serverbanner.Build(info))
		log.Printf("Listening on %s", net.JoinHostPort(cfg.Server.Address, strconv.Itoa(cfg.Server.Port)))
		log.Printf("Mode: %s", config.GetAppModeString(cfg.Server.Mode, cfg.Server.Debug))
		onion := strings.TrimPrefix(info.OnionURL, "http://")
		if onion == "" {
			onion = startupOverlayAddresses["Tor"]
		}
		if onion != "" {
			log.Printf("Tor: %s", onion)
		}
		i2p := strings.TrimPrefix(info.I2PURL, "http://")
		if i2p == "" {
			i2p = startupOverlayAddresses["I2P"]
		}
		if i2p != "" {
			log.Printf("I2P: %s", i2p)
		}
		startupBannerPrinted = true
		if setupTokenToDisclose != "" {
			logging.ConsoleMu.Lock()
			_, _ = os.Stdout.WriteString(setupTokenDisclosure(router.Translate("setup.token.label", *lang), setupTokenToDisclose))
			logging.ConsoleMu.Unlock()
		}
		if setupTokenPendingMessage != "" {
			log.Print(setupTokenPendingMessage)
		}
	})
	if updateAttemptVersion != "" {
		srv.SetStartupReadyHook(func() error {
			if err := writeUpdateReady(cfg.DataDir, updateAttemptVersion); err != nil {
				return err
			}
			if updateWatchdog != nil {
				updateWatchdog.Stop()
			}
			return nil
		})
	}
	srv.SetLogRotationHandler(func() error { return router.RotateLogs(time.Now().UTC()) })
	router.SetIPBlockManager(srv.IPBlockManager())
	router.SetRestoreRequester(func(filename, password, scheduledPassword string) error {
		return srv.RequestRestore(server.RestoreRequest{Filename: filename, Password: password, ScheduledBackupPassword: scheduledPassword})
	})
	router.SetSSLRenewer(srv.RenewCertificateContext)
	router.SetI2PManager(srv.I2PManager())
	router.SetTorService(srv.TorService())
	handler.SetAppVersion(Version)
	router.SetBackupAppVersion(Version)
	srv.SetGeoIPService(router.GeoIPService())
	srv.SetBlocklistService(router.BlocklistService())
	srv.SetHealthStats(router.HealthStats())

	// Start server (blocks until shutdown)
	if err := srv.StartWithListenersAndSignals(privilegedListener, privilegedHTTPSListener, platformServiceSignals); err != nil {
		if errors.Is(err, server.ErrRestartRequired) || errors.Is(err, server.ErrUpdateStaged) {
			return 75
		}
		if updateAttemptVersion != "" {
			if auditErr := recordUpdateEvent(cfg, "update.failed", map[string]string{"previous_version": "unknown", "attempted_version": updateAttemptVersion, "failure_stage": "readiness", "reason": "candidate_start_failed"}, true); auditErr != nil {
				log.Printf("Could not report failed update candidate: %v", auditErr)
			}
		}
		log.Printf("Server error: %v", err)
		return 1
	}

	return 0
}

func updateHelpRequested(args []string) bool {
	for i, arg := range args {
		if arg == "--update=--help" || arg == "--update=-h" {
			return true
		}
		if arg == "--update" && i+1 < len(args) && (args[i+1] == "--help" || args[i+1] == "-h") {
			return true
		}
	}
	return false
}

func serverStartupBanner(cfg *config.Config, srv *server.Server, router *handler.Router, lang string, firstRun bool, started time.Time) serverbanner.ServerBannerInfo {
	appName := filepath.Base(os.Args[0])
	if appName == "." || appName == string(filepath.Separator) || appName == "" {
		appName = "cassocial"
	}
	mode := config.GetAppModeString(cfg.Server.Mode, cfg.Server.Debug)
	urls, setupURL := startupServerURLs(cfg.Server)
	startupZone := time.UTC
	if name := os.Getenv("TZ"); name != "" {
		if zone, err := time.LoadLocation(name); err == nil {
			startupZone = zone
		}
	} else if zone, err := time.LoadLocation("America/New_York"); err == nil {
		startupZone = zone
	}
	info := serverbanner.ServerBannerInfo{
		AppName:         appName,
		Version:         Version,
		AppMode:         mode,
		StartupDatetime: commonI18n.FormatTimeInZone(started, lang, startupZone),
		URLs:            urls,
		Port:            strconv.Itoa(cfg.Server.Port),
		Translate:       func(key string) string { return router.Translate(key, lang) },
		AdminToken: func() string {
			if cfg.Server.TokenGenerated {
				return cfg.Server.OperatorToken
			}
			return ""
		}(),
	}
	info.RunUser = strconv.Itoa(os.Geteuid())
	if current, err := user.Current(); err == nil {
		info.RunUser = current.Username
	}
	if runtime.GOOS != "windows" {
		groupID := strconv.Itoa(os.Getegid())
		if current, err := user.LookupGroupId(groupID); err == nil {
			info.RunGroup = current.Name
		} else {
			info.RunGroup = groupID
		}
	}
	if addresses := config.DiscoveredPublicIPs(); len(addresses) > 0 {
		info.GlobalIP = addresses[0].String()
	}
	onionAddress := ""
	i2pAddress := ""
	var overlayWait sync.WaitGroup
	if status := srv.TorService().GetStatus(); status["enabled"] == true {
		overlayWait.Add(1)
		go func() {
			defer overlayWait.Done()
			onionAddress = srv.TorService().WaitForOnionAddress(5 * time.Second)
		}()
	}
	i2pState, _, currentI2PAddress := srv.I2PManager().State()
	switch i2pState {
	case "starting", "building":
		overlayWait.Add(1)
		go func() {
			defer overlayWait.Done()
			i2pAddress = srv.I2PManager().WaitForAddress(5 * time.Second)
		}()
	case "running":
		i2pAddress = currentI2PAddress
	}
	overlayWait.Wait()
	if onionAddress != "" {
		info.OnionURL = "http://" + onionAddress
	}
	if onion := srv.TorService().GetOnionAddress(); onion != "" {
		info.OnionURL = "http://" + onion
	}
	if i2pAddress != "" {
		info.I2PURL = "http://" + i2pAddress
	}
	if state, _, address := srv.I2PManager().State(); state == "running" && address != "" {
		info.I2PURL = "http://" + address
	}
	if firstRun && setupURL != "" {
		info.SetupURL = setupURL + "/server/" + cfg.Server.AdminPath + "/setup"
	}
	return info
}

func setupTokenDisclosure(label, token string) string {
	if label == "" || token == "" {
		return ""
	}
	return "\n" + label + ": " + token + "\n"
}

func startupServerURLs(serverConfig config.ServerConfig) ([]string, string) {
	serverConfigSnapshot := &config.Config{Server: serverConfig}
	primaryURL, ok := config.BuildStartupURL(serverConfigSnapshot, "")
	if !ok {
		return nil, ""
	}
	if serverConfig.SSL.Enabled && serverConfig.PortPair {
		httpConfig := *serverConfigSnapshot
		httpConfig.Server.SSL.Enabled = false
		httpConfig.Server.PortPair = false
		httpURL, ok := config.BuildStartupURL(&httpConfig, "")
		if !ok {
			return nil, ""
		}
		return []string{httpURL, primaryURL}, primaryURL
	}
	return []string{primaryURL}, primaryURL
}

func formatBannerURL(proto, host string, port int) string {
	urlHost := host
	if net.ParseIP(host) != nil {
		urlHost = "[" + host + "]"
	}
	defaultPort := 80
	if proto == "https" {
		defaultPort = 443
	}
	if port == defaultPort {
		return proto + "://" + urlHost
	}
	return proto + "://" + net.JoinHostPort(host, strconv.Itoa(port))
}

func validateUnprivilegedPort(port int) error {
	if port > 0 && port < 1024 {
		return fmt.Errorf("port %d requires elevated privileges; user-mode servers must use port 1024 or higher", port)
	}
	return nil
}

func isGoTestProcess() bool {
	return strings.HasSuffix(filepath.Base(os.Args[0]), ".test")
}

func shouldDropCommandPrivileges(goos string, euid int, testProcess, serviceCommand, statusCommand bool, maintenanceCommand, updateCommand string) bool {
	return goos != "windows" && euid == 0 && !testProcess && !serviceCommand && (statusCommand || maintenanceCommand != "" || updateCommand != "")
}

func shouldPrepareSystemServicePaths(goos string, euid int, testProcess, serviceCommand, statusCommand bool, maintenanceCommand, updateCommand string) bool {
	return goos != "windows" && euid == 0 && !testProcess && !serviceCommand && !statusCommand && maintenanceCommand == "" && updateCommand == ""
}

func printVersion() {
	// Use actual binary name (AI.md PART 7 - binary naming rules)
	binaryName := filepath.Base(os.Args[0])

	fmt.Printf("%s %s (%s)\n", binaryName, Version, shortCommitID())
	fmt.Printf("Built: %s\n", BuildDate)          // Already in ISO 8601 from Makefile
	fmt.Printf("Go: %s\n", runtime.Version()[2:]) // Remove "go" prefix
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
	// Use actual binary name (AI.md PART 7 - binary naming rules)
	binaryName := filepath.Base(os.Args[0])

	fmt.Printf("%s - Self-hosted link aggregator and social profile\n", binaryName)
	fmt.Println()
	fmt.Println("Usage:")
	fmt.Printf("  %s [options]\n", binaryName)
	fmt.Println()
	fmt.Println("Options:")
	fmt.Println("  -h, --help                          Show this help message")
	fmt.Println("  -v, --version                       Show version information")
	fmt.Println("  --color {auto|on|off}               Color output (default: auto; respects NO_COLOR)")
	fmt.Println("  --lang CODE                         Language code (default: auto from LANG env)")
	fmt.Printf("  Supported languages: %s\n", strings.Join(commonI18n.LanguageCodes(), ", "))
	fmt.Println("  --shell {completions|init} [SHELL]  Shell integration (auto-detect if SHELL omitted)")
	fmt.Println("  --mode {production|development|debug} Set application mode")
	fmt.Println("  --config {dir}                   Configuration directory")
	fmt.Println("  --data {dir}                     Data directory")
	fmt.Println("  --cache {dir}                    Cache directory")
	fmt.Println("  --log {dir}                      Log directory")
	fmt.Println("  --backup {dir}                   Backup directory")
	fmt.Println("  --pid {file}                     PID file path")
	fmt.Println("  --address {addr}                 Listen address")
	fmt.Println("  --port {port|http,https}         Listen port or HTTP,HTTPS pair")
	fmt.Println("  --baseurl {path}                 URL path prefix (default: /)")
	fmt.Println("  --debug                        Enable debug mode")
	fmt.Println("  --i2p                         Enable the I2P eepsite")
	fmt.Println("  --status                       Show status and health")
	fmt.Println("  --daemon                       Run as daemon")
	fmt.Println("  --service {cmd}                Service management")
	fmt.Println("  --maintenance {cmd}            Maintenance operations")
	fmt.Println("  --update {cmd}                 Update operations")
	fmt.Println()
	fmt.Println("Service Commands:")
	fmt.Println("  start, stop, restart, reload, --install, --uninstall")
	fmt.Println()
	fmt.Println("Maintenance Commands:")
	fmt.Println("  backup, restore, update, mode, setup, setup-token")
	fmt.Println()
	fmt.Println("Update Commands:")
	fmt.Println("  check, yes, branch {stable|beta|devel}")
	fmt.Println()
	fmt.Printf("Run '%s <flag> --help' (for example `--service --help`) for detailed help on any command flag.\n", binaryName)
	fmt.Println()
	fmt.Println("Exit Codes (0 success, 1 error, 2 usage; codes above 2 this binary can return):")
	fmt.Println("65  invalid input data              66  input not found")
	fmt.Println("69  service unavailable             74  I/O error")
	fmt.Println("75  temporary failure, retry        77  permission denied")
	fmt.Println("78  configuration cannot be used")
}

// handleStatus is implemented in cli_ops.go

func resolveServerOutputSetting(environment string, configured interface{}) (*bool, error) {
	value := configured
	if environment != "" {
		value = environment
	}
	switch setting := value.(type) {
	case nil:
		return nil, nil
	case bool:
		return &setting, nil
	case string:
		setting = strings.TrimSpace(setting)
		if strings.EqualFold(setting, "auto") || setting == "" {
			return nil, nil
		}
		enabled, err := config.ParseBool(setting, false)
		if err != nil {
			return nil, fmt.Errorf("expected auto or a boolean: %w", err)
		}
		return &enabled, nil
	default:
		return nil, fmt.Errorf("expected a boolean or auto, yes, or no")
	}
}
