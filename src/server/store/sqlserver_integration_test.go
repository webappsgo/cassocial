package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSQLServerIntegrationSchemaAccountsAndProfiles(t *testing.T) {
	connectionURL := strings.TrimSpace(os.Getenv("CASSOCIAL_TEST_SQLSERVER_URL"))
	if connectionURL == "" {
		if strings.EqualFold(os.Getenv("CI"), "true") {
			t.Fatal("CASSOCIAL_TEST_SQLSERVER_URL is required in CI")
		}
		t.Skip("CASSOCIAL_TEST_SQLSERVER_URL is not set")
	}
	adminURL, err := url.Parse(connectionURL)
	if err != nil || (adminURL.Scheme != "sqlserver" && adminURL.Scheme != "mssql") || adminURL.Host == "" || adminURL.User == nil {
		t.Fatal("CASSOCIAL_TEST_SQLSERVER_URL must be a credentialed SQL Server URL")
	}
	adminURL.Scheme = "sqlserver"
	query := adminURL.Query()
	query.Set("database", "master")
	adminURL.RawQuery = query.Encode()
	adminDB, err := sql.Open("sqlserver", adminURL.String())
	if err != nil {
		t.Fatalf("open SQL Server admin connection: %v", err)
	}
	defer func() { _ = adminDB.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var pingErr error
	for {
		pingErr = adminDB.PingContext(ctx)
		if pingErr == nil {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatalf("connect to SQL Server before timeout: %v (last error: %v)", ctx.Err(), pingErr)
		case <-time.After(2 * time.Second):
		}
	}

	databaseName := "cassocial_test_" + strings.ReplaceAll(NewUUID(), "-", "")
	if _, err := adminDB.ExecContext(ctx, "CREATE DATABASE ["+databaseName+"]"); err != nil {
		t.Fatalf("create isolated SQL Server test database: %v", err)
	}
	defer func() {
		_, _ = adminDB.ExecContext(context.Background(), "ALTER DATABASE ["+databaseName+"] SET SINGLE_USER WITH ROLLBACK IMMEDIATE")
		_, _ = adminDB.ExecContext(context.Background(), "DROP DATABASE ["+databaseName+"]")
	}()

	databaseURL := *adminURL
	query = databaseURL.Query()
	query.Set("database", databaseName)
	databaseURL.RawQuery = query.Encode()
	db, err := Connect("mssql", databaseURL.String())
	if err != nil {
		t.Fatalf("open isolated SQL Server database: %v", err)
	}
	defer func() { _ = db.Close() }()
	passkeysTable := db.tableName("passkeys")
	legacyPasskeysDDL := fmt.Sprintf(`CREATE TABLE %s (
		id NVARCHAR(128) PRIMARY KEY,
		credential_id NVARCHAR(255) NOT NULL UNIQUE,
		user_id BIGINT NOT NULL,
		name NVARCHAR(64) NOT NULL,
		public_key NVARCHAR(MAX) NOT NULL,
		rp_id NVARCHAR(MAX) NOT NULL DEFAULT '',
		sign_count BIGINT NOT NULL DEFAULT 0,
		status NVARCHAR(16) NOT NULL DEFAULT 'active',
		pending_expires_at DATETIME2,
		created_at DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
		last_used_at DATETIME2
	)`, passkeysTable)
	if _, err := db.Exec(legacyPasskeysDDL); err != nil {
		t.Fatalf("create legacy SQL Server passkey schema: %v", err)
	}
	trustedDevicesTable := db.tableName("trusted_devices")
	if _, err := db.Exec(fmt.Sprintf(`CREATE TABLE %s (
		id NVARCHAR(128) PRIMARY KEY,
		user_type NVARCHAR(MAX) NOT NULL,
		user_id BIGINT NOT NULL,
		device_hash NVARCHAR(128) NOT NULL,
		name NVARCHAR(128),
		created_at BIGINT NOT NULL,
		expires_at BIGINT NOT NULL,
		last_used BIGINT
	)`, trustedDevicesTable)); err != nil {
		t.Fatalf("create legacy SQL Server trusted device schema: %v", err)
	}
	outboxTable := complianceUserTable(db, "privacy_cleanup_outbox")
	if _, err := db.Exec(fmt.Sprintf(`CREATE TABLE %s (
		id NVARCHAR(128) PRIMARY KEY,
		request_id NVARCHAR(MAX) NOT NULL,
		subject_ref NVARCHAR(128) NOT NULL,
		target_kind NVARCHAR(16) NOT NULL,
		target NVARCHAR(255) NOT NULL,
		action NVARCHAR(64) NOT NULL,
		reference_enc NVARCHAR(512) NOT NULL,
		attempts INT NOT NULL DEFAULT 0,
		next_attempt_at BIGINT NOT NULL,
		last_error_code NVARCHAR(64),
		created_at BIGINT NOT NULL,
		updated_at BIGINT NOT NULL
	)`, outboxTable)); err != nil {
		t.Fatalf("create legacy SQL Server privacy outbox schema: %v", err)
	}
	legacyPasskeyCreatedAt := time.Date(2026, 12, 20, 12, 30, 0, 0, time.UTC)
	legacyPasskeyPendingExpiresAt := legacyPasskeyCreatedAt.Add(15 * time.Minute)
	legacyPasskeyLastUsedAt := legacyPasskeyCreatedAt.Add(-time.Minute)
	if _, err := db.ExecR(fmt.Sprintf(`INSERT INTO %s (id, credential_id, user_id, name, public_key, rp_id, pending_expires_at, created_at, last_used_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, passkeysTable), "legacy-passkey", "legacy-credential", 1, "Legacy passkey", "legacy-public-key", "example.invalid", legacyPasskeyPendingExpiresAt, legacyPasskeyCreatedAt, legacyPasskeyLastUsedAt); err != nil {
		t.Fatalf("seed legacy SQL Server passkey: %v", err)
	}
	if _, err := db.ExecR(fmt.Sprintf(`INSERT INTO %s (id, user_type, user_id, device_hash, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)`, trustedDevicesTable), "legacy-device", "user", 1, "legacy-device-hash", 1, 2); err != nil {
		t.Fatalf("seed legacy SQL Server trusted device: %v", err)
	}
	legacyRequestID := "11111111-1111-4111-8111-111111111111"
	if _, err := db.ExecR(fmt.Sprintf(`INSERT INTO %s (id, request_id, subject_ref, target_kind, target, action, reference_enc, next_attempt_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, outboxTable), "legacy-cleanup", legacyRequestID, "legacy-subject", "database", "users", "delete", "enc:v1:legacy", 1, 1, 1); err != nil {
		t.Fatalf("seed legacy SQL Server privacy cleanup request: %v", err)
	}
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("initialize SQL Server schema: %v", err)
	}
	var migratedRPID string
	if err := db.QueryRowR(fmt.Sprintf(`SELECT rp_id FROM %s WHERE id = ?`, passkeysTable), "legacy-passkey").Scan(&migratedRPID); err != nil || migratedRPID != "example.invalid" {
		t.Fatalf("migrate SQL Server passkey RP ID: value=%q error=%v", migratedRPID, err)
	}
	var migratedPasskeyState string
	if err := db.QueryRowR(fmt.Sprintf(`SELECT state FROM %s WHERE id = ?`, passkeysTable), "legacy-passkey").Scan(&migratedPasskeyState); err != nil || migratedPasskeyState != "active" {
		t.Fatalf("migrate legacy SQL Server passkey state: state=%q error=%v", migratedPasskeyState, err)
	}
	var migratedPasskeyCreatedAt, migratedPasskeyPendingExpiresAt, migratedPasskeyLastUsedAt int64
	if err := db.QueryRowR(fmt.Sprintf(`SELECT created_at, pending_expires_at, last_used FROM %s WHERE id = ?`, passkeysTable), "legacy-passkey").Scan(&migratedPasskeyCreatedAt, &migratedPasskeyPendingExpiresAt, &migratedPasskeyLastUsedAt); err != nil {
		t.Fatalf("read migrated SQL Server passkey timestamps: %v", err)
	}
	if migratedPasskeyCreatedAt != legacyPasskeyCreatedAt.Unix() || migratedPasskeyPendingExpiresAt != legacyPasskeyPendingExpiresAt.Unix() || migratedPasskeyLastUsedAt != legacyPasskeyLastUsedAt.Unix() {
		t.Fatalf("migrated SQL Server passkey timestamps = (%d, %d, %d); want (%d, %d, %d)", migratedPasskeyCreatedAt, migratedPasskeyPendingExpiresAt, migratedPasskeyLastUsedAt, legacyPasskeyCreatedAt.Unix(), legacyPasskeyPendingExpiresAt.Unix(), legacyPasskeyLastUsedAt.Unix())
	}
	if _, err := db.ExecR(fmt.Sprintf(`UPDATE %s SET status = 'pending_ack' WHERE id = ?`, passkeysTable), "legacy-passkey"); err != nil {
		t.Fatalf("simulate interrupted SQL Server passkey state migration: %v", err)
	}
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("repeat SQL Server schema initialization: %v", err)
	}
	if err := db.QueryRowR(fmt.Sprintf(`SELECT state FROM %s WHERE id = ?`, passkeysTable), "legacy-passkey").Scan(&migratedPasskeyState); err != nil || migratedPasskeyState != "pending_ack" {
		t.Fatalf("resume SQL Server passkey state migration: state=%q error=%v", migratedPasskeyState, err)
	}
	for _, column := range []struct {
		table string
		name  string
		bytes int
	}{
		{trustedDevicesTable, "user_type", 32},
		{outboxTable, "request_id", 72},
	} {
		var maxLength int
		if err := db.QueryRow(`SELECT max_length FROM sys.columns WHERE object_id = OBJECT_ID(?) AND name = ?`, column.table, column.name).Scan(&maxLength); err != nil || maxLength != column.bytes {
			t.Fatalf("SQL Server %s.%s width = %d bytes, want %d (error: %v)", column.table, column.name, maxLength, column.bytes, err)
		}
	}
	var migratedRequestID string
	if err := db.QueryRowR(fmt.Sprintf(`SELECT request_id FROM %s WHERE id = ?`, outboxTable), "legacy-cleanup").Scan(&migratedRequestID); err != nil || migratedRequestID != legacyRequestID {
		t.Fatalf("migrate SQL Server privacy cleanup request ID: value=%q error=%v", migratedRequestID, err)
	}
	widthGuardTable := db.tableName("legacy_width_guard")
	if _, err := db.Exec(fmt.Sprintf(`CREATE TABLE %s (value NVARCHAR(MAX) NOT NULL)`, widthGuardTable)); err != nil {
		t.Fatalf("create SQL Server width guard table: %v", err)
	}
	if _, err := db.Exec(fmt.Sprintf(`INSERT INTO %s (value) VALUES (?)`, widthGuardTable), strings.Repeat("x", 17)); err != nil {
		t.Fatalf("seed oversized SQL Server width guard value: %v", err)
	}
	if err := db.ensureSQLServerVarcharWidth(widthGuardTable, "value", "NVARCHAR(16)", 32); err == nil {
		t.Fatal("SQL Server width migration accepted an oversized stored value")
	}
	var guardedMaxLength int
	if err := db.QueryRow(`SELECT max_length FROM sys.columns WHERE object_id = OBJECT_ID(?) AND name = 'value'`, widthGuardTable).Scan(&guardedMaxLength); err != nil || guardedMaxLength != -1 {
		t.Fatalf("SQL Server oversized value changed column width to %d bytes (error: %v)", guardedMaxLength, err)
	}
	shared := map[string]string{"server.name": `"Cassocial SQL Server"`, "limit.max_body_size": `"16MiB"`}
	seeded, err := db.InitializeClusterConfig(ctx, shared, "node-sqlserver-test")
	if err != nil || !seeded {
		t.Fatalf("seed SQL Server shared configuration: seeded=%t error=%v", seeded, err)
	}
	seeded, err = db.InitializeClusterConfig(ctx, map[string]string{"server.name": `"must-not-replace"`}, "node-sqlserver-second")
	if err != nil || seeded {
		t.Fatalf("repeat SQL Server shared configuration seed: seeded=%t error=%v", seeded, err)
	}
	entries, err := db.ListClusterConfigEntries()
	if err != nil || len(entries) != len(shared) {
		t.Fatalf("read seeded SQL Server shared configuration: entries=%d error=%v", len(entries), err)
	}
	for _, entry := range entries {
		if entry.Value != shared[entry.Key] {
			t.Fatalf("SQL Server shared setting %q = %q, want %q", entry.Key, entry.Value, shared[entry.Key])
		}
	}
	globalState := ClusterState{Key: "cluster.integration", Value: json.RawMessage(`{"revision":1}`)}
	if err := db.SetClusterState(ctx, globalState); err != nil {
		t.Fatalf("insert SQL Server global cluster state: %v", err)
	}
	globalState.Value = json.RawMessage(`{"revision":2}`)
	if err := db.SetClusterState(ctx, globalState); err != nil {
		t.Fatalf("update SQL Server global cluster state: %v", err)
	}
	nodeState := ClusterState{Key: globalState.Key, NodeID: "node-sqlserver-test", Value: json.RawMessage(`{"revision":3}`)}
	if err := db.SetClusterState(ctx, nodeState); err != nil {
		t.Fatalf("insert SQL Server node-owned cluster state: %v", err)
	}
	for _, expected := range []ClusterState{globalState, nodeState} {
		actual, err := db.GetClusterState(expected.Key, expected.NodeID)
		if err != nil || actual.NodeID != expected.NodeID || string(actual.Value) != string(expected.Value) {
			t.Fatalf("read SQL Server cluster state for node %q: state=%#v error=%v", expected.NodeID, actual, err)
		}
		if actual.UpdatedAt.IsZero() {
			t.Fatalf("SQL Server cluster state for node %q has no update timestamp", expected.NodeID)
		}
	}
	nodeStates, err := db.ListClusterState(nodeState.NodeID)
	if err != nil || len(nodeStates) != 1 || nodeStates[0].Key != nodeState.Key || string(nodeStates[0].Value) != string(nodeState.Value) {
		t.Fatalf("list SQL Server node-owned state: states=%#v error=%v", nodeStates, err)
	}
	const concurrentWriters = 12
	startWrites := make(chan struct{})
	writeErrors := make(chan error, concurrentWriters)
	var writeGroup sync.WaitGroup
	for writer := range concurrentWriters {
		writeGroup.Add(1)
		go func(writer int) {
			defer writeGroup.Done()
			<-startWrites
			state := ClusterState{
				Key:    "cluster.concurrent",
				NodeID: "node-sqlserver-race",
				Value:  json.RawMessage(fmt.Sprintf(`{"writer":%d}`, writer)),
			}
			if err := db.SetClusterState(ctx, state); err != nil {
				writeErrors <- fmt.Errorf("writer %d: %w", writer, err)
			}
		}(writer)
	}
	close(startWrites)
	writeGroup.Wait()
	close(writeErrors)
	for err := range writeErrors {
		t.Errorf("concurrent SQL Server cluster-state upsert failed: %v", err)
	}
	concurrentState, err := db.GetClusterState("cluster.concurrent", "node-sqlserver-race")
	if err != nil {
		t.Fatalf("read concurrent SQL Server cluster state: %v", err)
	}
	var concurrentValue struct {
		Writer int `json:"writer"`
	}
	if err := json.Unmarshal(concurrentState.Value, &concurrentValue); err != nil || concurrentValue.Writer < 0 || concurrentValue.Writer >= concurrentWriters {
		t.Fatalf("concurrent SQL Server cluster state value %q is invalid (error: %v)", concurrentState.Value, err)
	}
	clusterKey := []byte("0123456789abcdef0123456789abcdef")
	seededSecrets, err := db.InitializeClusterSecrets(ctx, map[string]string{"server.token": "sqlserver-initial-token"}, clusterKey, "node-sqlserver-test")
	if err != nil || !seededSecrets {
		t.Fatalf("seed SQL Server cluster secrets: seeded=%t error=%v", seededSecrets, err)
	}
	secretVersion, err := db.WriteClusterSecret(ctx, "server.token", "sqlserver-updated-token", clusterKey, "node:node-sqlserver-test")
	if err != nil || secretVersion != 2 {
		t.Fatalf("update SQL Server cluster secret: version=%d error=%v", secretVersion, err)
	}
	secretEntries, err := db.ListClusterSecretEntries()
	if err != nil || len(secretEntries) != 1 || !strings.HasPrefix(secretEntries[0].ValueEnc, "enc:v1:") || secretEntries[0].ValueEnc == "sqlserver-updated-token" {
		t.Fatalf("SQL Server cluster secret is not encrypted at rest: entries=%#v error=%v", secretEntries, err)
	}
	secretValues, err := db.DecryptedClusterSecrets(clusterKey)
	if err != nil || secretValues["server.token"] != "sqlserver-updated-token" {
		t.Fatalf("read SQL Server cluster secret: values=%#v error=%v", secretValues, err)
	}
	const concurrentSecretWriters = 8
	startSecretWrites := make(chan struct{})
	secretWriteErrors := make(chan error, concurrentSecretWriters)
	concurrentSecretValues := make(map[string]struct{}, concurrentSecretWriters)
	var secretWriteGroup sync.WaitGroup
	for writer := range concurrentSecretWriters {
		secretValue := fmt.Sprintf("sqlserver-concurrent-token-%d", writer)
		concurrentSecretValues[secretValue] = struct{}{}
		secretWriteGroup.Add(1)
		go func(secretValue string) {
			defer secretWriteGroup.Done()
			<-startSecretWrites
			if _, err := db.WriteClusterSecret(ctx, "server.token", secretValue, clusterKey, "node:node-sqlserver-test"); err != nil {
				secretWriteErrors <- fmt.Errorf("write %s: %w", secretValue, err)
			}
		}(secretValue)
	}
	close(startSecretWrites)
	secretWriteGroup.Wait()
	close(secretWriteErrors)
	for err := range secretWriteErrors {
		t.Errorf("concurrent SQL Server cluster secret write failed: %v", err)
	}
	secretVersion, err = db.ClusterSecretVersion(ctx)
	if err != nil || secretVersion != 2+concurrentSecretWriters {
		t.Fatalf("SQL Server concurrent cluster secret version = %d, error=%v", secretVersion, err)
	}
	secretValues, err = db.DecryptedClusterSecrets(clusterKey)
	if err != nil {
		t.Fatalf("read concurrent SQL Server cluster secret: %v", err)
	}
	if _, ok := concurrentSecretValues[secretValues["server.token"]]; !ok {
		t.Fatalf("SQL Server cluster secret did not retain one serialized concurrent write: %q", secretValues["server.token"])
	}
	deletedSecretVersion, err := db.DeleteClusterSecret(ctx, "server.token", clusterKey, "node:node-sqlserver-test")
	if err != nil || deletedSecretVersion != 3+concurrentSecretWriters {
		t.Fatalf("delete SQL Server cluster secret: version=%d error=%v", deletedSecretVersion, err)
	}
	secretValues, err = db.DecryptedClusterSecrets(clusterKey)
	if err != nil || len(secretValues) != 0 {
		t.Fatalf("read deleted SQL Server cluster secret: values=%#v error=%v", secretValues, err)
	}
	secretAudits, err := db.PendingClusterSecretAudits(ctx)
	if err != nil || len(secretAudits) != 3+concurrentSecretWriters {
		t.Fatalf("list SQL Server cluster secret audit events: events=%#v error=%v", secretAudits, err)
	}
	for index, event := range secretAudits {
		if event.Key != "server.token" || event.NodeID != "node-sqlserver-test" || event.Version != int64(index+1) {
			t.Fatalf("SQL Server cluster secret audit event is invalid: %#v", event)
		}
		if err := db.MarkClusterSecretAuditDelivered(ctx, event.Key, event.Version); err != nil {
			t.Fatalf("mark SQL Server cluster secret audit delivered: %v", err)
		}
	}
	secretAudits, err = db.PendingClusterSecretAudits(ctx)
	if err != nil || len(secretAudits) != 0 {
		t.Fatalf("list delivered SQL Server cluster secret audit events: events=%#v error=%v", secretAudits, err)
	}
	roles, err := db.ListServerRoles()
	if err != nil {
		t.Fatalf("list SQL Server built-in roles: %v", err)
	}
	if len(roles) != 3 {
		t.Fatalf("SQL Server built-in roles = %d, want 3", len(roles))
	}
	if _, err := db.ServerRoleID("user"); err != nil {
		t.Fatalf("resolve SQL Server user role: %v (roles: %#v)", err, roles)
	}
	if _, err := db.AccountKeyType("user"); err != nil {
		t.Fatalf("inspect SQL Server user key type: %v", err)
	}

	user := &User{
		Username:      "sqlserver-" + strings.ReplaceAll(NewUUID(), "-", "")[:12],
		Email:         "sqlserver-" + strings.ReplaceAll(NewUUID(), "-", "")[:12] + "@example.invalid",
		PasswordHash:  "integration-hash",
		Role:          "user",
		Status:        "active",
		EmailVerified: true,
	}
	if err := db.CreateUser(user); err != nil {
		t.Fatalf("create SQL Server user: %v", err)
	}
	if user.ID == "" {
		t.Fatal("SQL Server user insert did not return an identity")
	}
	listedUsers, err := db.ListUsers(10, 0)
	if err != nil || len(listedUsers) != 1 || listedUsers[0].ID != user.ID {
		t.Fatalf("page SQL Server users: users=%#v error=%v", listedUsers, err)
	}
	activityAt := time.Now().UTC()
	if err := db.RecordUserActivity(user.ID, "api_request", "success", activityAt); err != nil {
		t.Fatalf("record SQL Server API activity: %v", err)
	}
	if err := db.RecordUserActivity(user.ID, "login", "success", activityAt); err != nil {
		t.Fatalf("record SQL Server login activity: %v", err)
	}
	loginActivity, err := db.ListUserLoginActivity(user.ID, 10)
	if err != nil || len(loginActivity) != 1 || loginActivity[0].Result != "success" {
		t.Fatalf("list SQL Server login activity: events=%#v error=%v", loginActivity, err)
	}
	usage, err := db.ListUserAPIUsage(user.ID, 30)
	if err != nil || len(usage) != 1 || usage[0].RequestCount != 1 {
		t.Fatalf("list SQL Server API usage: usage=%#v error=%v", usage, err)
	}
	notification := &WebNotification{ID: "sqlserver-integration-notification", Type: "security", Title: "SQL Server integration", Message: "query coverage", CreatedAt: activityAt}
	if err := db.AddUserNotification(user.ID, notification); err != nil {
		t.Fatalf("add SQL Server user notification: %v", err)
	}
	notifications, err := db.ListUserNotifications(user.ID, false, 10)
	if err != nil || len(notifications) != 1 || notifications[0].ID != notification.ID {
		t.Fatalf("list SQL Server user notifications: notifications=%#v error=%v", notifications, err)
	}
	originAt := activityAt.Truncate(time.Second)
	if err := db.RecordLearnedOrigin("proxy-sqlserver.example", "https", originAt); err != nil {
		t.Fatalf("record SQL Server learned origin: %v", err)
	}
	if err := db.RecordLearnedOriginSample("proxy-sqlserver.example", originAt, time.Minute); err != nil {
		t.Fatalf("record SQL Server learned-origin sample: %v", err)
	}
	origins, err := db.ListLearnedOrigins(originAt)
	if err != nil || len(origins) != 1 || origins[0] != "proxy-sqlserver.example" {
		t.Fatalf("list SQL Server learned origins: origins=%#v error=%v", origins, err)
	}
	originSamples, err := db.ListLearnedOriginSamples(originAt, time.Minute)
	if err != nil || len(originSamples) != 1 || originSamples[0] != "proxy-sqlserver.example" {
		t.Fatalf("list SQL Server learned-origin samples: origins=%#v error=%v", originSamples, err)
	}
	originScheme, err := db.LatestLearnedOriginScheme()
	if err != nil || originScheme != "https" {
		t.Fatalf("read SQL Server learned-origin scheme: scheme=%q error=%v", originScheme, err)
	}
	if err := db.CleanupLearnedOrigins(originAt); err != nil {
		t.Fatalf("clean SQL Server learned origins: %v", err)
	}
	schedulerTask := SchedulerTask{ID: "sqlserver_integration", Name: "SQL Server integration", TaskType: "local", Enabled: true, Schedule: "0 0 * * *"}
	if err := db.SaveSchedulerTask(schedulerTask); err != nil {
		t.Fatalf("save SQL Server scheduler task: %v", err)
	}
	schedulerRunID, err := db.BeginSchedulerRun(schedulerTask.ID, "node-sqlserver-test", activityAt)
	if err != nil {
		t.Fatalf("begin SQL Server scheduler run: %v", err)
	}
	if err := db.FinishSchedulerRun(SchedulerRun{ID: schedulerRunID, TaskID: schedulerTask.ID, NodeID: "node-sqlserver-test", StartedAt: activityAt.Unix(), FinishedAt: activityAt.Add(time.Second).Unix(), Status: "success", DurationMS: 1000, RunCount: 1}); err != nil {
		t.Fatalf("finish SQL Server scheduler run: %v", err)
	}
	schedulerRuns, err := db.ListSchedulerRuns(schedulerTask.ID, 10)
	if err != nil || len(schedulerRuns) != 1 || schedulerRuns[0].Status != "success" {
		t.Fatalf("list SQL Server scheduler runs: runs=%#v error=%v", schedulerRuns, err)
	}
	captchaID := "sqlserver-integration-expired-captcha"
	if err := db.CreateCaptchaChallenge(captchaID, "answer-hash", activityAt.Add(-time.Minute)); err != nil {
		t.Fatalf("create SQL Server expired CAPTCHA challenge: %v", err)
	}
	removedExpiredTokens, err := db.CleanupExpiredTokens(ctx, activityAt)
	if err != nil || removedExpiredTokens != 1 {
		t.Fatalf("clean SQL Server expired tokens: removed=%d error=%v", removedExpiredTokens, err)
	}
	removedChallenges, err := db.CleanupExpiredCaptchaChallenges(activityAt)
	if err != nil || removedChallenges != 0 {
		t.Fatalf("clean SQL Server CAPTCHA challenges after token cleanup: removed=%d error=%v", removedChallenges, err)
	}
	blockTime := activityAt.Truncate(time.Second)
	if err := db.SaveIPBlock(ctx, IPBlockRecord{CIDR: "203.0.113.0/24", IP: "203.0.113.8", Type: "manual", Reason: "integration", BlockedAt: blockTime, BlockedBy: "admin"}); err != nil {
		t.Fatalf("save SQL Server IP block: %v", err)
	}
	ipHistory, err := db.ListIPBlockHistory(10)
	if err != nil || len(ipHistory) != 1 || ipHistory[0].CIDR != "203.0.113.0/24" {
		t.Fatalf("list SQL Server IP block history: history=%#v error=%v", ipHistory, err)
	}
	removedBlock, err := db.RemoveIPBlock(ctx, "203.0.113.0/24", "admin", "integration cleanup", blockTime.Add(time.Second))
	if err != nil || !removedBlock {
		t.Fatalf("remove SQL Server IP block: removed=%t error=%v", removedBlock, err)
	}

	profile := &Profile{
		ID:               NewUUID(),
		UserID:           user.ID,
		Slug:             "sqlserver-" + strings.ReplaceAll(NewUUID(), "-", "")[:12],
		DisplayName:      "SQL Server profile",
		ShowUsernames:    true,
		IsPublic:         true,
		AnalyticsEnabled: true,
		CreatedAt:        time.Now().UTC(),
		UpdatedAt:        time.Now().UTC(),
	}
	if err := db.CreateProfile(profile); err != nil {
		t.Fatalf("create SQL Server profile: %v", err)
	}
	if err := db.UpdateProfileTheme(&ProfileTheme{ProfileID: profile.ID, BackgroundType: "color", BackgroundValue: "#ffffff", ButtonStyle: "rounded", ButtonAnimation: "none", ButtonShadow: "none", LinkThumbnailPosition: "left"}); err != nil {
		t.Fatalf("upsert SQL Server profile theme: %v", err)
	}
	if err := db.UpdateQRCodeSettings(&QRCodeSettings{ProfileID: profile.ID, Size: 256, ErrorCorrection: "M", Style: "square", DarkColor: "#000000", LightColor: "#ffffff", LogoSize: 20, Format: "png"}); err != nil {
		t.Fatalf("upsert SQL Server QR settings: %v", err)
	}
	if err := db.AddProfileTag(profile.ID, "sqlserver-integration"); err != nil {
		t.Fatalf("insert SQL Server profile tag: %v", err)
	}
	if err := db.AddProfileTag(profile.ID, "sqlserver-integration"); err != nil {
		t.Fatalf("repeat SQL Server profile tag insert: %v", err)
	}
	profiles, err := db.SearchProfilesByTag("sqlserver-integration", 10, 0)
	if err != nil {
		t.Fatalf("page SQL Server profiles by tag: %v", err)
	}
	if len(profiles) != 1 || profiles[0].ID != profile.ID {
		t.Fatalf("SQL Server profile search returned %d rows; expected profile %s", len(profiles), profile.ID)
	}
	if loaded, err := db.GetProfileByID(profile.ID); err != nil || loaded.UserID != user.ID {
		t.Fatalf("read SQL Server profile: got %#v, error %v", loaded, err)
	}
}
