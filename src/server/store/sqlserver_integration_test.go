package store

import (
	"context"
	"database/sql"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func TestSQLServerIntegrationSchemaAccountsAndProfiles(t *testing.T) {
	connectionURL := strings.TrimSpace(os.Getenv("CASSOCIAL_TEST_SQLSERVER_URL"))
	if connectionURL == "" {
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
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("initialize SQL Server schema: %v", err)
	}
	if err := db.EnsureSchema(); err != nil {
		t.Fatalf("repeat SQL Server schema initialization: %v", err)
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
	if err := db.RecordUserActivity(user.ID, "api_request", "success", time.Now().UTC()); err != nil {
		t.Fatalf("record SQL Server API activity: %v", err)
	}
	usage, err := db.ListUserAPIUsage(user.ID, 30)
	if err != nil || len(usage) != 1 || usage[0].RequestCount != 1 {
		t.Fatalf("list SQL Server API usage: usage=%#v error=%v", usage, err)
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
