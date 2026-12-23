package service

import (
	"strings"
	"testing"
	"time"
)

func TestNewTemplateData(t *testing.T) {
	td := NewTemplateData("MySite", "https://cassocial.invalid", "Alice")
	if td == nil {
		t.Fatal("NewTemplateData() returned nil")
	}
	if td.SiteName != "MySite" {
		t.Errorf("SiteName = %q, want MySite", td.SiteName)
	}
	if td.SiteURL != "https://cassocial.invalid" {
		t.Errorf("SiteURL = %q, want https://cassocial.invalid", td.SiteURL)
	}
	if td.RecipientName != "Alice" {
		t.Errorf("RecipientName = %q, want Alice", td.RecipientName)
	}
	if td.Year == 0 {
		t.Error("Year should not be 0")
	}
	if td.Data == nil {
		t.Error("Data map should not be nil")
	}
}

func TestSelfHealingExhaustedEmail(t *testing.T) {
	since := time.Date(2026, time.December, 21, 15, 4, 5, 0, time.UTC)
	email := SelfHealingExhaustedEmail("Cassocial <ops>", "en", "database_connection", 4, since)
	if email == nil {
		t.Fatal("SelfHealingExhaustedEmail() returned nil")
	}
	if !strings.Contains(email.Subject, "Cassocial <ops>") {
		t.Errorf("subject %q does not contain the site name", email.Subject)
	}
	for _, want := range []string{"database_connection", "4", since.Format(time.RFC3339)} {
		if !strings.Contains(email.TextBody, want) {
			t.Errorf("text body %q does not contain %q", email.TextBody, want)
		}
	}
	if strings.Contains(email.HTMLBody, "Cassocial <ops>") || !strings.Contains(email.HTMLBody, "Cassocial &lt;ops&gt;") {
		t.Fatal("HTML body did not escape the site name")
	}
}

func TestMaintenanceLifecycleEmailTemplates(t *testing.T) {
	since := time.Date(2026, time.December, 21, 15, 4, 5, 0, time.UTC)
	entered := MaintenanceEnteredEmail("Cassocial", "en", "database_connection", since)
	if !strings.Contains(entered.Subject, "Cassocial") || !strings.Contains(entered.TextBody, "database_connection") || !strings.Contains(entered.TextBody, since.Format(time.RFC3339)) {
		t.Fatalf("maintenance entered email is incomplete: %#v", entered)
	}
	recovered := MaintenanceRecoveredEmail("Cassocial", "en", "self_healing", "healthy", since)
	for _, value := range []string{"self_healing", "healthy", since.Format(time.RFC3339)} {
		if !strings.Contains(recovered.TextBody, value) {
			t.Errorf("maintenance recovered body %q does not contain %q", recovered.TextBody, value)
		}
	}
}

func TestRenderEmailText(t *testing.T) {
	got, err := RenderEmailText("{app_name}: {reason} after {attempts}", map[string]string{
		"app_name": "Cassocial", "reason": "database_connection", "attempts": "3",
	})
	if err != nil {
		t.Fatal(err)
	}
	if got != "Cassocial: database_connection after 3" {
		t.Fatalf("rendered template = %q", got)
	}
	for _, input := range []string{"", " {missing}", "{reason", "reason}"} {
		if _, err := RenderEmailText(input, map[string]string{"reason": "database_connection"}); err == nil {
			t.Errorf("RenderEmailText(%q) unexpectedly succeeded", input)
		}
	}
}

func TestWelcomeEmail(t *testing.T) {
	td := NewTemplateData("TestSite", "https://test.com", "Bob")
	url := "https://test.com/verify?token=abc123"
	email := WelcomeEmail(td, url)

	if email == nil {
		t.Fatal("WelcomeEmail() returned nil")
	}
	if !strings.Contains(email.Subject, "Welcome") {
		t.Errorf("Subject = %q, should contain 'Welcome'", email.Subject)
	}
	if !strings.Contains(email.Subject, "TestSite") {
		t.Errorf("Subject = %q, should contain 'TestSite'", email.Subject)
	}
	if !strings.Contains(email.HTMLBody, url) {
		t.Error("HTMLBody should contain verification URL")
	}
	if !strings.Contains(email.TextBody, url) {
		t.Error("TextBody should contain verification URL")
	}
	if !strings.Contains(email.HTMLBody, "Bob") {
		t.Error("HTMLBody should contain recipient name")
	}
	if email.Preheader == "" {
		t.Error("Preheader should not be empty")
	}
}

func TestPasswordResetEmail(t *testing.T) {
	td := NewTemplateData("TestSite", "https://test.com", "Carol")
	url := "https://test.com/reset?token=xyz789"
	email := PasswordResetEmail(td, url)

	if email == nil {
		t.Fatal("PasswordResetEmail() returned nil")
	}
	if !strings.Contains(email.Subject, "Password Reset") {
		t.Errorf("Subject = %q, should contain 'Password Reset'", email.Subject)
	}
	if !strings.Contains(email.HTMLBody, url) {
		t.Error("HTMLBody should contain reset URL")
	}
	if !strings.Contains(email.TextBody, url) {
		t.Error("TextBody should contain reset URL")
	}
}

func TestPasswordResetAdminEmailProtectsLinkAndPassword(t *testing.T) {
	td := NewTemplateData("TestSite", "https://test.com", "Carol")
	url := "https://test.com/reset?token=xyz789"
	email := PasswordResetAdminEmail(td, url)
	if email == nil {
		t.Fatal("PasswordResetAdminEmail() returned nil")
	}
	if !strings.Contains(email.Subject, "Requested by an Administrator") || !strings.Contains(email.HTMLBody, url) || !strings.Contains(email.TextBody, url) {
		t.Fatal("admin password reset email is missing its subject or link")
	}
	for _, body := range []string{email.HTMLBody, email.TextBody} {
		if !strings.Contains(body, "never sees") || !strings.Contains(body, "expires in 1 hour") || !strings.Contains(body, "Ignore this email") {
			t.Fatal("admin password reset email omits a privacy or expiry statement")
		}
	}
}

func TestPasswordResetAdminEmailShowsConfiguredLifetime(t *testing.T) {
	email := PasswordResetAdminEmailWithTTL(NewTemplateData("TestSite", "https://test.com", "Carol"), "https://test.com/reset", 2*time.Hour)
	if !strings.Contains(email.HTMLBody, "expires in 2 hours") || !strings.Contains(email.TextBody, "expires in 2 hours") {
		t.Fatal("admin reset email does not show the configured two-hour lifetime")
	}
}

func TestEmailVerificationEmail(t *testing.T) {
	td := NewTemplateData("TestSite", "https://test.com", "Dave")
	url := "https://test.com/verify?token=verify123"
	email := EmailVerificationEmail(td, url)

	if email == nil {
		t.Fatal("EmailVerificationEmail() returned nil")
	}
	if !strings.Contains(email.Subject, "Verify") {
		t.Errorf("Subject = %q, should contain 'Verify'", email.Subject)
	}
	if !strings.Contains(email.HTMLBody, url) {
		t.Error("HTMLBody should contain verification URL")
	}
}

func TestUsernameReminderEmailEscapesAccountName(t *testing.T) {
	email := UsernameReminderEmail(NewTemplateData("Test", "https://test.example", "alice<admin>"), "en", "")
	if email == nil {
		t.Fatal("UsernameReminderEmail() returned nil")
	}
	if !strings.Contains(email.Subject, "username") {
		t.Errorf("subject = %q, want username reminder", email.Subject)
	}
	if !strings.Contains(email.HTMLBody, "alice&lt;admin&gt;") || strings.Contains(email.HTMLBody, "<strong>alice<admin>") {
		t.Errorf("HTML body did not escape username: %s", email.HTMLBody)
	}
	if !strings.Contains(email.TextBody, "alice<admin>") {
		t.Errorf("text body omitted username: %s", email.TextBody)
	}
}

func TestUsernameReminderEmailUsesSelectedLocale(t *testing.T) {
	email := UsernameReminderEmail(NewTemplateData("Test", "https://test.example", "alice"), "fr", "")
	if !strings.Contains(email.Subject, "Votre nom d’utilisateur") {
		t.Errorf("French subject = %q", email.Subject)
	}
	if !strings.Contains(email.TextBody, "alice") || !strings.Contains(email.TextBody, "adresse e-mail") {
		t.Errorf("French body = %q", email.TextBody)
	}
}

func TestUsernameReminderEmailUsesCustomBody(t *testing.T) {
	email := UsernameReminderEmail(NewTemplateData("Test", "https://test.example", "alice"), "en", "Account {username} on {app_name}")
	if !strings.Contains(email.TextBody, "Account alice on Test") {
		t.Fatalf("custom reminder body = %q", email.TextBody)
	}
}

func TestTwoFactorCodeEmail(t *testing.T) {
	td := NewTemplateData("TestSite", "https://test.com", "Eve")
	code := "123456"
	email := TwoFactorCodeEmail(td, code)

	if email == nil {
		t.Fatal("TwoFactorCodeEmail() returned nil")
	}
	if !strings.Contains(email.Subject, "Two-Factor") {
		t.Errorf("Subject = %q, should contain 'Two-Factor'", email.Subject)
	}
	if !strings.Contains(email.HTMLBody, code) {
		t.Error("HTMLBody should contain the 2FA code")
	}
	if !strings.Contains(email.TextBody, code) {
		t.Error("TextBody should contain the 2FA code")
	}
	if !strings.Contains(email.Preheader, code) {
		t.Errorf("Preheader = %q, should contain code %q", email.Preheader, code)
	}
}

func TestNotificationEmail_Info(t *testing.T) {
	td := NewTemplateData("TestSite", "https://test.com", "Frank")
	email := NotificationEmail(td, "Test Alert", "Something happened", "info")

	if email == nil {
		t.Fatal("NotificationEmail() returned nil")
	}
	if !strings.Contains(email.Subject, "Test Alert") {
		t.Errorf("Subject = %q, should contain 'Test Alert'", email.Subject)
	}
	if strings.HasPrefix(email.Subject, "[URGENT]") {
		t.Error("info notification should not have [URGENT] prefix")
	}
}

func TestNotificationEmail_Critical(t *testing.T) {
	td := NewTemplateData("TestSite", "https://test.com", "Grace")
	email := NotificationEmail(td, "Critical Error", "System failure", "critical")

	if !strings.HasPrefix(email.Subject, "[URGENT]") {
		t.Errorf("Subject = %q, should start with [URGENT]", email.Subject)
	}
	if !strings.Contains(email.HTMLBody, "danger-box") {
		t.Error("critical notification should use danger-box CSS class")
	}
}

func TestNotificationEmail_Warning(t *testing.T) {
	td := NewTemplateData("TestSite", "https://test.com", "Hank")
	email := NotificationEmail(td, "Warning", "Disk almost full", "warning")

	if !strings.HasPrefix(email.Subject, "[WARNING]") {
		t.Errorf("Subject = %q, should start with [WARNING]", email.Subject)
	}
	if !strings.Contains(email.HTMLBody, "warning-box") {
		t.Error("warning notification should use warning-box CSS class")
	}
}

func TestNotificationEmail_Emergency(t *testing.T) {
	td := NewTemplateData("TestSite", "https://test.com", "Ivy")
	email := NotificationEmail(td, "Emergency", "Data loss", "emergency")

	if !strings.HasPrefix(email.Subject, "[URGENT]") {
		t.Errorf("Subject = %q, should start with [URGENT] for emergency", email.Subject)
	}
}

func TestTeamInviteEmail(t *testing.T) {
	td := NewTemplateData("TestSite", "https://test.com", "Jack")
	inviteURL := "https://test.com/invite?token=inv123"
	email := TeamInviteEmail(td, "MyOrg", "admin", inviteURL)

	if email == nil {
		t.Fatal("TeamInviteEmail() returned nil")
	}
	if !strings.Contains(email.Subject, "MyOrg") {
		t.Errorf("Subject = %q, should contain org name", email.Subject)
	}
	if !strings.Contains(email.HTMLBody, inviteURL) {
		t.Error("HTMLBody should contain invite URL")
	}
	if !strings.Contains(email.HTMLBody, "admin") {
		t.Error("HTMLBody should contain role")
	}
	if !strings.Contains(email.Preheader, "MyOrg") {
		t.Errorf("Preheader = %q, should contain org name", email.Preheader)
	}
}

func TestStripHTML(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"<p>Hello</p>", "Hello\n"},
		{"<b>Bold</b>", "Bold"},
		{"Hello <br> World", "Hello \n World"},
		{"Hello <br/> World", "Hello \n World"},
		{"Hello <br /> World", "Hello \n World"},
		{"Plain text", "Plain text"},
		{"<div><p>Nested</p></div>", "Nested\n"},
	}

	for _, tt := range tests {
		got := stripHTML(tt.input)
		if got != tt.want {
			t.Errorf("stripHTML(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestRenderHTML(t *testing.T) {
	td := NewTemplateData("TestSite", "https://test.com", "Kate")
	content := "<p>Hello, World!</p>"
	html := renderHTML(td, content)

	if html == "" {
		t.Error("renderHTML() returned empty string")
	}
	if !strings.Contains(html, "TestSite") {
		t.Error("renderHTML() should contain site name")
	}
	if !strings.Contains(html, "<!DOCTYPE html>") {
		t.Error("renderHTML() should contain DOCTYPE")
	}
}

// TestRenderHTML_ParseError sets baseHTMLTemplate to an invalid Go template so
// that template.Parse returns an error and renderHTML falls back to plain content.
func TestRenderHTML_ParseError(t *testing.T) {
	original := baseHTMLTemplate
	defer func() { baseHTMLTemplate = original }()

	// "{{.Unclosed" is not valid template syntax — Parse must return an error.
	baseHTMLTemplate = "{{.Unclosed"

	td := NewTemplateData("Site", "https://cassocial.invalid", "User")
	content := "fallback content"
	result := renderHTML(td, content)

	// renderHTML must return the original content as the fallback.
	if result != content {
		t.Errorf("renderHTML(invalid template) = %q, want %q", result, content)
	}
}

// TestRenderHTML_ExecuteError sets baseHTMLTemplate to a template that parses
// successfully but fails during Execute (calling a nil function forces an error).
func TestRenderHTML_ExecuteError(t *testing.T) {
	original := baseHTMLTemplate
	defer func() { baseHTMLTemplate = original }()

	// {{call .NilFunc}} parses fine but Execute fails when .NilFunc is nil.
	baseHTMLTemplate = `<!DOCTYPE html>{{call .NilFunc}}`

	td := NewTemplateData("Site", "https://cassocial.invalid", "User")
	content := "fallback content"
	result := renderHTML(td, content)

	// renderHTML must fall back to plain content when Execute fails.
	if result != content {
		t.Errorf("renderHTML(execute-failing template) = %q, want %q", result, content)
	}
}
