package banner

import (
	"errors"
	"net"
	"strings"

	common "github.com/webappsgo/cassocial/src/common/banner"
)

var errIncompleteBanner = errors.New("server banner requires app name, version, mode, and startup time")

// ServerBannerInfo contains the values resolved by the server startup flow.
type ServerBannerInfo struct {
	AppName         string
	Version         string
	AppMode         string
	StartupDatetime string
	URLs            []string
	OnionURL        string
	I2PURL          string
	SMTPAddress     string
	AdminToken      string
	RunUser         string
	RunGroup        string
	GlobalIP        string
	Port            string
	SetupURL        string
	Translate       func(string) string
}

// Build creates the server's lines for the shared banner renderer.
func Build(info ServerBannerInfo) common.Banner {
	label := func(key, fallback string) string {
		if info.Translate != nil {
			if value := info.Translate(key); value != "" && value != key {
				return value
			}
		}
		return fallback
	}
	modeIcon := "🔒"
	if strings.HasPrefix(info.AppMode, "development") {
		modeIcon = "🔧"
	}
	lines := []common.Line{
		{Plain: info.AppName + ": " + info.Version, Fancy: "🚀 " + info.AppName + ": 📦 " + info.Version},
		{Icon: modeIcon, Plain: label("cli.running_in_mode_label", "mode") + ": " + info.AppMode},
		{Icon: "👤", Plain: label("cli.banner_running_as_label", "running as") + ": " + strings.TrimSpace(info.RunUser+" "+info.RunGroup)},
	}
	if info.GlobalIP != "" && info.Port != "" {
		lines = append(lines, common.Line{Icon: "📡", Plain: label("cli.banner_listening_label", "listening on") + ": " + net.JoinHostPort(info.GlobalIP, info.Port)})
	}
	for _, item := range []struct{ icon, label, value string }{
		{"🧅", "", info.OnionURL},
		{"🔗", "", info.I2PURL},
		{"📧", label("cli.banner_smtp_label", "smtp"), info.SMTPAddress},
	} {
		if item.value != "" {
			plain := item.value
			if item.label != "" {
				plain = item.label + ": " + plain
			}
			lines = append(lines, common.Line{Icon: item.icon, Plain: plain})
		}
	}
	for _, url := range info.URLs {
		lines = append(lines, common.Line{Icon: "🌐", Plain: url})
	}
	if info.AdminToken != "" {
		lines = append(lines, common.Line{Icon: "🔑", Plain: label("cli.banner_admin_token_label", "token") + ": " + info.AdminToken + " (" + label("cli.banner_shown_once", "shown once") + ")"})
	}
	lines = append(lines, common.Line{Icon: "✅", Plain: label("cli.banner_started_label", "started on") + " " + info.StartupDatetime})
	banner := common.Banner{Groups: [][]common.Line{lines}, Micro: info.AppName}
	banner.MicroToken = info.AdminToken
	if info.SetupURL != "" {
		banner.After = append(banner.After, label("cli.banner_setup_url_label", "Setup URL")+": "+info.SetupURL)
	}
	if len(info.URLs) > 0 {
		banner.Micro = info.AppName + " " + info.URLs[0]
	}
	return banner
}

// Validate rejects incomplete banner data before the banner is printed.
func Validate(info ServerBannerInfo) error {
	if info.AppName == "" || info.Version == "" || info.AppMode == "" || info.StartupDatetime == "" {
		return errIncompleteBanner
	}
	return nil
}
