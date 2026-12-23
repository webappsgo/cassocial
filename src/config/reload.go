package config

import (
	"reflect"
	"sort"
)

// RestartRequiredSettings lists changed configuration groups that remain
// deferred until the next process start.
func RestartRequiredSettings(active, candidate *Config) []string {
	if active == nil || candidate == nil {
		return nil
	}
	var changed []string
	if active.Server.Port != candidate.Server.Port || active.Server.HTTPSPort != candidate.Server.HTTPSPort || active.Server.PortPair != candidate.Server.PortPair {
		changed = append(changed, "server.port")
	}
	if active.Server.Address != candidate.Server.Address {
		changed = append(changed, "server.address")
	}
	if active.Server.SSL.Enabled != candidate.Server.SSL.Enabled {
		changed = append(changed, "server.ssl.enabled")
	}
	if active.Server.SSL.CertFile != candidate.Server.SSL.CertFile {
		changed = append(changed, "server.ssl.cert")
	}
	if active.Server.SSL.KeyFile != candidate.Server.SSL.KeyFile {
		changed = append(changed, "server.ssl.key")
	}
	if active.Server.SSL.MinVersion != candidate.Server.SSL.MinVersion {
		changed = append(changed, "server.ssl.min_version")
	}
	if !reflect.DeepEqual(active.Server.SSL.Domains, candidate.Server.SSL.Domains) {
		changed = append(changed, "server.ssl.domains")
	}
	activeSSL := active.SSL
	candidateSSL := candidate.SSL
	activeSSL.LetsEncrypt = false
	candidateSSL.LetsEncrypt = false
	if !reflect.DeepEqual(activeSSL, candidateSSL) {
		changed = append(changed, "ssl.*")
	}
	if active.Server.Daemonize != candidate.Server.Daemonize {
		changed = append(changed, "server.daemonize")
	}
	if active.Server.Mode != candidate.Server.Mode {
		changed = append(changed, "server.mode")
	}
	if active.Server.PIDFile != candidate.Server.PIDFile {
		changed = append(changed, "server.pid")
	}
	if !reflect.DeepEqual(active.Database, candidate.Database) {
		changed = append(changed, "db.*")
	}
	if !reflect.DeepEqual(active.Server.Database, candidate.Server.Database) {
		changed = append(changed, "db.*")
	}
	for _, directory := range []struct {
		name string
		old  string
		new  string
	}{
		{"config.dir", active.ConfigDir, candidate.ConfigDir},
		{"data.dir", active.DataDir, candidate.DataDir},
		{"cache.dir", active.CacheDir, candidate.CacheDir},
		{"log.dir", active.LogDir, candidate.LogDir},
		{"backup.dir", active.BackupDir, candidate.BackupDir},
		{"cli.binary_download.dir", active.CLI.BinaryDownload.Dir, candidate.CLI.BinaryDownload.Dir},
	} {
		if directory.old != directory.new {
			changed = append(changed, directory.name)
		}
	}
	sort.Strings(changed)
	unique := changed[:0]
	for _, setting := range changed {
		if len(unique) == 0 || unique[len(unique)-1] != setting {
			unique = append(unique, setting)
		}
	}
	return unique
}

// DeferRestartRequiredSettings restores the active values for restart-only
// settings in a candidate and returns the paths that remain pending.
func DeferRestartRequiredSettings(active, candidate *Config) []string {
	changed := RestartRequiredSettings(active, candidate)
	if active == nil || candidate == nil {
		return changed
	}
	candidate.Server.Port = active.Server.Port
	candidate.Server.HTTPSPort = active.Server.HTTPSPort
	candidate.Server.PortPair = active.Server.PortPair
	candidate.Server.Address = active.Server.Address
	candidate.Server.Daemonize = active.Server.Daemonize
	candidate.Server.Mode = active.Server.Mode
	candidate.Server.PIDFile = active.Server.PIDFile
	candidate.Server.SSL.Enabled = active.Server.SSL.Enabled
	candidate.Server.SSL.CertFile = active.Server.SSL.CertFile
	candidate.Server.SSL.KeyFile = active.Server.SSL.KeyFile
	candidate.Server.SSL.MinVersion = active.Server.SSL.MinVersion
	candidate.Server.SSL.Domains = active.Server.SSL.Domains
	serverLetsEncrypt := candidate.Server.SSL.LetsEncrypt
	candidate.Server.SSL = active.Server.SSL
	candidate.Server.SSL.LetsEncrypt = serverLetsEncrypt
	rootLetsEncrypt := candidate.SSL.LetsEncrypt
	candidate.SSL = active.SSL
	candidate.SSL.LetsEncrypt = rootLetsEncrypt
	candidate.Database = active.Database
	candidate.Server.Database = active.Server.Database
	candidate.ConfigDir = active.ConfigDir
	candidate.DataDir = active.DataDir
	candidate.CacheDir = active.CacheDir
	candidate.LogDir = active.LogDir
	candidate.BackupDir = active.BackupDir
	candidate.CLI.BinaryDownload.Dir = active.CLI.BinaryDownload.Dir
	return changed
}
