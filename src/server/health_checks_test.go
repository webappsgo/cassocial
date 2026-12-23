package server

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestHealthChecksMarshalCoreBeforeDatasets(t *testing.T) {
	data, err := json.Marshal(HealthChecks{"geoip_country": "ok", "tor": "degraded", "disk": "ok", "database": "ok", "cache": "ok"})
	if err != nil {
		t.Fatal(err)
	}
	value := string(data)
	ordered := []string{`"database"`, `"cache"`, `"disk"`, `"tor"`, `"geoip_country"`}
	last := -1
	for _, key := range ordered {
		position := strings.Index(value, key)
		if position <= last {
			t.Fatalf("health check %s is out of order in %s", key, value)
		}
		last = position
	}
}
