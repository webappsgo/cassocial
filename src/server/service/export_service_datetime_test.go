package service

import (
	"strings"
	"testing"

	"github.com/webappsgo/cassocial/src/server/model"
)

func TestExportHTMLUsesProvidedLocalizedTimestamp(t *testing.T) {
	data, _, err := (&ExportService{}).exportToHTMLWithTimestamp(&model.Profile{Slug: "localized-export"}, nil, "31.12.2024 15:30:05 MEZ")
	if err != nil {
		t.Fatalf("exportToHTMLWithTimestamp: %v", err)
	}
	if !strings.Contains(string(data), "Exported from Cassocial on 31.12.2024 15:30:05 MEZ") {
		t.Fatalf("HTML export omitted its localized timestamp: %s", data)
	}
}
