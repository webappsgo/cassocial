package handler

import (
	"strings"
	"testing"
)

func TestMarkdownSectionTemplateKeepsHeadingsNested(t *testing.T) {
	rendered := string(markdownSectionTemplate("# Project title\n\n## Details\n\n### Notes\n"))
	for _, heading := range []string{"<h3>Project title</h3>", "<h4>Details</h4>", "<h5>Notes</h5>"} {
		if !strings.Contains(rendered, heading) {
			t.Errorf("rendered section is missing %s: %s", heading, rendered)
		}
	}
	if strings.Contains(rendered, "<h1>") || strings.Contains(rendered, "<h2>") {
		t.Fatalf("embedded project headings escaped their page section: %s", rendered)
	}
}
