package handler

import (
	"context"
	"testing"
)

func TestFetchSAMLMetadataRejectsUnsafeURLs(t *testing.T) {
	for _, rawURL := range []string{
		"http://198.51.100.20/metadata",
		"https://127.0.0.1/metadata",
		"https://10.0.0.1/metadata",
		"https://100.64.0.1/metadata",
		"https://[::1]/metadata",
	} {
		if _, err := fetchSAMLMetadata(context.Background(), rawURL); err == nil {
			t.Errorf("unsafe metadata URL %q was accepted", rawURL)
		}
	}
}
