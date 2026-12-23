package service

import (
	"archive/tar"
	"bytes"
	"strings"
	"testing"
)

func TestParseArchiveSize(t *testing.T) {
	for _, test := range []struct {
		value string
		want  int64
	}{
		{"1G", 1 << 30}, {"512M", 512 << 20}, {"2KiB", 2 << 10}, {"4096", 4096},
	} {
		got, err := parseArchiveSize(test.value)
		if err != nil || got != test.want {
			t.Errorf("parseArchiveSize(%q) = %d, %v; want %d", test.value, got, err, test.want)
		}
	}
	for _, value := range []string{"", "0", "-1", "1XB", "999999999999999999999G"} {
		if _, err := parseArchiveSize(value); err == nil {
			t.Errorf("parseArchiveSize(%q) succeeded", value)
		}
	}
}

func TestRatioExceeded(t *testing.T) {
	if ratioExceeded(100, 1, 100) {
		t.Fatal("ratio at the configured limit was rejected")
	}
	if !ratioExceeded(101, 1, 100) {
		t.Fatal("ratio above the configured limit was accepted")
	}
	if ratioExceeded(1<<62, 1<<62, 100) {
		t.Fatal("large compressed archive should not exceed the ratio limit")
	}
}

func makeLimitTestTar(t *testing.T, entries []tar.Header) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := tar.NewWriter(&buffer)
	for _, header := range entries {
		if err := writer.WriteHeader(&header); err != nil {
			t.Fatal(err)
		}
		if header.Size > 0 {
			if _, err := writer.Write([]byte(strings.Repeat("x", int(header.Size)))); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func TestValidateRestoreTarRejectsUnsafeAndOversizedEntries(t *testing.T) {
	limits := restoreLimits{maxExpandedSize: 128, maxFiles: 2, maxFileSize: 64}
	for _, test := range []struct {
		name    string
		entries []tar.Header
	}{
		{"parent traversal", []tar.Header{{Name: "../outside", Typeflag: tar.TypeReg, Size: 1}}},
		{"normalized parent traversal", []tar.Header{{Name: "folder/../outside", Typeflag: tar.TypeReg, Size: 1}}},
		{"absolute path", []tar.Header{{Name: "/outside", Typeflag: tar.TypeReg, Size: 1}}},
		{"drive path", []tar.Header{{Name: "C:/outside", Typeflag: tar.TypeReg, Size: 1}}},
		{"symlink", []tar.Header{{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "target"}}},
		{"setuid", []tar.Header{{Name: "file", Typeflag: tar.TypeReg, Mode: 06000, Size: 1}}},
		{"large file", []tar.Header{{Name: "large", Typeflag: tar.TypeReg, Size: 65}}},
		{"expanded size", []tar.Header{{Name: "one", Typeflag: tar.TypeReg, Size: 64}, {Name: "two", Typeflag: tar.TypeReg, Size: 65}}},
		{"too many files", []tar.Header{{Name: "one", Typeflag: tar.TypeReg}, {Name: "two", Typeflag: tar.TypeReg}, {Name: "three", Typeflag: tar.TypeReg}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := validateRestoreTar(makeLimitTestTar(t, test.entries), limits); err == nil {
				t.Fatal("validateRestoreTar accepted an unsafe archive")
			}
		})
	}
}
