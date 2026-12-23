package svcmgr

import (
	"bytes"
	"reflect"
	"testing"
)

func TestDispatchServiceAction(t *testing.T) {
	called := ""
	code := Dispatch("restart", Operations{Action: func(action string) int { called = action; return 7 }}, &bytes.Buffer{}, &bytes.Buffer{})
	if code != 7 || called != "restart" {
		t.Fatalf("Dispatch() = (%d, %q), want (7, restart)", code, called)
	}
}

func TestDispatchRejectsUnknownCommand(t *testing.T) {
	var output bytes.Buffer
	if code := Dispatch("start-extra", Operations{}, &bytes.Buffer{}, &output); code != 1 {
		t.Fatalf("Dispatch() = %d, want 1", code)
	}
	if output.Len() == 0 {
		t.Fatal("Dispatch() did not explain the invalid command")
	}
}

func TestDispatchHelpDocumentsExitCodes(t *testing.T) {
	var output bytes.Buffer
	if code := Dispatch("--help", Operations{}, &output, &bytes.Buffer{}); code != 0 {
		t.Fatalf("Dispatch(--help) = %d, want 0", code)
	}
	for _, expected := range []string{"Exit Codes", "69  service unavailable", "77  permission denied"} {
		if !bytes.Contains(output.Bytes(), []byte(expected)) {
			t.Errorf("service help is missing %q", expected)
		}
	}
}

func TestSystemctlArgs(t *testing.T) {
	got := SystemctlArgs(true, "restart", "cassocial")
	want := []string{"--user", "restart", "cassocial"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("SystemctlArgs() = %#v, want %#v", got, want)
	}
}
