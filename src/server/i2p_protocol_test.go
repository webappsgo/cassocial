package server

import (
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"strings"
	"testing"
)

func TestI2PBase64AlphabetRoundTrip(t *testing.T) {
	standard := base64.StdEncoding.EncodeToString([]byte{0xfb, 0xff})
	want := strings.NewReplacer("+", "-", "/", "~").Replace(standard)
	if !strings.Contains(want, "-") || !strings.Contains(want, "~") {
		t.Fatalf("fixture does not exercise I2P alphabet: %q", want)
	}
	got, err := i2pBase64.DecodeString(want)
	if err != nil {
		t.Fatalf("decode I2P base64: %v", err)
	}
	if got[0] != 0xfb || got[1] != 0xff {
		t.Fatalf("round trip yielded %x", got)
	}
}

func TestDestinationBytesUsesCertificateLength(t *testing.T) {
	raw := make([]byte, 394)
	raw[385], raw[386] = 0, 4
	encoded := i2pBase64.EncodeToString(raw)
	destination, err := destinationBytes(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if len(destination) != 391 {
		t.Fatalf("destination length = %d, want 391", len(destination))
	}
	if _, err := destinationBytes(i2pBase64.EncodeToString(raw[:390])); err == nil {
		t.Fatal("truncated destination accepted")
	}
}

func TestB32Address(t *testing.T) {
	destination := make([]byte, 391)
	got := b32Address(destination)
	sum := sha256.Sum256(destination)
	want := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:])) + ".b32.i2p"
	if got != want {
		t.Fatalf("address = %q, want %q", got, want)
	}
	if len(strings.TrimSuffix(got, ".b32.i2p")) != 52 {
		t.Fatalf("unexpected address length: %q", got)
	}
}

func TestParseSAMReply(t *testing.T) {
	reply := parseSAMReply(`SESSION STATUS RESULT=I2P_ERROR MESSAGE="router still building tunnels"`)
	if reply.topic != "SESSION" || reply.action != "STATUS" || reply.kv["RESULT"] != "I2P_ERROR" || reply.kv["MESSAGE"] != "router still building tunnels" {
		t.Fatalf("unexpected SAM reply: %#v", reply)
	}
}

func TestValidateI2PConfig(t *testing.T) {
	config := DefaultI2PConfig()
	if err := ValidateI2PConfig(config); err != nil {
		t.Fatalf("default config rejected: %v", err)
	}
	for name, mutate := range map[string]func(*I2PConfig){
		"virtual port":      func(c *I2PConfig) { c.VirtualPort = 0 },
		"tunnel length":     func(c *I2PConfig) { c.InboundLength = 8 },
		"tunnel quantity":   func(c *I2PConfig) { c.OutboundQuantity = 17 },
		"signature type":    func(c *I2PConfig) { c.SignatureType = 1 },
		"bootstrap timeout": func(c *I2PConfig) { c.BootstrapTimeout = 29 },
		"SAM address":       func(c *I2PConfig) { c.SAMAddress = " " },
	} {
		t.Run(name, func(t *testing.T) {
			invalid := config
			mutate(&invalid)
			if err := ValidateI2PConfig(invalid); err == nil {
				t.Fatal("invalid config was accepted")
			}
		})
	}
}
