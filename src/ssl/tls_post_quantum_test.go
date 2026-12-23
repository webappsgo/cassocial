package ssl

import (
	"crypto/tls"
	"fmt"
	"net"
	"testing"
	"time"
)

func TestServerTLSNegotiatesHybridAndClassicalGroups(t *testing.T) {
	certFile, keyFile := generateSelfSignedCert(t, time.Now().Add(time.Hour))
	cases := []struct {
		name  string
		curve tls.CurveID
	}{
		{name: "hybrid", curve: tls.X25519MLKEM768},
		{name: "classical client", curve: tls.X25519},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			defer func() { _ = listener.Close() }()
			serverResult := make(chan error, 1)
			go func() {
				connection, acceptErr := listener.Accept()
				if acceptErr != nil {
					serverResult <- acceptErr
					return
				}
				defer func() { _ = connection.Close() }()
				secureConnection := tls.Server(connection, ServerTLSConfig("TLS1.2", certFile, keyFile, nil))
				if handshakeErr := secureConnection.Handshake(); handshakeErr != nil {
					serverResult <- handshakeErr
					return
				}
				if got := secureConnection.ConnectionState().CurveID; got != test.curve {
					serverResult <- fmt.Errorf("negotiated TLS curve %s, want %s", got, test.curve)
					return
				}
				serverResult <- nil
			}()
			client, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", listener.Addr().String(), &tls.Config{
				MinVersion:         tls.VersionTLS13,
				CurvePreferences:   []tls.CurveID{test.curve},
				InsecureSkipVerify: true,
			})
			if err != nil {
				t.Fatalf("TLS handshake: %v", err)
			}
			if err := client.Close(); err != nil {
				t.Fatalf("close TLS client: %v", err)
			}
			select {
			case err := <-serverResult:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("TLS server did not finish the handshake")
			}
		})
	}
}
