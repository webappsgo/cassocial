package server

import (
	"net"
	"testing"
	"time"

	"github.com/webappsgo/cassocial/src/config"
)

type deadlineRecorderConn struct {
	net.Conn
	readDeadline  time.Time
	writeDeadline time.Time
	deadline      time.Time
}

func (connection *deadlineRecorderConn) SetReadDeadline(deadline time.Time) error {
	connection.readDeadline = deadline
	return nil
}

func (connection *deadlineRecorderConn) SetWriteDeadline(deadline time.Time) error {
	connection.writeDeadline = deadline
	return nil
}

func (connection *deadlineRecorderConn) SetDeadline(deadline time.Time) error {
	connection.deadline = deadline
	return nil
}

func TestRuntimeLimitConnUsesCurrentTimeoutSnapshot(t *testing.T) {
	app := &Server{}
	app.ApplyRuntimeLimits(config.LimitConfig{ReadTimeout: "5s", WriteTimeout: "7s", IdleTimeout: "9s"})
	base := deadlineRecorderConn{}
	connection := &runtimeLimitConn{
		Conn:             &base,
		server:           app,
		baseReadTimeout:  30 * time.Second,
		baseWriteTimeout: 30 * time.Second,
		baseIdleTimeout:  120 * time.Second,
	}

	if err := connection.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if got := time.Until(base.readDeadline); got < 4*time.Second || got > 5*time.Second {
		t.Fatalf("read deadline duration = %s, want about 5s", got)
	}
	if err := connection.SetReadDeadline(time.Now().Add(120 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if got := time.Until(base.readDeadline); got < 8*time.Second || got > 9*time.Second {
		t.Fatalf("idle deadline duration = %s, want about 9s", got)
	}
	if err := connection.SetWriteDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if got := time.Until(base.writeDeadline); got < 6*time.Second || got > 7*time.Second {
		t.Fatalf("write deadline duration = %s, want about 7s", got)
	}
}
