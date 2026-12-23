package server

import (
	"net"
	"net/http"
	"time"

	"github.com/webappsgo/cassocial/src/config"
)

type runtimeLimitListener struct {
	net.Listener
	server           *Server
	baseReadTimeout  time.Duration
	baseWriteTimeout time.Duration
	baseIdleTimeout  time.Duration
}

func (listener *runtimeLimitListener) Accept() (net.Conn, error) {
	connection, err := listener.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &runtimeLimitConn{
		Conn:             connection,
		server:           listener.server,
		baseReadTimeout:  listener.baseReadTimeout,
		baseWriteTimeout: listener.baseWriteTimeout,
		baseIdleTimeout:  listener.baseIdleTimeout,
	}, nil
}

type runtimeLimitConn struct {
	net.Conn
	server           *Server
	baseReadTimeout  time.Duration
	baseWriteTimeout time.Duration
	baseIdleTimeout  time.Duration
	readDeadlines    uint64
}

func (connection *runtimeLimitConn) SetReadDeadline(deadline time.Time) error {
	if deadline.IsZero() {
		return connection.Conn.SetReadDeadline(deadline)
	}
	readTimeout, _, idleTimeout := connection.server.runtimeLimitDurations()
	base := time.Until(deadline)
	active := readTimeout
	connection.readDeadlines++
	idleDistance := closerDuration(base, connection.baseIdleTimeout)
	readDistance := closerDuration(base, connection.baseReadTimeout)
	if idleDistance < readDistance || idleDistance == readDistance && connection.readDeadlines%2 == 1 {
		active = idleTimeout
	}
	return connection.Conn.SetReadDeadline(time.Now().Add(active))
}

func (connection *runtimeLimitConn) SetWriteDeadline(deadline time.Time) error {
	if deadline.IsZero() {
		return connection.Conn.SetWriteDeadline(deadline)
	}
	_, writeTimeout, _ := connection.server.runtimeLimitDurations()
	return connection.Conn.SetWriteDeadline(time.Now().Add(writeTimeout))
}

func (connection *runtimeLimitConn) SetDeadline(deadline time.Time) error {
	if deadline.IsZero() {
		return connection.Conn.SetDeadline(deadline)
	}
	readTimeout, writeTimeout, _ := connection.server.runtimeLimitDurations()
	active := readTimeout
	if writeTimeout < active {
		active = writeTimeout
	}
	return connection.Conn.SetDeadline(time.Now().Add(active))
}

func closerDuration(value, candidate time.Duration) time.Duration {
	if candidate <= 0 {
		return time.Duration(1<<63 - 1)
	}
	difference := value - candidate
	if difference < 0 {
		return -difference
	}
	return difference
}

func (s *Server) runtimeLimitDurations() (time.Duration, time.Duration, time.Duration) {
	limits := config.LimitConfig{}
	if current := s.runtimeLimits.Load(); current != nil {
		limits = current.Clone()
	}
	return configuredLimitDuration(limits.ReadTimeout, 30*time.Second),
		configuredLimitDuration(limits.WriteTimeout, 30*time.Second),
		configuredLimitDuration(limits.IdleTimeout, 120*time.Second)
}

func (s *Server) wrapRuntimeLimitListener(listener net.Listener, httpServer *http.Server) net.Listener {
	if s == nil || listener == nil || httpServer == nil {
		return listener
	}
	return &runtimeLimitListener{
		Listener: listener, server: s,
		baseReadTimeout: httpServer.ReadTimeout, baseWriteTimeout: httpServer.WriteTimeout,
		baseIdleTimeout: httpServer.IdleTimeout,
	}
}
