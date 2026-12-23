package server

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/config"
)

var i2pBase64 = base64.NewEncoding("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-~")

type samReply struct {
	topic, action string
	kv            map[string]string
}

func parseSAMReply(line string) *samReply {
	line = strings.TrimSpace(line)
	reply := &samReply{kv: make(map[string]string)}
	if index := strings.Index(line, `MESSAGE="`); index >= 0 {
		reply.kv["MESSAGE"] = strings.Trim(line[index+len("MESSAGE="):], `"`)
		line = strings.TrimSpace(line[:index])
	}
	fields := strings.Fields(line)
	if len(fields) >= 2 {
		reply.topic, reply.action = fields[0], fields[1]
		for _, field := range fields[2:] {
			if key, value, ok := strings.Cut(field, "="); ok {
				reply.kv[key] = value
			}
		}
	}
	return reply
}

func samCmd(conn net.Conn, reader *bufio.Reader, timeout time.Duration, format string, args ...any) (*samReply, error) {
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil, fmt.Errorf("SAM deadline: %w", err)
	}
	defer func() { _ = conn.SetDeadline(time.Time{}) }()
	if _, err := fmt.Fprintf(conn, format+"\n", args...); err != nil {
		return nil, fmt.Errorf("SAM write: %w", err)
	}
	line, err := reader.ReadString('\n')
	if err != nil {
		return nil, fmt.Errorf("SAM read: %w", err)
	}
	return parseSAMReply(line), nil
}

func samCmdContext(ctx context.Context, conn net.Conn, reader *bufio.Reader, timeout time.Duration, format string, args ...any) (*samReply, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	return samCmd(conn, reader, timeout, format, args...)
}

func samDial(ctx context.Context, address string) (net.Conn, *bufio.Reader, error) {
	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, nil, err
	}
	reader := bufio.NewReader(conn)
	reply, err := samCmdContext(ctx, conn, reader, 10*time.Second, "HELLO VERSION MIN=3.1 MAX=3.3")
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	if reply.topic != "HELLO" || reply.action != "REPLY" || reply.kv["RESULT"] != "OK" {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("SAM HELLO rejected: %s %s", reply.kv["RESULT"], reply.kv["MESSAGE"])
	}
	return conn, reader, nil
}

func destinationBytes(privateKey string) ([]byte, error) {
	raw, err := i2pBase64.DecodeString(strings.TrimSpace(privateKey))
	if err != nil || len(raw) < 387 {
		return nil, fmt.Errorf("invalid destination key")
	}
	destinationLength := 387 + int(binary.BigEndian.Uint16(raw[385:387]))
	if len(raw) < destinationLength {
		return nil, fmt.Errorf("truncated destination key")
	}
	return raw[:destinationLength], nil
}

func b32Address(destination []byte) string {
	sum := sha256.Sum256(destination)
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:])) + ".b32.i2p"
}

type I2PConfig = config.I2PConfig

func DefaultI2PConfig() I2PConfig { return config.DefaultI2PConfig() }

func ValidateI2PConfig(value I2PConfig) error { return value.Validate() }
