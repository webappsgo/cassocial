package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

type IPAllowlistEntry struct {
	ID          string
	CIDR        string
	Description string
	AddedAt     time.Time
	AddedBy     string
}

func (db *DB) ListIPAllowlistEntries() ([]IPAllowlistEntry, error) {
	rows, err := db.QueryR(`SELECT id, cidr, description, added_at, added_by FROM security_allowlist ORDER BY added_at, id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	entries := make([]IPAllowlistEntry, 0)
	for rows.Next() {
		var entry IPAllowlistEntry
		var addedAt string
		if err := rows.Scan(&entry.ID, &entry.CIDR, &entry.Description, &addedAt, &entry.AddedBy); err != nil {
			return nil, err
		}
		entry.AddedAt, err = time.Parse(time.RFC3339Nano, addedAt)
		if err != nil {
			return nil, fmt.Errorf("parse allowlist timestamp: %w", err)
		}
		entries = append(entries, entry)
	}
	return entries, rows.Err()
}

func (db *DB) CreateIPAllowlistEntry(cidr, description, addedBy string) (*IPAllowlistEntry, error) {
	canonical, err := canonicalAllowlistCIDR(cidr)
	if err != nil {
		return nil, err
	}
	description = strings.TrimSpace(description)
	addedBy = strings.TrimSpace(addedBy)
	if description == "" || addedBy == "" {
		return nil, fmt.Errorf("allowlist description and actor are required")
	}
	rawID := make([]byte, 16)
	if _, err := rand.Read(rawID); err != nil {
		return nil, fmt.Errorf("generate allowlist ID: %w", err)
	}
	entry := &IPAllowlistEntry{ID: hex.EncodeToString(rawID), CIDR: canonical, Description: description, AddedAt: time.Now().UTC(), AddedBy: addedBy}
	_, err = db.ExecR(`INSERT INTO security_allowlist (id, cidr, description, added_at, added_by) VALUES (?, ?, ?, ?, ?)`, entry.ID, entry.CIDR, entry.Description, entry.AddedAt.Format(time.RFC3339Nano), entry.AddedBy)
	if err != nil {
		return nil, err
	}
	return entry, nil
}

func (db *DB) DeleteIPAllowlistEntry(id string) error {
	result, err := db.ExecR(`DELETE FROM security_allowlist WHERE id = ?`, strings.TrimSpace(id))
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func canonicalAllowlistCIDR(value string) (string, error) {
	value = strings.TrimSpace(value)
	if prefix, err := netip.ParsePrefix(value); err == nil {
		if prefix.Addr().Is4In6() {
			return "", fmt.Errorf("allowlist prefix must use a native IPv4 or IPv6 address")
		}
		return prefix.Masked().String(), nil
	}
	address, err := netip.ParseAddr(value)
	if err != nil || address.Is4In6() {
		return "", fmt.Errorf("invalid IP address or CIDR")
	}
	return netip.PrefixFrom(address, address.BitLen()).String(), nil
}
