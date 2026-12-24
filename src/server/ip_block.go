package server

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/webappsgo/cassocial/src/server/store"
)

type BlockType string

const (
	BlockTypeTemporary BlockType = "temporary"
	BlockTypeExtended  BlockType = "extended"
	BlockTypePermanent BlockType = "permanent"
)

type IPBlock struct {
	IP           string     `json:"ip"`
	CIDR         string     `json:"cidr,omitempty"`
	Type         BlockType  `json:"type"`
	Reason       string     `json:"reason"`
	BlockedAt    time.Time  `json:"blocked_at"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	OffenseCount int        `json:"offense_count"`
	AutoBlocked  bool       `json:"auto_blocked"`
	BlockedBy    string     `json:"blocked_by,omitempty"`
}

var ErrInvalidIPBlockAddress = errors.New("invalid IP address or CIDR")

// IPBlockManager persists active blocks and block history. Allowlisted should
// use the same trusted-source check as rate limiting and GeoIP enforcement.
type IPBlockManager struct {
	policyMu          sync.RWMutex
	Store             *store.DB
	TemporaryDuration time.Duration
	MaximumDuration   time.Duration
	EscalationEnabled bool
	Enabled           bool
	Allowlisted       func(netip.Addr) bool
	Now               func() time.Time
	Warnf             func(string, ...any)
}

func NewIPBlockManager(db *store.DB) *IPBlockManager {
	return &IPBlockManager{Store: db, TemporaryDuration: time.Hour, MaximumDuration: 7 * 24 * time.Hour, Enabled: true, EscalationEnabled: true, Now: time.Now}
}

// Configure applies the validated automatic blocking policy.
func (m *IPBlockManager) Configure(enabled, escalation bool, first, maximum time.Duration) {
	if m == nil || first <= 0 || maximum < first {
		return
	}
	m.policyMu.Lock()
	defer m.policyMu.Unlock()
	m.Enabled = enabled
	m.EscalationEnabled = escalation
	m.TemporaryDuration = first
	m.MaximumDuration = maximum
}

func (m *IPBlockManager) now() time.Time {
	if m.Now != nil {
		return m.Now().UTC()
	}
	return time.Now().UTC()
}

func canonicalBlockTarget(value string) (string, string, netip.Prefix, error) {
	if address, err := netip.ParseAddr(value); err == nil {
		address = address.Unmap()
		prefix := netip.PrefixFrom(address, address.BitLen())
		return address.String(), prefix.String(), prefix, nil
	}
	prefix, err := netip.ParsePrefix(value)
	if err != nil {
		return "", "", netip.Prefix{}, ErrInvalidIPBlockAddress
	}
	prefix = prefix.Masked()
	if prefix.Addr().Is4In6() && prefix.Bits() >= 96 {
		prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96).Masked()
	}
	address := prefix.Addr()
	return address.String(), prefix.String(), prefix, nil
}

func (m *IPBlockManager) isAllowlisted(address netip.Addr) bool {
	return m.Allowlisted != nil && m.Allowlisted(address)
}

func (m *IPBlockManager) makeRecord(input string, blockType BlockType, reason, by string, automated bool, offense int, duration time.Duration) (store.IPBlockRecord, error) {
	ip, cidr, prefix, err := canonicalBlockTarget(input)
	if err != nil {
		return store.IPBlockRecord{}, err
	}
	if blockType != BlockTypeTemporary && blockType != BlockTypeExtended && blockType != BlockTypePermanent {
		return store.IPBlockRecord{}, fmt.Errorf("invalid IP block type %q", blockType)
	}
	if blockType == BlockTypePermanent && automated {
		return store.IPBlockRecord{}, errors.New("permanent blocks require manual action")
	}
	if m.isAllowlisted(prefix.Addr()) {
		return store.IPBlockRecord{}, errors.New("allowlisted address cannot be blocked")
	}
	now := m.now()
	record := store.IPBlockRecord{IP: ip, CIDR: cidr, Type: string(blockType), Reason: reason, BlockedAt: now, OffenseCount: offense, AutoBlocked: automated, BlockedBy: by}
	if blockType != BlockTypePermanent {
		expiry := now.Add(duration)
		record.ExpiresAt = &expiry
	}
	return record, nil
}

// BlockManually creates a manual temporary, extended, or permanent block.
func (m *IPBlockManager) BlockManually(ctx context.Context, input, blockType, reason, adminID string, duration time.Duration) (*IPBlock, error) {
	t := BlockType(blockType)
	m.policyMu.RLock()
	temporaryDuration := m.TemporaryDuration
	m.policyMu.RUnlock()
	if t == BlockTypeTemporary && duration <= 0 {
		duration = temporaryDuration
	}
	if t == BlockTypeExtended && duration <= 0 {
		duration = 24 * time.Hour
	}
	record, err := m.makeRecord(input, t, reason, adminID, false, 0, duration)
	if err != nil {
		return nil, err
	}
	if err := m.Store.SaveIPBlock(ctx, record); err != nil {
		return nil, err
	}
	return ipBlockFromRecord(record), nil
}

// BlockAutomatically applies repeat-offender escalation using retained history.
func (m *IPBlockManager) BlockAutomatically(ctx context.Context, input, reason string) (*IPBlock, bool, error) {
	m.policyMu.RLock()
	enabled, escalation, firstDuration, maximumDuration := m.Enabled, m.EscalationEnabled, m.TemporaryDuration, m.MaximumDuration
	m.policyMu.RUnlock()
	if !enabled {
		return nil, false, nil
	}
	ip, cidr, prefix, err := canonicalBlockTarget(input)
	if err != nil {
		return nil, false, err
	}
	if m.isAllowlisted(prefix.Addr()) {
		return nil, false, nil
	}
	now := m.now()
	withinWeek, err := m.Store.IPBlockOffenseCount(cidr, now.Add(-7*24*time.Hour))
	if err != nil {
		return nil, false, err
	}
	withinDay, err := m.Store.IPBlockOffenseCount(cidr, now.Add(-24*time.Hour))
	if err != nil {
		return nil, false, err
	}
	offense := withinWeek + 1
	duration, t := firstDuration, BlockTypeTemporary
	if duration <= 0 {
		duration = time.Hour
	}
	if escalation {
		switch {
		case withinWeek >= 3:
			duration, t = 7*24*time.Hour, BlockTypeExtended
		case withinDay >= 2:
			duration, t = 24*time.Hour, BlockTypeExtended
		case withinDay == 1:
			duration, t = 4*time.Hour, BlockTypeExtended
		}
	}
	if maximumDuration > 0 && duration > maximumDuration {
		duration = maximumDuration
	}
	record := store.IPBlockRecord{IP: ip, CIDR: cidr, Type: string(t), Reason: reason, BlockedAt: now, OffenseCount: offense, AutoBlocked: true}
	expiry := now.Add(duration)
	record.ExpiresAt = &expiry
	if err := m.Store.SaveIPBlock(ctx, record); err != nil {
		return nil, false, err
	}
	return ipBlockFromRecord(record), withinWeek >= 3, nil
}

func (m *IPBlockManager) IsBlocked(address string) (bool, error) {
	ip, err := netip.ParseAddr(address)
	if err != nil {
		return false, ErrInvalidIPBlockAddress
	}
	ip = ip.Unmap()
	if m.isAllowlisted(ip) {
		return false, nil
	}
	blocks, err := m.Store.ListIPBlocks()
	if err != nil {
		return false, err
	}
	now := m.now()
	for _, block := range blocks {
		if block.ExpiresAt != nil && !block.ExpiresAt.After(now) {
			continue
		}
		prefix, parseErr := netip.ParsePrefix(block.CIDR)
		if parseErr == nil && prefix.Contains(ip) {
			return true, nil
		}
	}
	return false, nil
}

func (m *IPBlockManager) List() ([]IPBlock, error) {
	records, err := m.Store.ListIPBlocks()
	if err != nil {
		return nil, err
	}
	blocks := make([]IPBlock, 0, len(records))
	for _, record := range records {
		blocks = append(blocks, *ipBlockFromRecord(record))
	}
	sort.Slice(blocks, func(i, j int) bool { return blocks[i].CIDR < blocks[j].CIDR })
	return blocks, nil
}

func (m *IPBlockManager) Get(input string) (*IPBlock, error) {
	_, cidr, _, err := canonicalBlockTarget(input)
	if err != nil {
		return nil, err
	}
	record, err := m.Store.GetIPBlock(cidr)
	if err != nil || record == nil {
		return nil, err
	}
	return ipBlockFromRecord(*record), nil
}

func (m *IPBlockManager) Unblock(ctx context.Context, input, by, reason string) (bool, error) {
	_, cidr, _, err := canonicalBlockTarget(input)
	if err != nil {
		return false, err
	}
	return m.Store.RemoveIPBlock(ctx, cidr, by, reason, m.now())
}

// ReleaseForAllowlisted removes active blocks overlapping a newly trusted prefix.
func (m *IPBlockManager) ReleaseForAllowlisted(ctx context.Context, trusted netip.Prefix) ([]IPBlock, error) {
	trusted = trusted.Masked()
	blocks, err := m.Store.ListIPBlocks()
	if err != nil {
		return nil, err
	}
	var released []IPBlock
	for _, record := range blocks {
		blocked, parseErr := netip.ParsePrefix(record.CIDR)
		if parseErr != nil || (!blocked.Contains(trusted.Addr()) && !trusted.Contains(blocked.Addr())) {
			continue
		}
		removed, removeErr := m.Store.RemoveIPBlock(ctx, record.CIDR, "system", "allowlisted", m.now())
		if removeErr != nil {
			return released, removeErr
		}
		if removed {
			released = append(released, *ipBlockFromRecord(record))
		}
	}
	return released, nil
}

// CleanupExpired releases active expired blocks; the scheduler should call it every minute.
func (m *IPBlockManager) CleanupExpired(ctx context.Context) ([]IPBlock, error) {
	records, err := m.Store.ExpireIPBlocks(ctx, m.now())
	if err != nil {
		return nil, err
	}
	blocks := make([]IPBlock, 0, len(records))
	for _, record := range records {
		blocks = append(blocks, *ipBlockFromRecord(record))
	}
	return blocks, nil
}

func (m *IPBlockManager) PurgeExpiredHistory(ctx context.Context, retention time.Duration) (int64, error) {
	if retention < 0 {
		return 0, errors.New("history retention cannot be negative")
	}
	return m.Store.PurgeExpiredIPBlockHistory(ctx, m.now().Add(-retention))
}

func ipBlockFromRecord(record store.IPBlockRecord) *IPBlock {
	block := &IPBlock{IP: record.IP, Type: BlockType(record.Type), Reason: record.Reason, BlockedAt: record.BlockedAt, ExpiresAt: record.ExpiresAt, OffenseCount: record.OffenseCount, AutoBlocked: record.AutoBlocked, BlockedBy: record.BlockedBy}
	_, defaultCIDR, _, err := canonicalBlockTarget(record.IP)
	if err == nil && defaultCIDR != record.CIDR {
		block.CIDR = record.CIDR
	}
	return block
}
