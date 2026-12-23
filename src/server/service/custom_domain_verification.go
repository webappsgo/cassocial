package service

import (
	"context"
	"crypto/subtle"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/webappsgo/cassocial/src/config"
	"github.com/webappsgo/cassocial/src/server/store"
)

// CustomDomainVerificationService retries TXT ownership checks and expires
// unverified claims after the configured verification window.
type CustomDomainVerificationService struct {
	db       *store.DB
	ttl      time.Duration
	resolver *net.Resolver
	now      func() time.Time
}

func NewCustomDomainVerificationService(cfg *config.Config, db *store.DB) (*CustomDomainVerificationService, error) {
	ttlValue := cfg.Features.CustomDomains.VerificationTTL
	if ttlValue == "" {
		ttlValue = "24h"
	}
	ttl, err := time.ParseDuration(ttlValue)
	if err != nil || ttl <= 0 {
		return nil, fmt.Errorf("custom-domain verification TTL is invalid")
	}
	return &CustomDomainVerificationService{db: db, ttl: ttl, resolver: net.DefaultResolver, now: time.Now}, nil
}

func (service *CustomDomainVerificationService) VerifyPending(ctx context.Context, limit int) error {
	domains, err := service.db.ListPendingCustomDomainVerification(limit)
	if err != nil {
		return err
	}
	for _, domain := range domains {
		if service.now().UTC().After(time.Unix(domain.CreatedAt, 0).Add(service.ttl)) {
			continue
		}
		values, lookupErr := service.resolver.LookupTXT(ctx, "_verify."+domain.Domain)
		if lookupErr != nil {
			continue
		}
		matched := false
		for _, value := range values {
			if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(value)), []byte(domain.VerificationToken)) == 1 {
				matched = true
				break
			}
		}
		if matched {
			if err := service.db.RecordCustomDomainVerification(ctx, domain.ID, true, service.now().UTC()); err != nil {
				return err
			}
		} else if err := service.db.RecordCustomDomainVerification(ctx, domain.ID, false, service.now().UTC()); err != nil {
			return err
		}
	}
	return nil
}

func (service *CustomDomainVerificationService) CleanupExpired(ctx context.Context, limit int) error {
	domains, err := service.db.ListPendingCustomDomainVerification(limit)
	if err != nil {
		return err
	}
	now := service.now().UTC()
	for _, domain := range domains {
		if now.After(time.Unix(domain.CreatedAt, 0).Add(service.ttl)) {
			if err := service.db.DeleteCustomDomain(ctx, domain.ID, "system", nil, now); err != nil {
				return err
			}
		}
	}
	return nil
}
