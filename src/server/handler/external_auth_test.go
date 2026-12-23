package handler

import (
	"testing"
	"time"

	ldap "github.com/go-ldap/ldap/v3"
	"github.com/supatype/saml"
)

func TestLDAPAttributeHelpers(t *testing.T) {
	if got := ldap.EscapeFilter("*)(uid=*)"); got != `\2a\29\28uid=\2a\29` {
		t.Fatalf("escaped LDAP filter value = %q", got)
	}
	if got := uniqueLDAPAttributes([]string{"uid", "mail", "uid", "", "cn"}); len(got) != 3 || got[0] != "uid" || got[1] != "mail" || got[2] != "cn" {
		t.Fatalf("unique LDAP attributes = %#v", got)
	}
}

func TestLDAPLoopbackRequiresLoopbackAddress(t *testing.T) {
	for _, test := range []struct {
		host string
		want bool
	}{{"localhost", true}, {"127.0.0.1", true}, {"::1", true}, {"ldap.example", false}, {"192.0.2.1", false}} {
		if got := ldapLoopback(test.host); got != test.want {
			t.Errorf("ldapLoopback(%q) = %t, want %t", test.host, got, test.want)
		}
	}
}

func TestLDAPIdentityFailuresBackOffIndependently(t *testing.T) {
	key := "test-provider:test-user"
	ldapClearIdentityFailure(key)
	now := time.Unix(1_700_000_000, 0)
	for range 5 {
		ldapRecordIdentityFailure(key, 30*time.Second, now)
	}
	if !ldapIsBlocked(key, now.Add(time.Second)) {
		t.Fatal("identity was not throttled after the failure threshold")
	}
	if ldapIsBlocked(key, now.Add(31*time.Second)) {
		t.Fatal("identity remained throttled after its backoff expired")
	}
	ldapClearIdentityFailure(key)
}

func TestSAMLReplayCacheConsumesAssertionsOnceAndExpires(t *testing.T) {
	cache := &samlReplayCache{entries: make(map[string]time.Time)}
	expires := time.Now().Add(time.Minute)
	if err := cache.Consume("assertion-1", expires); err != nil {
		t.Fatalf("first replay-cache consume: %v", err)
	}
	if err := cache.Consume("assertion-1", expires); err == nil {
		t.Fatal("replayed assertion was accepted")
	}
	cache.entries["expired"] = time.Now().Add(-time.Second)
	if err := cache.Consume("expired", expires); err != nil {
		t.Fatalf("expired replay-cache entry was not purged: %v", err)
	}
}

func TestSAMLAssertionTimeRequiresConditionsAndEnforcesSkew(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	assertion := &saml.Assertion{IssueInstant: now, Conditions: &saml.Conditions{NotBefore: now.Add(time.Minute), NotOnOrAfter: now.Add(3 * time.Minute)}}
	if !validSAMLAssertionTime(assertion, now, 2*time.Minute) {
		t.Fatal("assertion within configured clock skew was rejected")
	}
	assertion.Conditions.NotBefore = now.Add(3 * time.Minute)
	if validSAMLAssertionTime(assertion, now, 2*time.Minute) {
		t.Fatal("assertion outside configured clock skew was accepted")
	}
	assertion.Conditions = nil
	if validSAMLAssertionTime(assertion, now, 2*time.Minute) {
		t.Fatal("assertion without conditions was accepted")
	}
}
