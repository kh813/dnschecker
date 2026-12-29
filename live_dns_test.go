package main

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

// TestLiveDNS_Smoke verifies dnschecker against the OS's real DNS resolver
// using the RFC-reserved example.com domain.
//
// Opt-in only so regular `go test ./...` stays fast and completely offline:
//
//	DNSCHECKER_LIVE_TEST=1 go test -v -run TestLiveDNS_Smoke ./...
func TestLiveDNS_Smoke(t *testing.T) {
	if os.Getenv("DNSCHECKER_LIVE_TEST") != "1" {
		t.Skip("set DNSCHECKER_LIVE_TEST=1 to run opt-in live DNS smoke tests")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	resolver := NewNetResolver()
	checker := NewChecker(resolver)

	// Fetch live A records for example.com first so the positive check stays resilient
	// even if IANA changes example.com's IP addresses in the future.
	ips, err := resolver.LookupIP(ctx, "example.com")
	if err != nil || len(ips) == 0 {
		t.Fatalf("failed to resolve live A records for example.com: %v", err)
	}

	var ipv4 string
	for _, ip := range ips {
		if ip.To4() != nil {
			ipv4 = ip.String()
			break
		}
	}
	if ipv4 == "" {
		t.Fatalf("no IPv4 address returned for example.com: %v", ips)
	}

	// 1. Positive check: actual live IP must pass as StatusOK.
	okRes := checker.CheckLine(ctx, "a @ "+ipv4, 1, "example.com")
	if okRes.Status != StatusOK {
		t.Errorf("live positive A check failed: %+v", okRes)
	}

	// 2. Negative checks: intentionally wrong values (RFC 5737 TEST-NET-1 / .invalid TLD)
	// must reliably fail as StatusError against real DNS.
	negativeConfig := strings.Join([]string{
		"a @ 192.0.2.1",
		"a nonexistent-dnschecker-smoke-test 192.0.2.1",
		"cname www invalid.invalid.",
		"txt @ v=spf1 -definitely-wrong-dnschecker-smoke-test",
		"ns @ ns-invalid.invalid.",
	}, "\n")

	summary := checker.CheckContent(ctx, "example.com", negativeConfig, true, nil)
	if summary.OK != 0 || summary.Error != 5 {
		t.Errorf("expected all 5 intentionally wrong live checks to fail, got OK=%d Error=%d", summary.OK, summary.Error)
		for _, r := range summary.Results {
			t.Logf("  %s -> %s (%s)", r.ConfigLine, r.Status, r.Message)
		}
	}
}
