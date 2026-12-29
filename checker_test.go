package main

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAdjustHostname(t *testing.T) {
	tests := []struct {
		name     string
		hostname string
		domain   string
		want     string
	}{
		{name: "apex @", hostname: "@", domain: "example.com", want: "example.com"},
		{name: "empty host", hostname: "", domain: "example.com", want: "example.com"},
		{name: "simple subdomain", hostname: "www", domain: "example.com", want: "www.example.com"},
		{name: "hyphenated subdomain", hostname: "my-app-1", domain: "example.com", want: "my-app-1.example.com"},
		{name: "already FQDN", hostname: "sub.example.com", domain: "example.com", want: "sub.example.com"},
		{name: "FQDN with trailing dot", hostname: "sub.example.com.", domain: "example.com", want: "sub.example.com"},
		{name: "domain with trailing dot", hostname: "api", domain: "example.com.", want: "api.example.com"},
		{name: "dkim selector with underscore", hostname: "s1._domainkey", domain: "example.com", want: "s1._domainkey.example.com"},
		{name: "dmarc label", hostname: "_dmarc", domain: "example.com", want: "_dmarc.example.com"},
		{name: "subdomain ending in digit", hostname: "v1.api2", domain: "example.com", want: "v1.api2.example.com"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := AdjustHostname(tc.hostname, tc.domain)
			if got != tc.want {
				t.Errorf("AdjustHostname(%q, %q) = %q, want %q", tc.hostname, tc.domain, got, tc.want)
			}
		})
	}
}

func TestParseCheckableLines(t *testing.T) {
	longTXT := "txt @ v=spf1 " + strings.Repeat("ip4:198.51.100.1 ", 5000) + "~all"
	content := strings.Join([]string{
		"# Header comment",
		"",
		"   ",
		"   # Indented comment",
		"a @ 203.0.113.10\r",
		"cname www example.com.",
		longTXT,
	}, "\n")

	lines := ParseCheckableLines(content)
	if len(lines) != 3 {
		t.Fatalf("expected 3 checkable lines, got %d: %+v", len(lines), lines)
	}
	if lines[0].LineNumber != 5 || lines[0].Raw != "a @ 203.0.113.10" {
		t.Errorf("unexpected line 0: %+v", lines[0])
	}
	if lines[1].LineNumber != 6 || lines[1].Raw != "cname www example.com." {
		t.Errorf("unexpected line 1: %+v", lines[1])
	}
	if lines[2].LineNumber != 7 || lines[2].Raw != longTXT {
		t.Errorf("unexpected long line 2 (len=%d)", len(lines[2].Raw))
	}
}

func TestChecker_ARecord(t *testing.T) {
	r := newMockDNSResolver()
	r.setA("example.com", "203.0.113.10", "203.0.113.11")
	r.setA("www.example.com", "203.0.113.10")
	r.setA("www.shop.example.com", "203.0.113.20")
	r.setA("api.example.com", "203.0.113.30")
	r.setError("a", "broken.example.com", errors.New("server misbehaving"))

	checker := NewChecker(r)
	ctx := context.Background()

	tests := []struct {
		name       string
		line       string
		wantStatus RecordStatus
		wantLookup string
		wantMatch  string
	}{
		{
			name:       "apex match among multiple IPs",
			line:       "a @ 203.0.113.11",
			wantStatus: StatusOK,
			wantLookup: "example.com",
			wantMatch:  "203.0.113.11",
		},
		{
			name:       "www standard subdomain",
			line:       "a www 203.0.113.10",
			wantStatus: StatusOK,
			wantLookup: "www.example.com",
			wantMatch:  "203.0.113.10",
		},
		{
			name:       "www.subdomain SSL cert special case",
			line:       "a www.shop 203.0.113.20",
			wantStatus: StatusOK,
			wantLookup: "www.shop.example.com",
			wantMatch:  "203.0.113.20",
		},
		{
			name:       "www.domain FQDN does not double-append domain",
			line:       "a www.example.com. 203.0.113.10",
			wantStatus: StatusOK,
			wantLookup: "www.example.com",
			wantMatch:  "203.0.113.10",
		},
		{
			name:       "uppercase record type",
			line:       "A api 203.0.113.30",
			wantStatus: StatusOK,
			wantLookup: "api.example.com",
			wantMatch:  "203.0.113.30",
		},
		{
			name:       "IP mismatch",
			line:       "a api 203.0.113.99",
			wantStatus: StatusError,
			wantLookup: "api.example.com",
		},
		{
			name:       "DNS lookup error",
			line:       "a broken 203.0.113.1",
			wantStatus: StatusError,
			wantLookup: "broken.example.com",
		},
		{
			name:       "malformed A record missing IP",
			line:       "a api",
			wantStatus: StatusError,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := checker.CheckLine(ctx, tc.line, 1, "example.com")
			if res.Status != tc.wantStatus {
				t.Errorf("status = %v, want %v (msg=%q)", res.Status, tc.wantStatus, res.Message)
			}
			if tc.wantLookup != "" && res.LookupName != tc.wantLookup {
				t.Errorf("lookup = %q, want %q", res.LookupName, tc.wantLookup)
			}
			if tc.wantMatch != "" && res.Matched != tc.wantMatch {
				t.Errorf("matched = %q, want %q", res.Matched, tc.wantMatch)
			}
		})
	}
}

func TestChecker_CNAMERecord(t *testing.T) {
	r := newMockDNSResolver()
	r.setCNAME("blog.example.com", "target.other.com.")
	r.setCNAME("alias.example.com", "web.example.com.")
	r.setCNAME("upper.example.com", "TARGET.OTHER.COM.")
	r.setCNAME("similar.example.com", "wrong-target.other.com.")
	r.setError("cname", "missing.example.com", errors.New("no such host"))

	checker := NewChecker(r)
	ctx := context.Background()

	tests := []struct {
		name       string
		line       string
		wantStatus RecordStatus
		wantLookup string
	}{
		{
			name:       "subdomain with trailing dot target",
			line:       "cname blog target.other.com.",
			wantStatus: StatusOK,
			wantLookup: "blog.example.com",
		},
		{
			name:       "host containing domain without trailing dot target",
			line:       "cname blog.example.com. target.other.com",
			wantStatus: StatusOK,
			wantLookup: "blog.example.com",
		},
		{
			name:       "relative CNAME target resolves against domain",
			line:       "cname alias web",
			wantStatus: StatusOK,
			wantLookup: "alias.example.com",
		},
		{
			name:       "case-insensitive CNAME match",
			line:       "cname upper target.other.com.",
			wantStatus: StatusOK,
			wantLookup: "upper.example.com",
		},
		{
			name:       "no false-positive substring match",
			line:       "cname similar target.other.com.",
			wantStatus: StatusError,
			wantLookup: "similar.example.com",
		},
		{
			name:       "lookup error",
			line:       "cname missing target.other.com.",
			wantStatus: StatusError,
			wantLookup: "missing.example.com",
		},
		{
			name:       "malformed CNAME record",
			line:       "cname blog",
			wantStatus: StatusError,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := checker.CheckLine(ctx, tc.line, 1, "example.com")
			if res.Status != tc.wantStatus {
				t.Errorf("status = %v, want %v (msg=%q)", res.Status, tc.wantStatus, res.Message)
			}
			if tc.wantLookup != "" && res.LookupName != tc.wantLookup {
				t.Errorf("lookup = %q, want %q", res.LookupName, tc.wantLookup)
			}
		})
	}
}

func TestChecker_MXRecord(t *testing.T) {
	r := newMockDNSResolver()
	r.setMX("example.com",
		&net.MX{Host: "ASPMX.L.GOOGLE.COM.", Pref: 1},
		&net.MX{Host: "alt1.aspmx.l.google.com.", Pref: 5},
	)
	r.setMX("mail-sub.example.com", &net.MX{Host: "mx.mail-sub.example.com.", Pref: 10})
	r.setError("mx", "err.example.com", errors.New("SERVFAIL"))

	checker := NewChecker(r)
	ctx := context.Background()

	tests := []struct {
		name       string
		line       string
		wantStatus RecordStatus
		wantLookup string
	}{
		{
			name:       "3-field mx @ server format",
			line:       "mx @ aspmx.l.google.com.",
			wantStatus: StatusOK,
			wantLookup: "example.com",
		},
		{
			name:       "3-field mx server priority format (case-insensitive)",
			line:       "mx ALT1.ASPMX.L.GOOGLE.COM. 5",
			wantStatus: StatusOK,
			wantLookup: "example.com",
		},
		{
			name:       "4-field mx server priority host format",
			line:       "mx mx.mail-sub.example.com. 10 mail-sub",
			wantStatus: StatusOK,
			wantLookup: "mail-sub.example.com",
		},
		{
			name:       "mismatch MX host",
			line:       "mx wrong.mail.example.com. 10",
			wantStatus: StatusError,
			wantLookup: "example.com",
		},
		{
			name:       "lookup error on 4-field subdomain",
			line:       "mx mx.err.example.com. 10 err",
			wantStatus: StatusError,
			wantLookup: "err.example.com",
		},
		{
			name:       "malformed MX too few fields",
			line:       "mx mail.example.com.",
			wantStatus: StatusError,
		},
		{
			name:       "malformed MX too many fields",
			line:       "mx mail.example.com. 10 sub extra",
			wantStatus: StatusError,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := checker.CheckLine(ctx, tc.line, 1, "example.com")
			if res.Status != tc.wantStatus {
				t.Errorf("status = %v, want %v (msg=%q)", res.Status, tc.wantStatus, res.Message)
			}
			if tc.wantLookup != "" && res.LookupName != tc.wantLookup {
				t.Errorf("lookup = %q, want %q", res.LookupName, tc.wantLookup)
			}
		})
	}
}

func TestChecker_TXTRecord(t *testing.T) {
	r := newMockDNSResolver()
	r.setTXT("example.com",
		"v=spf1 include:_spf.google.com ip4:203.0.113.0/24 ~all",
		"google-site-verification=abc123",
		"multi word apex value",
	)
	r.setTXT("mail.example.com", "v=spf1 a mx -all")
	r.setTXT("s1._domainkey.example.com", "v=DKIM1; k=rsa; p=KEYDATA")
	r.setTXT("_dmarc.example.com", "v=DMARC1; p=reject; rua=mailto:dmarc@example.com")
	r.setTXT("_dmarc.sub.example.com", "v=DMARC1; p=none;")
	r.setTXT("notes.example.com", "hello world")
	r.setError("txt", "fail.example.com", errors.New("timeout"))

	checker := NewChecker(r)
	ctx := context.Background()

	tests := []struct {
		name       string
		line       string
		wantStatus RecordStatus
		wantLookup string
	}{
		{
			name:       "apex SPF multi-token",
			line:       "txt @ v=spf1 include:_spf.google.com ip4:203.0.113.0/24 ~all",
			wantStatus: StatusOK,
			wantLookup: "example.com",
		},
		{
			name:       "apex single token verification",
			line:       "txt @ google-site-verification=abc123",
			wantStatus: StatusOK,
			wantLookup: "example.com",
		},
		{
			name:       "apex multi-word non-SPF",
			line:       "txt @ multi word apex value",
			wantStatus: StatusOK,
			wantLookup: "example.com",
		},
		{
			name:       "FQDN host with trailing dot",
			line:       "txt mail.example.com. v=spf1 a mx -all",
			wantStatus: StatusOK,
			wantLookup: "mail.example.com",
		},
		{
			name:       "subdomain SPF",
			line:       "txt mail v=spf1 a mx -all",
			wantStatus: StatusOK,
			wantLookup: "mail.example.com",
		},
		{
			name:       "DKIM selector",
			line:       "txt s1._domainkey v=DKIM1; k=rsa; p=KEYDATA",
			wantStatus: StatusOK,
			wantLookup: "s1._domainkey.example.com",
		},
		{
			name:       "DMARC standard _dmarc",
			line:       "txt _dmarc v=DMARC1; p=reject; rua=mailto:dmarc@example.com",
			wantStatus: StatusOK,
			wantLookup: "_dmarc.example.com",
		},
		{
			name:       "DMARC without leading underscore",
			line:       "txt dmarc v=DMARC1; p=reject; rua=mailto:dmarc@example.com",
			wantStatus: StatusOK,
			wantLookup: "_dmarc.example.com",
		},
		{
			name:       "DMARC on subdomain",
			line:       "txt _dmarc.sub v=DMARC1; p=none;",
			wantStatus: StatusOK,
			wantLookup: "_dmarc.sub.example.com",
		},
		{
			name:       "generic subdomain TXT",
			line:       "txt notes hello world",
			wantStatus: StatusOK,
			wantLookup: "notes.example.com",
		},
		{
			name:       "partial SPF mismatch is Error",
			line:       "txt @ v=spf1 include:_spf.google.com ~all",
			wantStatus: StatusError,
			wantLookup: "example.com",
		},
		{
			name:       "DNS lookup error",
			line:       "txt fail something",
			wantStatus: StatusError,
			wantLookup: "fail.example.com",
		},
		{
			name:       "malformed TXT missing value",
			line:       "txt @",
			wantStatus: StatusError,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := checker.CheckLine(ctx, tc.line, 1, "example.com")
			if res.Status != tc.wantStatus {
				t.Errorf("status = %v, want %v (msg=%q, expected=%q, actual=%v)",
					res.Status, tc.wantStatus, res.Message, res.Expected, res.Actual)
			}
			if tc.wantLookup != "" && res.LookupName != tc.wantLookup {
				t.Errorf("lookup = %q, want %q", res.LookupName, tc.wantLookup)
			}
		})
	}
}

func TestChecker_NSRecord(t *testing.T) {
	r := newMockDNSResolver()
	r.setNS("sub.example.com",
		&net.NS{Host: "ns1.delegated.net."},
		&net.NS{Host: "NS2.DELEGATED.NET."},
	)
	r.setError("ns", "err.example.com", errors.New("NXDOMAIN"))

	checker := NewChecker(r)
	ctx := context.Background()

	tests := []struct {
		name       string
		line       string
		wantStatus RecordStatus
		wantLookup string
	}{
		{
			name:       "subdomain NS match",
			line:       "ns sub ns1.delegated.net.",
			wantStatus: StatusOK,
			wantLookup: "sub.example.com",
		},
		{
			name:       "host with domain and case-insensitive NS match",
			line:       "ns sub.example.com. ns2.delegated.net",
			wantStatus: StatusOK,
			wantLookup: "sub.example.com",
		},
		{
			name:       "NS mismatch",
			line:       "ns sub ns3.other.net.",
			wantStatus: StatusError,
			wantLookup: "sub.example.com",
		},
		{
			name:       "NS lookup error",
			line:       "ns err ns1.delegated.net.",
			wantStatus: StatusError,
			wantLookup: "err.example.com",
		},
		{
			name:       "malformed NS record",
			line:       "ns sub",
			wantStatus: StatusError,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := checker.CheckLine(ctx, tc.line, 1, "example.com")
			if res.Status != tc.wantStatus {
				t.Errorf("status = %v, want %v (msg=%q)", res.Status, tc.wantStatus, res.Message)
			}
			if tc.wantLookup != "" && res.LookupName != tc.wantLookup {
				t.Errorf("lookup = %q, want %q", res.LookupName, tc.wantLookup)
			}
		})
	}
}

func TestChecker_WildcardsCommentsAndUntested(t *testing.T) {
	checker := NewChecker(newMockDNSResolver())
	ctx := context.Background()

	tests := []struct {
		name       string
		line       string
		wantStatus RecordStatus
		wantSubstr string
	}{
		{name: "blank line", line: "   ", wantStatus: StatusSkipped},
		{name: "hash comment", line: "# a @ 1.2.3.4", wantStatus: StatusSkipped},
		{name: "indented comment", line: "  # comment", wantStatus: StatusSkipped},
		{name: "wildcard A", line: "a * 203.0.113.10", wantStatus: StatusUntested, wantSubstr: "wildcard"},
		{name: "wildcard CNAME", line: "cname *.sub target.example.com.", wantStatus: StatusUntested, wantSubstr: "wildcard"},
		{name: "AAAA unimplemented", line: "aaaa @ 2001:db8::1", wantStatus: StatusUntested, wantSubstr: "not yet implemented"},
		{name: "CAA unimplemented", line: "caa @ 0 issue \"letsencrypt.org\"", wantStatus: StatusUntested, wantSubstr: "not yet implemented"},
		{name: "ALIAS unimplemented", line: "alias @ target.example.net.", wantStatus: StatusUntested, wantSubstr: "not yet implemented"},
		{name: "SVR unimplemented", line: "svr _sip._tcp target.example.com.", wantStatus: StatusUntested, wantSubstr: "not yet implemented"},
		{name: "SRV unimplemented", line: "srv _sip._tcp 10 5 5060 sip.example.com.", wantStatus: StatusUntested, wantSubstr: "not yet implemented"},
		{name: "unknown type", line: "sshfp @ 1 1 abc", wantStatus: StatusUntested, wantSubstr: "unsupported"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := checker.CheckLine(ctx, tc.line, 1, "example.com")
			if res.Status != tc.wantStatus {
				t.Errorf("status = %v, want %v", res.Status, tc.wantStatus)
			}
			if tc.wantSubstr != "" && !strings.Contains(res.Message, tc.wantSubstr) {
				t.Errorf("message = %q, want substring %q", res.Message, tc.wantSubstr)
			}
		})
	}
}

func TestChecker_FullZoneSequentialAndParallel(t *testing.T) {
	domain, config, resolver := realisticZoneFixture()
	checker := NewChecker(resolver)
	checker.NumWorkers = 4

	var seqProgressCount int
	seq := checker.CheckContent(context.Background(), domain, config, false, func(CheckResult) {
		seqProgressCount++
	})

	var parProgressCount int
	par := checker.CheckContent(context.Background(), domain, config, true, func(CheckResult) {
		parProgressCount++
	})

	// Fixture has 20 checkable lines:
	// OK: a@, a www, a www.shop, cname blog, mx 3-part, mx @, mx 4-part, txt spf, txt google, txt dkim, txt dmarc, ns delegated = 12
	// Error: a api (mismatch), cname docs (mismatch), txt badtxt (lookup err) = 3
	// Untested: a *, cname *.preview, aaaa, caa, custom = 5
	if seq.OK != 12 || seq.Error != 3 || seq.Untested != 5 {
		t.Fatalf("sequential summary = (OK:%d, Err:%d, Untested:%d), want (12, 3, 5)", seq.OK, seq.Error, seq.Untested)
	}
	if seqProgressCount != 20 {
		t.Errorf("seq progress callbacks = %d, want 20", seqProgressCount)
	}
	if parProgressCount != 20 {
		t.Errorf("par progress callbacks = %d, want 20", parProgressCount)
	}
	if par.OK != seq.OK || par.Error != seq.Error || par.Untested != seq.Untested {
		t.Fatalf("parallel summary (%d,%d,%d) != sequential (%d,%d,%d)",
			par.OK, par.Error, par.Untested, seq.OK, seq.Error, seq.Untested)
	}
	if len(par.Results) != len(seq.Results) {
		t.Fatalf("parallel results len=%d != sequential len=%d", len(par.Results), len(seq.Results))
	}

	// Parallel results must preserve exact config line order.
	for i := range seq.Results {
		if par.Results[i].ConfigLine != seq.Results[i].ConfigLine ||
			par.Results[i].Status != seq.Results[i].Status ||
			par.Results[i].LineNumber != seq.Results[i].LineNumber {
			t.Errorf("result[%d] mismatch between parallel and sequential:\npar=%+v\nseq=%+v",
				i, par.Results[i], seq.Results[i])
		}
	}
}

func TestChecker_ContextCancellation(t *testing.T) {
	for _, parallel := range []bool{false, true} {
		mode := "sequential"
		if parallel {
			mode = "parallel"
		}
		t.Run(mode, func(t *testing.T) {
			r := newMockDNSResolver()
			r.delay = 30 * time.Millisecond
			var lines []string
			for i := 0; i < 12; i++ {
				host := "h" + string(rune('a'+i))
				r.setA(host+".example.com", "203.0.113.1")
				lines = append(lines, "a "+host+" 203.0.113.1")
			}

			checker := NewChecker(r)
			checker.NumWorkers = 2

			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Millisecond)
			defer cancel()

			summary := checker.CheckContent(ctx, "example.com", strings.Join(lines, "\n"), parallel, nil)
			if !summary.Canceled {
				t.Errorf("expected summary.Canceled=true in %s mode", mode)
			}
			if len(summary.Results) >= len(lines) {
				t.Errorf("expected fewer than %d completed results after cancel, got %d", len(lines), len(summary.Results))
			}
		})
	}
}

func TestChecker_CheckFile(t *testing.T) {
	domain, config, resolver := realisticZoneFixture()
	checker := NewChecker(resolver)

	dir := t.TempDir()
	path := filepath.Join(dir, "dns.conf")
	if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}

	summary, err := checker.CheckFile(context.Background(), domain, path, true, nil)
	if err != nil {
		t.Fatalf("CheckFile failed: %v", err)
	}
	if summary.OK != 12 || summary.Error != 3 || summary.Untested != 5 {
		t.Errorf("unexpected summary: %+v", summary)
	}

	if _, err := checker.CheckFile(context.Background(), domain, filepath.Join(dir, "nonexistent.conf"), false, nil); err == nil {
		t.Error("expected error for nonexistent file")
	}
}

func TestFormatters(t *testing.T) {
	okRes := CheckResult{
		ConfigLine: "a @ 203.0.113.10",
		RecordType: "a",
		LookupName: "example.com",
		Expected:   "203.0.113.10",
		Matched:    "203.0.113.10",
		Status:     StatusOK,
	}
	out := FormatResult(okRes)
	for _, want := range []string{"Config : a @ 203.0.113.10", "Type   : a", "Name   : example.com", "Value  : 203.0.113.10", "OK"} {
		if !strings.Contains(out, want) {
			t.Errorf("FormatResult(OK) missing %q in:\n%s", want, out)
		}
	}

	errRes := CheckResult{
		ConfigLine: "a api 203.0.113.99",
		RecordType: "a",
		LookupName: "api.example.com",
		Expected:   "203.0.113.99",
		Actual:     []string{"203.0.113.50"},
		Status:     StatusError,
		Message:    "expected 203.0.113.99, got [203.0.113.50]",
	}
	errOut := FormatResult(errRes)
	for _, want := range []string{"Expect : 203.0.113.99", "Actual : 203.0.113.50", "Error"} {
		if !strings.Contains(errOut, want) {
			t.Errorf("FormatResult(Error) missing %q in:\n%s", want, errOut)
		}
	}

	untestedRes := CheckResult{
		ConfigLine: "a * 203.0.113.10",
		Status:     StatusUntested,
		Message:    "* (wildcard) used, test manually",
	}
	if !strings.Contains(FormatResult(untestedRes), "Untested") {
		t.Errorf("expected Untested in output")
	}

	if FormatResult(CheckResult{Status: StatusSkipped}) != "" {
		t.Error("expected empty string for StatusSkipped")
	}

	summary := CheckSummary{
		Domain:   "example.com",
		Results:  []CheckResult{okRes, errRes, untestedRes},
		OK:       1,
		Error:    1,
		Untested: 1,
		Duration: 15 * time.Millisecond,
	}
	sumOut := FormatSummary(summary)
	for _, want := range []string{"Summary", "OK       : 1", "Error    : 1", "Untested : 1"} {
		if !strings.Contains(sumOut, want) {
			t.Errorf("FormatSummary missing %q in:\n%s", want, sumOut)
		}
	}

	report := FormatPlainReport(summary)
	for _, want := range []string{"# dnschecker report: example.com", "OK=1, Error=1, Untested=1", "[OK] a @ 203.0.113.10", "[Error] a api 203.0.113.99", "[Untested] a * 203.0.113.10"} {
		if !strings.Contains(report, want) {
			t.Errorf("FormatPlainReport missing %q in:\n%s", want, report)
		}
	}
}

func TestNetResolver_CanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	r := NewNetResolver()
	if _, err := r.LookupIP(ctx, "example.com"); err == nil {
		t.Error("expected LookupIP error on canceled context")
	}
	if _, err := r.LookupCNAME(ctx, "example.com"); err == nil {
		t.Error("expected LookupCNAME error on canceled context")
	}
	if _, err := r.LookupMX(ctx, "example.com"); err == nil {
		t.Error("expected LookupMX error on canceled context")
	}
	if _, err := r.LookupTXT(ctx, "example.com"); err == nil {
		t.Error("expected LookupTXT error on canceled context")
	}
	if _, err := r.LookupNS(ctx, "example.com"); err == nil {
		t.Error("expected LookupNS error on canceled context")
	}
}
