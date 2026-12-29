package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

// mockDNSResolver is a thread-safe in-memory DNS resolver for deterministic tests.
type mockDNSResolver struct {
	mu      sync.RWMutex
	ips     map[string][]net.IP
	cnames  map[string]string
	mxs     map[string][]*net.MX
	txts    map[string][]string
	nss     map[string][]*net.NS
	errs    map[string]error
	delay   time.Duration
	queries []string
}

func newMockDNSResolver() *mockDNSResolver {
	return &mockDNSResolver{
		ips:    make(map[string][]net.IP),
		cnames: make(map[string]string),
		mxs:    make(map[string][]*net.MX),
		txts:   make(map[string][]string),
		nss:    make(map[string][]*net.NS),
		errs:   make(map[string]error),
	}
}

func (m *mockDNSResolver) setA(host string, ips ...string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	parsed := make([]net.IP, 0, len(ips))
	for _, s := range ips {
		parsed = append(parsed, net.ParseIP(s))
	}
	m.ips[strings.ToLower(host)] = parsed
}

func (m *mockDNSResolver) setCNAME(host, target string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cnames[strings.ToLower(host)] = target
}

func (m *mockDNSResolver) setMX(host string, records ...*net.MX) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.mxs[strings.ToLower(host)] = records
}

func (m *mockDNSResolver) setTXT(host string, records ...string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.txts[strings.ToLower(host)] = records
}

func (m *mockDNSResolver) setNS(host string, records ...*net.NS) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nss[strings.ToLower(host)] = records
}

func (m *mockDNSResolver) setError(recordType, host string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.errs[strings.ToLower(recordType)+":"+strings.ToLower(host)] = err
}

func (m *mockDNSResolver) recordQuery(ctx context.Context, recordType, host string) error {
	m.mu.Lock()
	delay := m.delay
	m.queries = append(m.queries, fmt.Sprintf("%s:%s", recordType, host))
	m.mu.Unlock()

	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return ctx.Err()
}

func (m *mockDNSResolver) LookupIP(ctx context.Context, host string) ([]net.IP, error) {
	if err := m.recordQuery(ctx, "A", host); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	key := strings.ToLower(host)
	if err, ok := m.errs["a:"+key]; ok {
		return nil, err
	}
	ips, ok := m.ips[key]
	if !ok {
		return nil, fmt.Errorf("lookup %s: no such host", host)
	}
	return ips, nil
}

func (m *mockDNSResolver) LookupCNAME(ctx context.Context, host string) (string, error) {
	if err := m.recordQuery(ctx, "CNAME", host); err != nil {
		return "", err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	key := strings.ToLower(host)
	if err, ok := m.errs["cname:"+key]; ok {
		return "", err
	}
	cname, ok := m.cnames[key]
	if !ok {
		return "", fmt.Errorf("lookup %s: no such host", host)
	}
	return cname, nil
}

func (m *mockDNSResolver) LookupMX(ctx context.Context, host string) ([]*net.MX, error) {
	if err := m.recordQuery(ctx, "MX", host); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	key := strings.ToLower(host)
	if err, ok := m.errs["mx:"+key]; ok {
		return nil, err
	}
	mxs, ok := m.mxs[key]
	if !ok {
		return nil, fmt.Errorf("lookup %s: no such host", host)
	}
	return mxs, nil
}

func (m *mockDNSResolver) LookupTXT(ctx context.Context, host string) ([]string, error) {
	if err := m.recordQuery(ctx, "TXT", host); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	key := strings.ToLower(host)
	if err, ok := m.errs["txt:"+key]; ok {
		return nil, err
	}
	txts, ok := m.txts[key]
	if !ok {
		return nil, fmt.Errorf("lookup %s: no such host", host)
	}
	return txts, nil
}

func (m *mockDNSResolver) LookupNS(ctx context.Context, host string) ([]*net.NS, error) {
	if err := m.recordQuery(ctx, "NS", host); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	key := strings.ToLower(host)
	if err, ok := m.errs["ns:"+key]; ok {
		return nil, err
	}
	nss, ok := m.nss[key]
	if !ok {
		return nil, fmt.Errorf("lookup %s: no such host", host)
	}
	return nss, nil
}

// mockClipboard is a thread-safe in-memory Clipboard implementation for tests.
type mockClipboard struct {
	mu       sync.Mutex
	content  string
	readErr  error
	writeErr error
	writes   []string
}

func (c *mockClipboard) ReadAll() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.readErr != nil {
		return "", c.readErr
	}
	return c.content, nil
}

func (c *mockClipboard) WriteAll(text string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.writeErr != nil {
		return c.writeErr
	}
	c.content = text
	c.writes = append(c.writes, text)
	return nil
}

func (c *mockClipboard) setContent(text string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.content = text
}

var errSimulatedClipboard = errors.New("clipboard unavailable")

// realisticZoneFixture returns a representative Value-domain DNS config and
// a matching mockDNSResolver containing OK, Error, and Untested scenarios.
func realisticZoneFixture() (domain string, config string, resolver *mockDNSResolver) {
	domain = "example.com"
	config = `# Value-domain DNS configuration for example.com
a @ 203.0.113.10
a www 203.0.113.10
a www.shop 203.0.113.20
a api 203.0.113.99
a * 203.0.113.10

cname blog target.bloghost.net.
cname docs.example.com. wrong.docs.net.
cname *.preview preview.example.com.

mx mail.example.com. 10
mx @ backup.example.com.
mx mail.sub.example.com. 20 sub

txt @ v=spf1 include:_spf.google.com ip4:203.0.113.0/24 ~all
txt @ google-site-verification=token123
txt s1._domainkey v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4
txt _dmarc v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com
txt badtxt expected-value

ns delegated ns1.delegated.net.

aaaa @ 2001:db8::1
caa @ 0 issue "letsencrypt.org"
custom @ something
`

	r := newMockDNSResolver()
	r.setA("example.com", "203.0.113.10", "203.0.113.11")
	r.setA("www.example.com", "203.0.113.10")
	r.setA("www.shop.example.com", "203.0.113.20")
	r.setA("api.example.com", "203.0.113.50") // intentional mismatch

	r.setCNAME("blog.example.com", "target.bloghost.net.")
	r.setCNAME("docs.example.com", "actual.docs.net.") // intentional mismatch

	r.setMX("example.com",
		&net.MX{Host: "mail.example.com.", Pref: 10},
		&net.MX{Host: "backup.example.com.", Pref: 20},
	)
	r.setMX("sub.example.com", &net.MX{Host: "mail.sub.example.com.", Pref: 20})

	r.setTXT("example.com",
		"v=spf1 include:_spf.google.com ip4:203.0.113.0/24 ~all",
		"google-site-verification=token123",
	)
	r.setTXT("s1._domainkey.example.com", "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4")
	r.setTXT("_dmarc.example.com", "v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com")
	// badtxt.example.com intentionally missing -> DNS lookup error

	r.setNS("delegated.example.com",
		&net.NS{Host: "ns1.delegated.net."},
		&net.NS{Host: "ns2.delegated.net."},
	)

	return domain, config, r
}
