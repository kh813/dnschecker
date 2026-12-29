package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	dnsTypeA     uint16 = 1
	dnsTypeNS    uint16 = 2
	dnsTypeCNAME uint16 = 5
	dnsTypeMX    uint16 = 15
	dnsTypeTXT   uint16 = 16
	dnsTypeAAAA  uint16 = 28
)

// fakeUDPZone holds DNS records served by fakeUDPDNSServer.
type fakeUDPZone struct {
	mu     sync.RWMutex
	a      map[string][]net.IP
	cname  map[string]string
	mx     map[string][]net.MX
	txt    map[string][]string
	ns     map[string][]string
	exists map[string]bool
}

func newFakeUDPZone() *fakeUDPZone {
	return &fakeUDPZone{
		a:      make(map[string][]net.IP),
		cname:  make(map[string]string),
		mx:     make(map[string][]net.MX),
		txt:    make(map[string][]string),
		ns:     make(map[string][]string),
		exists: make(map[string]bool),
	}
}

func normFQDN(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

func (z *fakeUDPZone) setA(host string, ips ...string) {
	z.mu.Lock()
	defer z.mu.Unlock()
	k := normFQDN(host)
	var out []net.IP
	for _, s := range ips {
		if ip := net.ParseIP(s).To4(); ip != nil {
			out = append(out, ip)
		}
	}
	z.a[k] = out
	z.exists[k] = true
}

func (z *fakeUDPZone) setCNAME(host, target string) {
	z.mu.Lock()
	defer z.mu.Unlock()
	k := normFQDN(host)
	z.cname[k] = normFQDN(target)
	z.exists[k] = true
}

func (z *fakeUDPZone) setMX(host string, records ...net.MX) {
	z.mu.Lock()
	defer z.mu.Unlock()
	k := normFQDN(host)
	z.mx[k] = records
	z.exists[k] = true
}

func (z *fakeUDPZone) setTXT(host string, values ...string) {
	z.mu.Lock()
	defer z.mu.Unlock()
	k := normFQDN(host)
	z.txt[k] = values
	z.exists[k] = true
}

func (z *fakeUDPZone) setNS(host string, nameservers ...string) {
	z.mu.Lock()
	defer z.mu.Unlock()
	k := normFQDN(host)
	z.ns[k] = nameservers
	z.exists[k] = true
}

// startFakeUDPDNSServer starts an RFC 1035 UDP DNS server on 127.0.0.1:<ephemeral>
// and returns a NetResolver wired to query it via Go's real net.Resolver.
func startFakeUDPDNSServer(t *testing.T, zone *fakeUDPZone) *NetResolver {
	t.Helper()

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen on UDP: %v", err)
	}
	addr := pc.LocalAddr().String()

	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, peer, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			resp := buildDNSResponse(buf[:n], zone)
			if resp != nil {
				_, _ = pc.WriteTo(resp, peer)
			}
		}
	}()

	t.Cleanup(func() {
		_ = pc.Close()
		<-done
	})

	stdResolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "udp", addr)
		},
	}

	return &NetResolver{
		Resolver: stdResolver,
		Timeout:  3 * time.Second,
	}
}

func encodeDNSName(name string) []byte {
	trimmed := strings.TrimSuffix(name, ".")
	if trimmed == "" {
		return []byte{0}
	}
	var out []byte
	for _, label := range strings.Split(trimmed, ".") {
		out = append(out, byte(len(label)))
		out = append(out, []byte(label)...)
	}
	out = append(out, 0)
	return out
}

func encodeTXTRData(value string) []byte {
	// RFC 1035 limits each TXT character-string chunk to 255 bytes;
	// Go's net.Resolver reassembles multiple chunks into one string.
	if len(value) == 0 {
		return []byte{0}
	}
	var out []byte
	for len(value) > 0 {
		chunkLen := len(value)
		if chunkLen > 255 {
			chunkLen = 255
		}
		out = append(out, byte(chunkLen))
		out = append(out, []byte(value[:chunkLen])...)
		value = value[chunkLen:]
	}
	return out
}

func parseDNSQuestion(pkt []byte) (qname string, qtype uint16, questionEnd int, ok bool) {
	if len(pkt) < 12 {
		return "", 0, 0, false
	}
	pos := 12
	var labels []string
	for {
		if pos >= len(pkt) {
			return "", 0, 0, false
		}
		l := int(pkt[pos])
		pos++
		if l == 0 {
			break
		}
		if pos+l > len(pkt) {
			return "", 0, 0, false
		}
		labels = append(labels, string(pkt[pos:pos+l]))
		pos += l
	}
	if pos+4 > len(pkt) {
		return "", 0, 0, false
	}
	qtype = binary.BigEndian.Uint16(pkt[pos : pos+2])
	return strings.ToLower(strings.Join(labels, ".")), qtype, pos + 4, true
}

func buildDNSResponse(req []byte, zone *fakeUDPZone) []byte {
	qname, qtype, qEnd, ok := parseDNSQuestion(req)
	if !ok {
		return nil
	}

	type rr struct {
		rrType uint16
		rdata  []byte
	}

	zone.mu.RLock()
	exists := zone.exists[qname]
	var answers []rr
	if exists {
		switch qtype {
		case dnsTypeA:
			for _, ip := range zone.a[qname] {
				answers = append(answers, rr{rrType: dnsTypeA, rdata: ip})
			}
		case dnsTypeCNAME:
			if target, found := zone.cname[qname]; found {
				answers = append(answers, rr{rrType: dnsTypeCNAME, rdata: encodeDNSName(target)})
			}
		case dnsTypeMX:
			for _, mx := range zone.mx[qname] {
				var rdata []byte
				rdata = binary.BigEndian.AppendUint16(rdata, mx.Pref)
				rdata = append(rdata, encodeDNSName(mx.Host)...)
				answers = append(answers, rr{rrType: dnsTypeMX, rdata: rdata})
			}
		case dnsTypeTXT:
			for _, txt := range zone.txt[qname] {
				answers = append(answers, rr{rrType: dnsTypeTXT, rdata: encodeTXTRData(txt)})
			}
		case dnsTypeNS:
			for _, ns := range zone.ns[qname] {
				answers = append(answers, rr{rrType: dnsTypeNS, rdata: encodeDNSName(ns)})
			}
		case dnsTypeAAAA:
			// Return NOERROR + 0 answers (NODATA) when host exists without AAAA.
		}
	}
	zone.mu.RUnlock()

	reqFlags := binary.BigEndian.Uint16(req[2:4])
	rcode := uint16(0) // NOERROR
	if !exists {
		rcode = 3 // NXDOMAIN
	}
	respFlags := uint16(0x8480) | (reqFlags & 0x0100) | rcode // QR=1, AA=1, RA=1

	var resp []byte
	resp = append(resp, req[0], req[1]) // ID
	resp = binary.BigEndian.AppendUint16(resp, respFlags)
	resp = binary.BigEndian.AppendUint16(resp, 1)                    // QDCOUNT
	resp = binary.BigEndian.AppendUint16(resp, uint16(len(answers))) // ANCOUNT
	resp = binary.BigEndian.AppendUint16(resp, 0)                    // NSCOUNT
	resp = binary.BigEndian.AppendUint16(resp, 0)                    // ARCOUNT

	// Question section copied verbatim from request.
	resp = append(resp, req[12:qEnd]...)

	// Answer section using compression pointer 0xC00C to QNAME.
	for _, ans := range answers {
		resp = append(resp, 0xC0, 0x0C)
		resp = binary.BigEndian.AppendUint16(resp, ans.rrType)
		resp = binary.BigEndian.AppendUint16(resp, 1)  // Class IN
		resp = binary.BigEndian.AppendUint32(resp, 60) // TTL
		resp = binary.BigEndian.AppendUint16(resp, uint16(len(ans.rdata)))
		resp = append(resp, ans.rdata...)
	}

	return resp
}

func TestIntegration_RealNetResolver_ValidAndMutatedRecords(t *testing.T) {
	longDKIM := "v=DKIM1; k=rsa; p=" + strings.Repeat("ABCDEFGH01234567", 20) // > 320 bytes (multi-chunk TXT)

	zone := newFakeUDPZone()
	zone.setA("example.test", "203.0.113.10", "203.0.113.11")
	zone.setA("www.example.test", "203.0.113.10")
	zone.setA("www.shop.example.test", "203.0.113.20")
	zone.setCNAME("blog.example.test", "blog.provider.test")
	zone.setMX("example.test",
		net.MX{Host: "mail1.example.test", Pref: 10},
		net.MX{Host: "mail2.example.test", Pref: 20},
	)
	zone.setMX("sub.example.test", net.MX{Host: "mx.sub.example.test", Pref: 10})
	zone.setTXT("example.test",
		"v=spf1 include:_spf.example.test ip4:203.0.113.0/24 ~all",
		"site-verify=token-xyz",
	)
	zone.setTXT("s1._domainkey.example.test", longDKIM)
	zone.setTXT("_dmarc.example.test", "v=DMARC1; p=reject; rua=mailto:dmarc@example.test")
	zone.setNS("delegated.example.test", "ns1.delegated.test", "ns2.delegated.test")

	resolver := startFakeUDPDNSServer(t, zone)
	checker := NewChecker(resolver)

	t.Run("all valid records pass through real net.Resolver", func(t *testing.T) {
		validConfig := strings.Join([]string{
			"# Valid Value-domain zone config",
			"a @ 203.0.113.10",
			"a @ 203.0.113.11",
			"a www 203.0.113.10",
			"a www.shop 203.0.113.20",
			"cname blog blog.provider.test.",
			"mx mail1.example.test. 10",
			"mx @ mail2.example.test.",
			"mx mx.sub.example.test. 10 sub",
			"txt @ v=spf1 include:_spf.example.test ip4:203.0.113.0/24 ~all",
			"txt @ site-verify=token-xyz",
			"txt s1._domainkey " + longDKIM,
			"txt _dmarc v=DMARC1; p=reject; rua=mailto:dmarc@example.test",
			"ns delegated ns1.delegated.test.",
		}, "\n")

		for _, parallel := range []bool{false, true} {
			summary := checker.CheckContent(context.Background(), "example.test", validConfig, parallel, nil)
			if summary.OK != 13 || summary.Error != 0 || summary.Untested != 0 {
				t.Errorf("parallel=%v: got (OK:%d, Err:%d, Untested:%d), want (13, 0, 0)",
					parallel, summary.OK, summary.Error, summary.Untested)
				for _, r := range summary.Results {
					if r.Status != StatusOK {
						t.Errorf("  failed record: %s -> %s (%s)", r.ConfigLine, r.Status, r.Message)
					}
				}
			}
		}
	})

	t.Run("intentionally mutated records reliably fail with Error", func(t *testing.T) {
		// Every single line below intentionally alters one piece of data from the real zone
		// (wrong IP, wrong CNAME, wrong MX, altered SPF/DKIM/DMARC, wrong NS, NXDOMAIN host).
		mutatedCases := []struct {
			name string
			line string
		}{
			{name: "A wrong last octet", line: "a @ 203.0.113.99"},
			{name: "A www.sub wrong IP", line: "a www.shop 203.0.113.21"},
			{name: "A nonexistent host (NXDOMAIN)", line: "a ghost 203.0.113.10"},
			{name: "CNAME wrong target", line: "cname blog wrong.provider.test."},
			{name: "CNAME nonexistent host (NXDOMAIN)", line: "cname ghost blog.provider.test."},
			{name: "MX 3-field wrong server", line: "mx mail3.example.test. 10"},
			{name: "MX 4-field wrong subdomain server", line: "mx wrong.sub.example.test. 10 sub"},
			{name: "TXT SPF mutated (~all -> -all)", line: "txt @ v=spf1 include:_spf.example.test ip4:203.0.113.0/24 -all"},
			{name: "TXT long DKIM mutated 1 char", line: "txt s1._domainkey " + longDKIM + "X"},
			{name: "TXT DMARC mutated policy", line: "txt _dmarc v=DMARC1; p=none; rua=mailto:dmarc@example.test"},
			{name: "NS wrong nameserver", line: "ns delegated ns9.delegated.test."},
			{name: "NS nonexistent subdomain (NXDOMAIN)", line: "ns ghost ns1.delegated.test."},
		}

		for _, tc := range mutatedCases {
			t.Run(tc.name, func(t *testing.T) {
				res := checker.CheckLine(context.Background(), tc.line, 1, "example.test")
				if res.Status != StatusError {
					t.Errorf("mutated record %q unexpectedly returned %v (matched=%q, actual=%v)",
						tc.line, res.Status, res.Matched, res.Actual)
				}
			})
		}
	})
}

func TestIntegration_RealNetResolver_CLIAndTUIPropagation(t *testing.T) {
	zone := newFakeUDPZone()
	zone.setA("example.test", "203.0.113.10")
	zone.setA("app.example.test", "203.0.113.50") // old IP before migration

	resolver := startFakeUDPDNSServer(t, zone)
	checker := NewChecker(resolver)

	config := "a @ 203.0.113.10\na app 203.0.113.99\n"
	confPath := filepath.Join(t.TempDir(), "migration.conf")
	if err := os.WriteFile(confPath, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}

	// CLI mode before migration -> exit code 1 (detects mismatch on app.example.test).
	var out, errBuf bytes.Buffer
	code := runCLI(context.Background(), []string{"dnschecker", "-p", "example.test", confPath}, &out, &errBuf, checker, func(bool) error {
		t.Fatal("should not run TUI")
		return nil
	})
	if code != 1 {
		t.Fatalf("before migration CLI exit code = %d, want 1\nout=%s", code, out.String())
	}

	// TUI mode: run check (1 OK, 1 Error), then update real fake UDP zone, then press 'r' to re-run -> 2 OK!
	m := NewTUIModel(checker, NewHistoryStore(filepath.Join(t.TempDir(), "hist.txt"), 8), &mockClipboard{}, true)
	m.domain = "example.test"
	_, cmd := m.startCheck(config)
	drainCheckCmds(t, m, cmd)
	if m.summary.OK != 1 || m.summary.Error != 1 {
		t.Fatalf("before propagation TUI summary = (OK:%d, Err:%d), want (1, 1)", m.summary.OK, m.summary.Error)
	}

	// Simulate real DNS record update on the UDP server.
	zone.setA("app.example.test", "203.0.113.99")

	rerunCmd := sendKey(m, "r")
	drainCheckCmds(t, m, rerunCmd)
	if m.summary.OK != 2 || m.summary.Error != 0 {
		t.Fatalf("after propagation TUI summary = (OK:%d, Err:%d), want (2, 0)", m.summary.OK, m.summary.Error)
	}

	// CLI mode after migration -> exit code 0.
	out.Reset()
	code = runCLI(context.Background(), []string{"dnschecker", "example.test", confPath}, &out, &errBuf, checker, func(bool) error {
		t.Fatal("should not run TUI")
		return nil
	})
	if code != 0 {
		t.Fatalf("after migration CLI exit code = %d, want 0\nout=%s", code, out.String())
	}
}
