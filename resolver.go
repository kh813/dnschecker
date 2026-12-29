package main

import (
	"context"
	"net"
	"time"

	"github.com/atotto/clipboard"
)

const defaultLookupTimeout = 10 * time.Second

// DNSResolver abstracts DNS lookup operations so production lookups can be
// swapped with deterministic mocks in tests.
type DNSResolver interface {
	LookupIP(ctx context.Context, host string) ([]net.IP, error)
	LookupCNAME(ctx context.Context, host string) (string, error)
	LookupMX(ctx context.Context, host string) ([]*net.MX, error)
	LookupTXT(ctx context.Context, host string) ([]string, error)
	LookupNS(ctx context.Context, host string) ([]*net.NS, error)
}

// NetResolver implements DNSResolver using Go's standard net.Resolver.
type NetResolver struct {
	Resolver *net.Resolver
	Timeout  time.Duration
}

// NewNetResolver returns a NetResolver using net.DefaultResolver and default timeout.
func NewNetResolver() *NetResolver {
	return &NetResolver{
		Resolver: net.DefaultResolver,
		Timeout:  defaultLookupTimeout,
	}
}

func (r *NetResolver) resolver() *net.Resolver {
	if r != nil && r.Resolver != nil {
		return r.Resolver
	}
	return net.DefaultResolver
}

func (r *NetResolver) withTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	timeout := defaultLookupTimeout
	if r != nil && r.Timeout > 0 {
		timeout = r.Timeout
	}
	if _, hasDeadline := ctx.Deadline(); hasDeadline {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, timeout)
}

func (r *NetResolver) LookupIP(ctx context.Context, host string) ([]net.IP, error) {
	c, cancel := r.withTimeout(ctx)
	defer cancel()
	return r.resolver().LookupIP(c, "ip", host)
}

func (r *NetResolver) LookupCNAME(ctx context.Context, host string) (string, error) {
	c, cancel := r.withTimeout(ctx)
	defer cancel()
	return r.resolver().LookupCNAME(c, host)
}

func (r *NetResolver) LookupMX(ctx context.Context, host string) ([]*net.MX, error) {
	c, cancel := r.withTimeout(ctx)
	defer cancel()
	return r.resolver().LookupMX(c, host)
}

func (r *NetResolver) LookupTXT(ctx context.Context, host string) ([]string, error) {
	c, cancel := r.withTimeout(ctx)
	defer cancel()
	return r.resolver().LookupTXT(c, host)
}

func (r *NetResolver) LookupNS(ctx context.Context, host string) ([]*net.NS, error) {
	c, cancel := r.withTimeout(ctx)
	defer cancel()
	return r.resolver().LookupNS(c, host)
}

// Clipboard abstracts OS clipboard access for testability.
type Clipboard interface {
	ReadAll() (string, error)
	WriteAll(text string) error
}

// SystemClipboard delegates clipboard calls to github.com/atotto/clipboard.
type SystemClipboard struct{}

func (SystemClipboard) ReadAll() (string, error) {
	return clipboard.ReadAll()
}

func (SystemClipboard) WriteAll(text string) error {
	return clipboard.WriteAll(text)
}
