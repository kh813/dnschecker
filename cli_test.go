package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParseCLIArgs(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want cliOptions
	}{
		{
			name: "no args",
			args: []string{"dnschecker"},
			want: cliOptions{},
		},
		{
			name: "parallel only",
			args: []string{"dnschecker", "-p"},
			want: cliOptions{parallel: true},
		},
		{
			name: "long parallel with domain and file",
			args: []string{"dnschecker", "--parallel", "example.com", "dns.conf"},
			want: cliOptions{parallel: true, args: []string{"example.com", "dns.conf"}},
		},
		{
			name: "parallel flag at end",
			args: []string{"dnschecker", "example.com", "dns.conf", "-p"},
			want: cliOptions{parallel: true, args: []string{"example.com", "dns.conf"}},
		},
		{
			name: "help flag",
			args: []string{"dnschecker", "--help"},
			want: cliOptions{showHelp: true},
		},
		{
			name: "version flag",
			args: []string{"dnschecker", "-v"},
			want: cliOptions{showVersion: true},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := parseCLIArgs(tc.args)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("parseCLIArgs(%v) = %+v, want %+v", tc.args, got, tc.want)
			}
		})
	}
}

func TestRunCLI_HelpAndArgErrors(t *testing.T) {
	checker := NewChecker(newMockDNSResolver())
	noopTUI := func(bool) error { return nil }

	t.Run("help flag", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := runCLI(context.Background(), []string{"dnschecker", "-h"}, &out, &errBuf, checker, noopTUI)
		if code != 0 {
			t.Errorf("exit code = %d, want 0", code)
		}
		if !strings.Contains(out.String(), "dnschecker for Value-domain") {
			t.Errorf("expected help text, got: %s", out.String())
		}
	})

	t.Run("version flag", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := runCLI(context.Background(), []string{"dnschecker", "--version"}, &out, &errBuf, checker, noopTUI)
		if code != 0 {
			t.Errorf("exit code = %d, want 0", code)
		}
		if !strings.Contains(out.String(), "dnschecker ") {
			t.Errorf("expected version output, got: %s", out.String())
		}
	})

	t.Run("single positional arg", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := runCLI(context.Background(), []string{"dnschecker", "example.com"}, &out, &errBuf, checker, noopTUI)
		if code != 1 {
			t.Errorf("exit code = %d, want 1", code)
		}
		if !strings.Contains(out.String(), "dnschecker for Value-domain") {
			t.Errorf("expected help text, got: %s", out.String())
		}
	})

	t.Run("too many args", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := runCLI(context.Background(), []string{"dnschecker", "a", "b", "c"}, &out, &errBuf, checker, noopTUI)
		if code != 1 {
			t.Errorf("exit code = %d, want 1", code)
		}
		if !strings.Contains(out.String(), "Too many arguments") {
			t.Errorf("expected Too many arguments, got: %s", out.String())
		}
	})

	t.Run("file not found", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		missing := filepath.Join(t.TempDir(), "missing.conf")
		code := runCLI(context.Background(), []string{"dnschecker", "example.com", missing}, &out, &errBuf, checker, noopTUI)
		if code != 1 {
			t.Errorf("exit code = %d, want 1", code)
		}
		if !strings.Contains(out.String(), "File not found") {
			t.Errorf("expected File not found, got: %s", out.String())
		}
	})
}

func TestRunCLI_InteractiveDispatch(t *testing.T) {
	checker := NewChecker(newMockDNSResolver())

	t.Run("launches TUI with parallel=false", func(t *testing.T) {
		var called bool
		var gotParallel bool
		var out, errBuf bytes.Buffer

		code := runCLI(context.Background(), []string{"dnschecker"}, &out, &errBuf, checker, func(p bool) error {
			called = true
			gotParallel = p
			return nil
		})
		if code != 0 || !called || gotParallel {
			t.Errorf("code=%d called=%v gotParallel=%v", code, called, gotParallel)
		}
	})

	t.Run("launches TUI with parallel=true", func(t *testing.T) {
		var gotParallel bool
		var out, errBuf bytes.Buffer

		code := runCLI(context.Background(), []string{"dnschecker", "-p"}, &out, &errBuf, checker, func(p bool) error {
			gotParallel = p
			return nil
		})
		if code != 0 || !gotParallel {
			t.Errorf("code=%d gotParallel=%v", code, gotParallel)
		}
	})

	t.Run("returns 1 on TUI error", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := runCLI(context.Background(), []string{"dnschecker"}, &out, &errBuf, checker, func(bool) error {
			return errors.New("tty error")
		})
		if code != 1 || !strings.Contains(errBuf.String(), "tty error") {
			t.Errorf("code=%d stderr=%q", code, errBuf.String())
		}
	})
}

func TestRunCLI_EndToEndDNSCheck(t *testing.T) {
	t.Run("all records OK returns exit code 0", func(t *testing.T) {
		r := newMockDNSResolver()
		r.setA("example.com", "203.0.113.10")
		r.setCNAME("www.example.com", "example.com.")

		confPath := filepath.Join(t.TempDir(), "ok.conf")
		if err := os.WriteFile(confPath, []byte("a @ 203.0.113.10\ncname www example.com.\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		for _, flag := range []string{"", "-p"} {
			var out, errBuf bytes.Buffer
			args := []string{"dnschecker", "example.com", confPath}
			if flag != "" {
				args = []string{"dnschecker", flag, "example.com", confPath}
			}
			code := runCLI(context.Background(), args, &out, &errBuf, NewChecker(r), func(bool) error {
				t.Fatal("should not launch TUI")
				return nil
			})
			if code != 0 {
				t.Errorf("flag=%q: exit code=%d, want 0\nout=%s", flag, code, out.String())
			}
			if !strings.Contains(out.String(), "OK       : 2") {
				t.Errorf("flag=%q: expected OK: 2 in output:\n%s", flag, out.String())
			}
		}
	})

	t.Run("zone with errors returns exit code 1", func(t *testing.T) {
		domain, config, r := realisticZoneFixture()
		confPath := filepath.Join(t.TempDir(), "zone.conf")
		if err := os.WriteFile(confPath, []byte(config), 0o600); err != nil {
			t.Fatal(err)
		}

		var out, errBuf bytes.Buffer
		code := runCLI(context.Background(), []string{"dnschecker", "-p", domain, confPath}, &out, &errBuf, NewChecker(r), func(bool) error {
			t.Fatal("should not launch TUI")
			return nil
		})
		if code != 1 {
			t.Errorf("exit code = %d, want 1", code)
		}
		for _, want := range []string{"OK       : 12", "Error    : 3", "Untested : 5"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("output missing %q:\n%s", want, out.String())
			}
		}
	})
}
