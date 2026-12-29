package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestHistoryStore_LoadEmpty(t *testing.T) {
	store := NewHistoryStore(filepath.Join(t.TempDir(), "missing.txt"), 8)
	if got := store.Load(); len(got) != 0 {
		t.Errorf("expected empty history for missing file, got %v", got)
	}
	if got := store.LoadRecentFirst(); len(got) != 0 {
		t.Errorf("expected empty recent history for missing file, got %v", got)
	}
}

func TestHistoryStore_UpdateDeduplicateAndOrder(t *testing.T) {
	path := filepath.Join(t.TempDir(), "domain_history.txt")
	store := NewHistoryStore(path, 8)

	for _, d := range []string{"a.com", "b.com", "c.com", "a.com"} {
		if err := store.Update(d); err != nil {
			t.Fatalf("Update(%q) failed: %v", d, err)
		}
	}

	wantChrono := []string{"b.com", "c.com", "a.com"}
	if got := store.Load(); !reflect.DeepEqual(got, wantChrono) {
		t.Errorf("Load() = %v, want %v", got, wantChrono)
	}

	wantRecent := []string{"a.com", "c.com", "b.com"}
	if got := store.LoadRecentFirst(); !reflect.DeepEqual(got, wantRecent) {
		t.Errorf("LoadRecentFirst() = %v, want %v", got, wantRecent)
	}
}

func TestHistoryStore_MaxEntriesCap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "domain_history.txt")
	store := NewHistoryStore(path, 3)

	for _, d := range []string{"d1.com", "d2.com", "d3.com", "d4.com", "d5.com"} {
		if err := store.Update(d); err != nil {
			t.Fatalf("Update(%q) failed: %v", d, err)
		}
	}

	want := []string{"d3.com", "d4.com", "d5.com"}
	if got := store.Load(); !reflect.DeepEqual(got, want) {
		t.Errorf("Load() = %v, want %v", got, want)
	}
}

func TestHistoryStore_RemoveAndWhitespace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "domain_history.txt")
	raw := "\n  first.com  \n\nsecond.com\n  third.com\n"
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}

	store := NewHistoryStore(path, 8)
	if err := store.Update("   "); err != nil {
		t.Fatalf("Update empty should be no-op, got: %v", err)
	}
	if err := store.Remove("second.com"); err != nil {
		t.Fatalf("Remove failed: %v", err)
	}

	want := []string{"first.com", "third.com"}
	if got := store.Load(); !reflect.DeepEqual(got, want) {
		t.Errorf("Load() = %v, want %v", got, want)
	}
}

func TestHistoryStore_SaveErrorOnUnwritablePath(t *testing.T) {
	badPath := filepath.Join(t.TempDir(), "no-such-dir", "history.txt")
	store := NewHistoryStore(badPath, 8)
	if err := store.Save([]string{"example.com"}); err == nil {
		t.Error("expected Save to return error on missing parent directory")
	}
}
