package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
)

// Helper to send a key string into TUIModel.
func sendKey(m *TUIModel, key string) tea.Cmd {
	var msg tea.KeyMsg
	switch key {
	case "enter":
		msg = tea.KeyMsg{Type: tea.KeyEnter}
	case "esc":
		msg = tea.KeyMsg{Type: tea.KeyEsc}
	case "tab":
		msg = tea.KeyMsg{Type: tea.KeyTab}
	case "shift+tab":
		msg = tea.KeyMsg{Type: tea.KeyShiftTab}
	case "up":
		msg = tea.KeyMsg{Type: tea.KeyUp}
	case "down":
		msg = tea.KeyMsg{Type: tea.KeyDown}
	case "left":
		msg = tea.KeyMsg{Type: tea.KeyLeft}
	case "right":
		msg = tea.KeyMsg{Type: tea.KeyRight}
	case "pgup":
		msg = tea.KeyMsg{Type: tea.KeyPgUp}
	case "pgdown":
		msg = tea.KeyMsg{Type: tea.KeyPgDown}
	case "backspace":
		msg = tea.KeyMsg{Type: tea.KeyBackspace}
	case "ctrl+c":
		msg = tea.KeyMsg{Type: tea.KeyCtrlC}
	case "ctrl+d":
		msg = tea.KeyMsg{Type: tea.KeyCtrlD}
	case "ctrl+s":
		msg = tea.KeyMsg{Type: tea.KeyCtrlS}
	case "ctrl+p":
		msg = tea.KeyMsg{Type: tea.KeyCtrlP}
	default:
		msg = tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(key)}
	}
	_, cmd := m.Update(msg)
	return cmd
}

func typeText(m *TUIModel, s string) {
	for _, r := range s {
		m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
}

// drainCheckCmds executes streaming checkEventMsg commands until stateChecking transitions to stateResults.
func drainCheckCmds(t *testing.T, m *TUIModel, cmd tea.Cmd) {
	t.Helper()
	queue := []tea.Cmd{cmd}
	deadline := time.Now().Add(5 * time.Second)

	for len(queue) > 0 && m.state == stateChecking {
		if time.Now().After(deadline) {
			t.Fatalf("timed out draining check commands (completed %d/%d)", m.completed, m.totalLines)
		}
		cur := queue[0]
		queue = queue[1:]
		if cur == nil {
			continue
		}
		msg := cur()
		if msg == nil {
			continue
		}
		if batch, ok := msg.(tea.BatchMsg); ok {
			queue = append(queue, batch...)
			continue
		}
		// Only feed checkEventMsg (skip spinner ticks during fast test draining)
		if _, ok := msg.(checkEventMsg); ok {
			_, next := m.Update(msg)
			if next != nil {
				queue = append(queue, next)
			}
		}
	}
}

func newTestTUI(t *testing.T, r *mockDNSResolver, clip *mockClipboard, parallel bool) *TUIModel {
	t.Helper()
	history := NewHistoryStore(filepath.Join(t.TempDir(), "history.txt"), 8)
	m := NewTUIModel(NewChecker(r), history, clip, parallel)
	m.clipPollInterval = 1 * time.Millisecond
	return m
}

func TestTUI_DomainSelectionAndHistory(t *testing.T) {
	r := newMockDNSResolver()
	m := newTestTUI(t, r, &mockClipboard{}, false)
	_ = m.history.Update("older.com")
	_ = m.history.Update("newer.com")
	m.recentDomains = m.history.LoadRecentFirst()

	// Empty domain shows validation error.
	sendKey(m, "enter")
	if m.state != stateDomain || m.errMsg == "" {
		t.Fatalf("expected error on empty domain, state=%v err=%q", m.state, m.errMsg)
	}

	// Toggle parallel mode with Ctrl+P.
	sendKey(m, "ctrl+p")
	if !m.parallel {
		t.Error("expected parallel=true after Ctrl+P")
	}

	// Navigate down to history item 0 ("newer.com") and delete it with 'd'.
	sendKey(m, "down")
	if m.historyCursor != 0 {
		t.Fatalf("expected historyCursor=0, got %d", m.historyCursor)
	}
	sendKey(m, "d")
	if len(m.recentDomains) != 1 || m.recentDomains[0] != "older.com" {
		t.Fatalf("expected older.com remaining after delete, got %v", m.recentDomains)
	}

	// Press Enter on remaining history item ("older.com") -> stateInputMethod.
	sendKey(m, "enter")
	if m.state != stateInputMethod || m.domain != "older.com" {
		t.Fatalf("expected stateInputMethod with older.com, got state=%v domain=%q", m.state, m.domain)
	}

	// Esc goes back to stateDomain.
	sendKey(m, "esc")
	if m.state != stateDomain {
		t.Fatalf("expected stateDomain after Esc, got %v", m.state)
	}

	// Selecting by number shortcut ("1") in text input.
	m.domainInput.SetValue("1")
	sendKey(m, "enter")
	if m.state != stateInputMethod || m.domain != "older.com" {
		t.Fatalf("expected number shortcut to pick older.com, got state=%v domain=%q", m.state, m.domain)
	}
}

func TestTUI_DirectInputToResultsAndPropagationRerun(t *testing.T) {
	r := newMockDNSResolver()
	r.setA("example.com", "203.0.113.10")
	r.setA("api.example.com", "203.0.113.50") // initially old IP -> Error
	r.setCNAME("www.example.com", "example.com.")

	clip := &mockClipboard{}
	m := newTestTUI(t, r, clip, true)

	// Step 1: Enter domain.
	typeText(m, "example.com")
	sendKey(m, "enter")
	if m.state != stateInputMethod || m.domain != "example.com" {
		t.Fatalf("unexpected state after domain entry: state=%v domain=%q", m.state, m.domain)
	}

	// Step 2: Choose Direct Input (option 1).
	sendKey(m, "1")
	if m.state != stateDirectInput {
		t.Fatalf("expected stateDirectInput, got %v", m.state)
	}

	// Empty submission rejected.
	sendKey(m, "ctrl+d")
	if m.state != stateDirectInput || m.errMsg == "" {
		t.Fatalf("expected validation error on empty direct input")
	}

	// Paste DNS config and submit with Ctrl+D.
	m.configArea.SetValue("a @ 203.0.113.10\na api 203.0.113.99\ncname www example.com.\na * 203.0.113.10")
	cmd := sendKey(m, "ctrl+d")
	if m.state != stateChecking {
		t.Fatalf("expected stateChecking, got %v", m.state)
	}
	drainCheckCmds(t, m, cmd)

	if m.state != stateResults {
		t.Fatalf("expected stateResults, got %v", m.state)
	}
	if m.summary.OK != 2 || m.summary.Error != 1 || m.summary.Untested != 1 {
		t.Fatalf("unexpected summary: OK=%d Err=%d Untested=%d", m.summary.OK, m.summary.Error, m.summary.Untested)
	}

	// Filter to Error tab ('2') and check detail view shows expected & actual IPs.
	sendKey(m, "2")
	if m.filter != filterError {
		t.Fatalf("expected filterError, got %v", m.filter)
	}
	view := m.View()
	if !strings.Contains(view, "203.0.113.99") || !strings.Contains(view, "203.0.113.50") {
		t.Errorf("expected Error detail view to contain expected & actual IP, got:\n%s", view)
	}

	// Copy report with 'c'.
	sendKey(m, "c")
	copied, _ := clip.ReadAll()
	if !strings.Contains(copied, "# dnschecker report: example.com") || !strings.Contains(copied, "Error=1") {
		t.Errorf("unexpected clipboard report:\n%s", copied)
	}

	// Simulate DNS propagation: api.example.com updates to 203.0.113.99!
	r.setA("api.example.com", "203.0.113.99")

	// Press 'r' to re-run the same config!
	rerunCmd := sendKey(m, "r")
	if m.state != stateChecking {
		t.Fatalf("expected stateChecking on rerun, got %v", m.state)
	}
	drainCheckCmds(t, m, rerunCmd)

	if m.state != stateResults {
		t.Fatalf("expected stateResults after rerun, got %v", m.state)
	}
	if m.summary.OK != 3 || m.summary.Error != 0 || m.summary.Untested != 1 {
		t.Fatalf("after DNS propagation expected (3,0,1), got (%d,%d,%d)",
			m.summary.OK, m.summary.Error, m.summary.Untested)
	}

	// Press 'e' to edit config -> returns to stateDirectInput with existing config.
	sendKey(m, "e")
	if m.state != stateDirectInput || !strings.Contains(m.configArea.Value(), "a api 203.0.113.99") {
		t.Fatalf("expected stateDirectInput prefilled, got state=%v val=%q", m.state, m.configArea.Value())
	}
}

func TestTUI_ClipboardWatchFlow(t *testing.T) {
	r := newMockDNSResolver()
	r.setA("example.com", "203.0.113.10")

	t.Run("auto-detects clipboard change", func(t *testing.T) {
		clip := &mockClipboard{content: "old clipboard text"}
		m := newTestTUI(t, r, clip, false)
		m.domain = "example.com"
		m.state = stateInputMethod

		// Select option 2 (Clipboard Watch).
		sendKey(m, "2")
		if m.state != stateClipboardWatch {
			t.Fatalf("expected stateClipboardWatch, got %v", m.state)
		}

		// First clipboard read sets baseline.
		m.Update(clipboardReadMsg{content: "old clipboard text"})
		if m.state != stateClipboardWatch || !m.clipInitialized {
			t.Fatalf("expected baseline initialization while staying in clipboard watch")
		}

		// User copies DNS config to clipboard; next poll detects change and starts check.
		clip.setContent("a @ 203.0.113.10")
		_, nextCmd := m.Update(clipboardReadMsg{content: "a @ 203.0.113.10"})
		if m.state != stateChecking {
			t.Fatalf("expected auto-transition to stateChecking on clipboard change, got %v", m.state)
		}
		drainCheckCmds(t, m, nextCmd)
		if m.state != stateResults || m.summary.OK != 1 {
			t.Fatalf("expected OK=1 in results, got state=%v OK=%d", m.state, m.summary.OK)
		}
	})

	t.Run("enter immediately checks pre-copied clipboard", func(t *testing.T) {
		clip := &mockClipboard{content: "a @ 203.0.113.10"}
		m := newTestTUI(t, r, clip, false)
		m.domain = "example.com"
		m.state = stateClipboardWatch
		m.Update(clipboardReadMsg{content: "a @ 203.0.113.10"})

		cmd := sendKey(m, "enter")
		if m.state != stateChecking {
			t.Fatalf("expected stateChecking on Enter with existing clipboard, got %v", m.state)
		}
		drainCheckCmds(t, m, cmd)
		if m.summary.OK != 1 {
			t.Fatalf("expected OK=1, got %d", m.summary.OK)
		}
	})

	t.Run("clear clipboard and handle read error", func(t *testing.T) {
		clip := &mockClipboard{content: "something"}
		m := newTestTUI(t, r, clip, false)
		m.domain = "example.com"
		m.state = stateClipboardWatch

		sendKey(m, "c")
		if clip.content != "" || m.toastMsg == "" {
			t.Errorf("expected clipboard cleared with toast, content=%q toast=%q", clip.content, m.toastMsg)
		}

		m.Update(clipboardReadMsg{err: errSimulatedClipboard})
		if m.clipErr == "" {
			t.Error("expected clipErr to be populated on clipboard read error")
		}

		// Esc goes back to input method.
		sendKey(m, "esc")
		if m.state != stateInputMethod {
			t.Errorf("expected stateInputMethod after Esc, got %v", m.state)
		}
	})
}

func TestTUI_FileInputFlow(t *testing.T) {
	domain, config, r := realisticZoneFixture()
	m := newTestTUI(t, r, &mockClipboard{}, true)
	m.domain = domain
	m.state = stateInputMethod

	// Choose option 3 (File input).
	sendKey(m, "3")
	if m.state != stateFileInput {
		t.Fatalf("expected stateFileInput, got %v", m.state)
	}

	// Non-existent path shows error.
	m.fileInput.SetValue(filepath.Join(t.TempDir(), "does-not-exist.conf"))
	sendKey(m, "enter")
	if m.state != stateFileInput || m.errMsg == "" {
		t.Fatalf("expected error for missing file")
	}

	// Valid config file starts check and reaches results.
	confPath := filepath.Join(t.TempDir(), "dns.conf")
	if err := os.WriteFile(confPath, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	m.fileInput.SetValue(confPath)
	cmd := sendKey(m, "enter")
	if m.state != stateChecking {
		t.Fatalf("expected stateChecking, got %v", m.state)
	}
	drainCheckCmds(t, m, cmd)

	if m.state != stateResults || m.summary.OK != 12 || m.summary.Error != 3 || m.summary.Untested != 5 {
		t.Fatalf("unexpected results: state=%v summary=(%d,%d,%d)", m.state, m.summary.OK, m.summary.Error, m.summary.Untested)
	}
}

func TestTUI_ResultsNavigationFiltersAndResize(t *testing.T) {
	domain, config, r := realisticZoneFixture()
	m := newTestTUI(t, r, &mockClipboard{}, true)
	m.domain = domain
	m.summary = m.checker.CheckContent(t.Context(), domain, config, true, nil)
	m.configContent = config
	m.state = stateResults

	// Test window resize at multiple sizes without panic.
	for _, size := range [][2]int{{50, 18}, {90, 28}, {160, 50}} {
		m.Update(tea.WindowSizeMsg{Width: size[0], Height: size[1]})
		if view := m.View(); view == "" {
			t.Errorf("empty view for size %v", size)
		}
	}

	// Cursor movement & pagination.
	sendKey(m, "j")
	if m.resultCursor != 1 {
		t.Errorf("expected cursor=1 after j, got %d", m.resultCursor)
	}
	sendKey(m, "G")
	if m.resultCursor != len(m.summary.Results)-1 {
		t.Errorf("expected cursor at end after G, got %d", m.resultCursor)
	}
	sendKey(m, "g")
	if m.resultCursor != 0 {
		t.Errorf("expected cursor=0 after g, got %d", m.resultCursor)
	}
	sendKey(m, "pgdown")
	if m.resultCursor == 0 {
		t.Error("expected pgdown to advance cursor")
	}
	sendKey(m, "pgup")
	if m.resultCursor != 0 {
		t.Errorf("expected pgup to return to 0, got %d", m.resultCursor)
	}

	// Filter cycling via Tab and Shift+Tab.
	sendKey(m, "tab")
	if m.filter != filterError || len(m.filteredResults()) != 3 {
		t.Errorf("filterError expected 3 items, got filter=%v len=%d", m.filter, len(m.filteredResults()))
	}
	sendKey(m, "tab")
	if m.filter != filterOK || len(m.filteredResults()) != 12 {
		t.Errorf("filterOK expected 12 items, got filter=%v len=%d", m.filter, len(m.filteredResults()))
	}
	sendKey(m, "tab")
	if m.filter != filterUntested || len(m.filteredResults()) != 5 {
		t.Errorf("filterUntested expected 5 items, got filter=%v len=%d", m.filter, len(m.filteredResults()))
	}
	sendKey(m, "shift+tab")
	if m.filter != filterOK {
		t.Errorf("expected filterOK after shift+tab, got %v", m.filter)
	}

	// Toggle parallel mode with 'p'.
	before := m.parallel
	sendKey(m, "p")
	if m.parallel == before {
		t.Error("expected 'p' to toggle parallel mode")
	}

	// Start new check with 'n' -> stateDomain.
	sendKey(m, "n")
	if m.state != stateDomain {
		t.Errorf("expected stateDomain after 'n', got %v", m.state)
	}

	// Quit with Ctrl+C returns tea.Quit.
	quitCmd := sendKey(m, "ctrl+c")
	if quitCmd == nil {
		t.Fatal("expected quit command on Ctrl+C")
	}
	if _, ok := quitCmd().(tea.QuitMsg); !ok {
		t.Errorf("expected tea.QuitMsg on Ctrl+C")
	}
}

func TestTUI_RenderAllStatesSmoke(t *testing.T) {
	r := newMockDNSResolver()
	m := newTestTUI(t, r, &mockClipboard{content: "a @ 203.0.113.10"}, false)
	m.domain = "example.com"
	m.goos = "darwin"
	m.recentDomains = []string{"example.com", "test.jp"}

	states := []tuiState{
		stateDomain,
		stateInputMethod,
		stateDirectInput,
		stateClipboardWatch,
		stateFileInput,
		stateChecking,
		stateResults,
	}

	for _, st := range states {
		m.state = st
		view := m.View()
		if strings.TrimSpace(view) == "" {
			t.Errorf("state %v rendered empty view", st)
		}
		if st == stateInputMethod && !strings.Contains(view, "1024") {
			t.Errorf("expected macOS 1024-char hint on darwin in stateInputMethod")
		}
	}
}

func TestTUI_CancelInFlightCheckAndEdgeCases(t *testing.T) {
	t.Run("cancel in-flight check with Esc", func(t *testing.T) {
		r := newMockDNSResolver()
		r.delay = 25 * time.Millisecond
		var lines []string
		for i := 0; i < 10; i++ {
			host := "h" + string(rune('a'+i))
			r.setA(host+".example.com", "203.0.113.1")
			lines = append(lines, "a "+host+" 203.0.113.1")
		}
		m := newTestTUI(t, r, &mockClipboard{}, false)
		m.domain = "example.com"

		_, cmd := m.startCheck(strings.Join(lines, "\n"))
		if m.state != stateChecking {
			t.Fatalf("expected stateChecking, got %v", m.state)
		}

		// Render checking view while active.
		if !strings.Contains(m.View(), "DNSレコードをチェック中") {
			t.Error("expected checking view header")
		}

		// Cancel mid-flight with Esc, then drain remaining events to transition to results.
		sendKey(m, "esc")
		drainCheckCmds(t, m, cmd)

		if m.state != stateResults {
			t.Fatalf("expected transition to stateResults after cancel, got %v", m.state)
		}
		if !m.summary.Canceled {
			t.Error("expected summary.Canceled=true")
		}
		if !strings.Contains(m.View(), "[中断済み]") {
			t.Error("expected [中断済み] badge in results view")
		}
	})

	t.Run("clipboard watch multi-line preview and non-DNS change", func(t *testing.T) {
		clip := &mockClipboard{content: "line1\nline2\nline3\nline4\nline5\nline6"}
		m := newTestTUI(t, newMockDNSResolver(), clip, false)
		m.domain = "example.com"
		m.state = stateClipboardWatch
		m.Update(clipboardReadMsg{content: "a @ 1.1.1.1\na b 1.1.1.1\na c 1.1.1.1\na d 1.1.1.1\na e 1.1.1.1\na f 1.1.1.1"})
		view := m.View()
		if !strings.Contains(view, "+1 行") {
			t.Errorf("expected truncated multi-line clipboard preview, got:\n%s", view)
		}

		// Changing clipboard to comments only stays in watch state with error.
		m.Update(clipboardReadMsg{content: "# only comments"})
		if m.state != stateClipboardWatch || m.errMsg == "" {
			t.Errorf("expected error when clipboard changes to non-record text")
		}

		// Clipboard tick triggers read command.
		_, tickCmd := m.Update(clipboardTickMsg{})
		if tickCmd == nil {
			t.Error("expected read command on clipboardTickMsg")
		}
		if _, ok := tickCmd().(clipboardReadMsg); !ok {
			t.Error("expected clipboardReadMsg from readClipboardCmd")
		}
	})

	t.Run("file input validation and back navigation", func(t *testing.T) {
		m := newTestTUI(t, newMockDNSResolver(), &mockClipboard{}, false)
		m.domain = "example.com"
		m.state = stateFileInput

		// Empty path
		sendKey(m, "enter")
		if m.errMsg == "" {
			t.Error("expected error on empty file path")
		}

		// Comment-only file
		emptyConf := filepath.Join(t.TempDir(), "empty.conf")
		if err := os.WriteFile(emptyConf, []byte("# just a comment\n\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		m.fileInput.SetValue(emptyConf)
		sendKey(m, "enter")
		if m.state != stateFileInput || m.errMsg == "" {
			t.Error("expected error on comment-only file")
		}

		// Esc returns to input method
		sendKey(m, "esc")
		if m.state != stateInputMethod {
			t.Errorf("expected stateInputMethod after Esc, got %v", m.state)
		}
	})

	t.Run("results empty filter view and clipboard copy error", func(t *testing.T) {
		r := newMockDNSResolver()
		r.setA("example.com", "203.0.113.10")
		clip := &mockClipboard{writeErr: errSimulatedClipboard}
		m := newTestTUI(t, r, clip, false)
		m.domain = "example.com"
		m.summary = m.checker.CheckContent(t.Context(), "example.com", "a @ 203.0.113.10", false, nil)
		m.state = stateResults

		// Switch to Error tab when there are 0 errors.
		sendKey(m, "2")
		if !strings.Contains(m.View(), "該当するレコードはありません") {
			t.Error("expected empty filter message when no errors exist")
		}

		// Copy failure sets errMsg.
		sendKey(m, "c")
		if m.errMsg == "" {
			t.Error("expected errMsg when clipboard write fails")
		}

		// Quit with 'q'
		quitCmd := sendKey(m, "q")
		if quitCmd == nil {
			t.Fatal("expected quit command on 'q'")
		}
		if _, ok := quitCmd().(tea.QuitMsg); !ok {
			t.Error("expected tea.QuitMsg on 'q'")
		}
	})
}
