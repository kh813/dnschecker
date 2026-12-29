package main

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/progress"
	"github.com/charmbracelet/bubbles/spinner"
	"github.com/charmbracelet/bubbles/textarea"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

type tuiState int

const (
	stateDomain tuiState = iota
	stateInputMethod
	stateDirectInput
	stateClipboardWatch
	stateFileInput
	stateChecking
	stateResults
)

type resultFilter int

const (
	filterAll resultFilter = iota
	filterError
	filterOK
	filterUntested
)

func (f resultFilter) label() string {
	switch f {
	case filterError:
		return "Error"
	case filterOK:
		return "OK"
	case filterUntested:
		return "Untested"
	default:
		return "All"
	}
}

type inputMethodOption struct {
	title       string
	description string
}

var inputMethods = []inputMethodOption{
	{
		title:       "直接入力・貼り付け (エディタ)",
		description: "Value-domainのDNS設定を貼り付けて確認・編集してからチェックします",
	},
	{
		title:       "クリップボード監視 (自動検知)",
		description: "クリップボードにコピーされたDNS設定を自動検知してチェックします",
	},
	{
		title:       "設定ファイルから読み込み",
		description: "ローカルに保存したDNS設定ファイルのパスを指定して読み込みます",
	},
}

// Messages used inside the Bubble Tea update loop.
type clipboardTickMsg struct{}

type clipboardReadMsg struct {
	content string
	err     error
}

type checkEventMsg struct {
	result *CheckResult
	done   *CheckSummary
	ch     <-chan checkEventMsg
}

// Styles for the TUI.
var (
	styleTitle = lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.AdaptiveColor{Light: "#FFFFFF", Dark: "#FFFFFF"}).
			Background(lipgloss.AdaptiveColor{Light: "#3B5BDB", Dark: "#4C6EF5"}).
			Padding(0, 2)

	styleBadgeParallelOn = lipgloss.NewStyle().
				Bold(true).
				Foreground(lipgloss.AdaptiveColor{Light: "#0B7285", Dark: "#66D9E8"}).
				Border(lipgloss.RoundedBorder()).
				BorderForeground(lipgloss.AdaptiveColor{Light: "#0B7285", Dark: "#66D9E8"}).
				Padding(0, 1)

	styleBadgeParallelOff = lipgloss.NewStyle().
				Foreground(lipgloss.AdaptiveColor{Light: "#495057", Dark: "#ADB5BD"}).
				Border(lipgloss.RoundedBorder()).
				BorderForeground(lipgloss.AdaptiveColor{Light: "#868E96", Dark: "#495057"}).
				Padding(0, 1)

	styleDomainBadge = lipgloss.NewStyle().
				Bold(true).
				Foreground(lipgloss.AdaptiveColor{Light: "#2B8A3E", Dark: "#69DB7C"})

	styleSectionTitle = lipgloss.NewStyle().
				Bold(true).
				Foreground(lipgloss.AdaptiveColor{Light: "#1864AB", Dark: "#74C0FC"})

	styleMuted = lipgloss.NewStyle().
			Foreground(lipgloss.AdaptiveColor{Light: "#6C757D", Dark: "#868E96"})

	styleError = lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.AdaptiveColor{Light: "#C92A2A", Dark: "#FF6B6B"})

	styleOK = lipgloss.NewStyle().
		Bold(true).
		Foreground(lipgloss.AdaptiveColor{Light: "#2B8A3E", Dark: "#51CF66"})

	styleWarn = lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.AdaptiveColor{Light: "#E67700", Dark: "#FCC419"})

	styleSelectedItem = lipgloss.NewStyle().
				Bold(true).
				Foreground(lipgloss.AdaptiveColor{Light: "#364FC7", Dark: "#91A7FF"}).
				Background(lipgloss.AdaptiveColor{Light: "#EDF2FF", Dark: "#1F2937"}).
				Padding(0, 1)

	styleNormalItem = lipgloss.NewStyle().
			Padding(0, 1)

	styleBox = lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(lipgloss.AdaptiveColor{Light: "#CED4DA", Dark: "#495057"}).
			Padding(0, 1)

	styleActiveTab = lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.AdaptiveColor{Light: "#FFFFFF", Dark: "#111827"}).
			Background(lipgloss.AdaptiveColor{Light: "#3B5BDB", Dark: "#74C0FC"}).
			Padding(0, 1)

	styleInactiveTab = lipgloss.NewStyle().
				Foreground(lipgloss.AdaptiveColor{Light: "#495057", Dark: "#ADB5BD"}).
				Background(lipgloss.AdaptiveColor{Light: "#E9ECEF", Dark: "#2B3035"}).
				Padding(0, 1)

	styleHelp = lipgloss.NewStyle().
			Foreground(lipgloss.AdaptiveColor{Light: "#495057", Dark: "#ADB5BD"})
)

// TUIModel is the Bubble Tea model driving the interactive dnschecker UI.
type TUIModel struct {
	checker   *Checker
	history   *HistoryStore
	clipboard Clipboard

	state    tuiState
	parallel bool
	width    int
	height   int

	// Domain screen
	domainInput   textinput.Model
	recentDomains []string
	historyCursor int // -1 means text input is focused; >= 0 means history item selected
	domain        string

	// Input method screen
	methodCursor int

	// Direct input screen
	configArea textarea.Model

	// Clipboard watch screen
	clipBaseline    string
	clipCurrent     string
	clipInitialized bool
	clipErr         string

	// File input screen
	fileInput textinput.Model

	// Checking screen
	configContent string
	totalLines    int
	completed     int
	liveOK        int
	liveErr       int
	liveUntested  int
	liveRecent    []CheckResult
	cancelCheck   context.CancelFunc
	spinner       spinner.Model
	progress      progress.Model

	// Results screen
	summary      CheckSummary
	filter       resultFilter
	resultCursor int
	resultOffset int

	// Status / feedback messages
	errMsg   string
	toastMsg string

	// Testing hooks
	clipPollInterval time.Duration
	goos             string
}

// NewTUIModel constructs a TUIModel with injected dependencies.
func NewTUIModel(checker *Checker, history *HistoryStore, clip Clipboard, parallel bool) *TUIModel {
	if checker == nil {
		checker = NewChecker(NewNetResolver())
	}
	if history == nil {
		history = NewHistoryStore(defaultHistoryFile, defaultMaxHistory)
	}
	if clip == nil {
		clip = SystemClipboard{}
	}

	di := textinput.New()
	di.Placeholder = "example.com"
	di.Focus()
	di.CharLimit = 255
	di.Width = 50

	fi := textinput.New()
	fi.Placeholder = "dns-example.conf"
	fi.CharLimit = 512
	fi.Width = 60

	ta := textarea.New()
	ta.Placeholder = "a @ 203.0.113.10\ncname www example.com.\nmx mail.example.com. 10\ntxt @ v=spf1 include:spf.example.com ~all"
	ta.CharLimit = 0 // Do not truncate long SPF/DKIM records
	ta.SetWidth(76)
	ta.SetHeight(12)

	sp := spinner.New()
	sp.Spinner = spinner.Dot
	sp.Style = lipgloss.NewStyle().Foreground(lipgloss.AdaptiveColor{Light: "#3B5BDB", Dark: "#74C0FC"})

	prog := progress.New(progress.WithDefaultGradient())
	prog.Width = 50

	return &TUIModel{
		checker:          checker,
		history:          history,
		clipboard:        clip,
		state:            stateDomain,
		parallel:         parallel,
		width:            90,
		height:           28,
		domainInput:      di,
		recentDomains:    history.LoadRecentFirst(),
		historyCursor:    -1,
		configArea:       ta,
		fileInput:        fi,
		spinner:          sp,
		progress:         prog,
		clipPollInterval: 500 * time.Millisecond,
		goos:             runtime.GOOS,
	}
}

// RunTUI launches the interactive Bubble Tea program.
func RunTUI(checker *Checker, history *HistoryStore, clip Clipboard, parallel bool) error {
	m := NewTUIModel(checker, history, clip, parallel)
	p := tea.NewProgram(m, tea.WithAltScreen())
	_, err := p.Run()
	return err
}

func (m *TUIModel) Init() tea.Cmd {
	return textinput.Blink
}

func (m *TUIModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		m.resizeComponents()
		return m, nil

	case tea.KeyMsg:
		if msg.String() == "ctrl+c" {
			if m.cancelCheck != nil {
				m.cancelCheck()
			}
			return m, tea.Quit
		}
	}

	switch m.state {
	case stateDomain:
		return m.updateDomain(msg)
	case stateInputMethod:
		return m.updateInputMethod(msg)
	case stateDirectInput:
		return m.updateDirectInput(msg)
	case stateClipboardWatch:
		return m.updateClipboardWatch(msg)
	case stateFileInput:
		return m.updateFileInput(msg)
	case stateChecking:
		return m.updateChecking(msg)
	case stateResults:
		return m.updateResults(msg)
	}

	return m, nil
}

func (m *TUIModel) resizeComponents() {
	contentWidth := m.width - 6
	if contentWidth < 30 {
		contentWidth = 30
	}
	if contentWidth > 120 {
		contentWidth = 120
	}

	m.domainInput.Width = minInt(contentWidth-6, 60)
	m.fileInput.Width = minInt(contentWidth-6, 70)
	m.configArea.SetWidth(contentWidth)

	taHeight := m.height - 13
	if taHeight < 6 {
		taHeight = 6
	}
	if taHeight > 24 {
		taHeight = 24
	}
	m.configArea.SetHeight(taHeight)
	m.progress.Width = minInt(contentWidth-4, 60)
}

func (m *TUIModel) updateDomain(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		m.errMsg = ""
		m.toastMsg = ""

		switch msg.String() {
		case "esc":
			return m, tea.Quit

		case "ctrl+p":
			m.parallel = !m.parallel
			return m, nil

		case "down":
			if len(m.recentDomains) > 0 {
				if m.historyCursor < len(m.recentDomains)-1 {
					m.historyCursor++
					m.domainInput.Blur()
				}
			}
			return m, nil

		case "up":
			if m.historyCursor > 0 {
				m.historyCursor--
			} else if m.historyCursor == 0 {
				m.historyCursor = -1
				m.domainInput.Focus()
			}
			return m, nil

		case "j":
			if m.historyCursor >= 0 && m.historyCursor < len(m.recentDomains)-1 {
				m.historyCursor++
				return m, nil
			}

		case "k":
			if m.historyCursor > 0 {
				m.historyCursor--
				return m, nil
			} else if m.historyCursor == 0 {
				m.historyCursor = -1
				m.domainInput.Focus()
				return m, nil
			}

		case "d", "delete", "backspace":
			if m.historyCursor >= 0 && m.historyCursor < len(m.recentDomains) {
				target := m.recentDomains[m.historyCursor]
				_ = m.history.Remove(target)
				m.recentDomains = m.history.LoadRecentFirst()
				if len(m.recentDomains) == 0 {
					m.historyCursor = -1
					m.domainInput.Focus()
				} else if m.historyCursor >= len(m.recentDomains) {
					m.historyCursor = len(m.recentDomains) - 1
				}
				m.toastMsg = fmt.Sprintf("履歴から削除しました: %s", target)
				return m, nil
			}

		case "enter":
			var chosen string
			if m.historyCursor >= 0 && m.historyCursor < len(m.recentDomains) {
				chosen = m.recentDomains[m.historyCursor]
			} else {
				raw := strings.TrimSpace(m.domainInput.Value())
				if idx, err := strconv.Atoi(raw); err == nil && idx >= 1 && idx <= len(m.recentDomains) {
					chosen = m.recentDomains[idx-1]
				} else {
					chosen = raw
				}
			}

			chosen = strings.TrimSuffix(strings.TrimSpace(chosen), ".")
			if chosen == "" {
				m.errMsg = "ドメイン名を入力するか、履歴から選択してください"
				return m, nil
			}

			m.domain = chosen
			_ = m.history.Update(chosen)
			m.recentDomains = m.history.LoadRecentFirst()
			m.state = stateInputMethod
			m.domainInput.Blur()
			return m, nil
		}
	}

	if m.historyCursor == -1 {
		var cmd tea.Cmd
		m.domainInput, cmd = m.domainInput.Update(msg)
		return m, cmd
	}
	return m, nil
}

func (m *TUIModel) updateInputMethod(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		m.errMsg = ""
		m.toastMsg = ""

		switch msg.String() {
		case "esc":
			m.state = stateDomain
			m.historyCursor = -1
			m.domainInput.SetValue(m.domain)
			m.domainInput.Focus()
			return m, textinput.Blink

		case "ctrl+p":
			m.parallel = !m.parallel
			return m, nil

		case "up", "k":
			if m.methodCursor > 0 {
				m.methodCursor--
			}
			return m, nil

		case "down", "j":
			if m.methodCursor < len(inputMethods)-1 {
				m.methodCursor++
			}
			return m, nil

		case "1":
			m.methodCursor = 0
			return m.enterInputMethod()

		case "2":
			m.methodCursor = 1
			return m.enterInputMethod()

		case "3":
			m.methodCursor = 2
			return m.enterInputMethod()

		case "enter":
			return m.enterInputMethod()
		}
	}
	return m, nil
}

func (m *TUIModel) enterInputMethod() (tea.Model, tea.Cmd) {
	switch m.methodCursor {
	case 0:
		m.state = stateDirectInput
		m.configArea.Focus()
		return m, textarea.Blink

	case 1:
		m.state = stateClipboardWatch
		m.clipInitialized = false
		m.clipBaseline = ""
		m.clipCurrent = ""
		m.clipErr = ""
		return m, tea.Batch(m.spinner.Tick, m.readClipboardCmd())

	case 2:
		m.state = stateFileInput
		m.fileInput.Focus()
		return m, textinput.Blink
	}
	return m, nil
}

func (m *TUIModel) updateDirectInput(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		m.errMsg = ""
		switch msg.String() {
		case "esc":
			m.configArea.Blur()
			m.state = stateInputMethod
			return m, nil

		case "ctrl+d", "ctrl+s":
			content := m.configArea.Value()
			if len(ParseCheckableLines(content)) == 0 {
				m.errMsg = "チェック可能なDNSレコードがありません。設定を貼り付けてください"
				return m, nil
			}
			m.configArea.Blur()
			return m.startCheck(content)
		}
	}

	var cmd tea.Cmd
	m.configArea, cmd = m.configArea.Update(msg)
	return m, cmd
}

func (m *TUIModel) updateClipboardWatch(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		m.errMsg = ""
		switch msg.String() {
		case "esc":
			m.state = stateInputMethod
			return m, nil

		case "c":
			if err := m.clipboard.WriteAll(""); err != nil {
				m.clipErr = fmt.Sprintf("クリップボードのクリアに失敗: %v", err)
			} else {
				m.clipBaseline = ""
				m.clipCurrent = ""
				m.clipInitialized = true
				m.clipErr = ""
				m.toastMsg = "クリップボードをクリアしました。新しい設定をコピーしてください"
			}
			return m, nil

		case "enter":
			if strings.TrimSpace(m.clipCurrent) != "" {
				if len(ParseCheckableLines(m.clipCurrent)) == 0 {
					m.errMsg = "クリップボードにチェック可能なDNSレコードが見つかりません"
					return m, nil
				}
				return m.startCheck(m.clipCurrent)
			}
			m.errMsg = "クリップボードが空です。DNS設定をコピーしてください"
			return m, nil
		}

	case clipboardReadMsg:
		if msg.err != nil {
			m.clipErr = fmt.Sprintf("クリップボード読み取りエラー: %v", msg.err)
			return m, m.scheduleClipboardTick()
		}
		m.clipErr = ""
		if !m.clipInitialized {
			m.clipInitialized = true
			m.clipBaseline = msg.content
			m.clipCurrent = msg.content
			return m, m.scheduleClipboardTick()
		}
		m.clipCurrent = msg.content
		if msg.content != m.clipBaseline && strings.TrimSpace(msg.content) != "" {
			if len(ParseCheckableLines(msg.content)) > 0 {
				return m.startCheck(msg.content)
			}
			m.clipBaseline = msg.content
			m.errMsg = "クリップボードの変化を検知しましたが、DNSレコードが見つかりません"
		}
		return m, m.scheduleClipboardTick()

	case clipboardTickMsg:
		return m, m.readClipboardCmd()

	case spinner.TickMsg:
		var cmd tea.Cmd
		m.spinner, cmd = m.spinner.Update(msg)
		return m, cmd
	}
	return m, nil
}

func (m *TUIModel) readClipboardCmd() tea.Cmd {
	clip := m.clipboard
	return func() tea.Msg {
		content, err := clip.ReadAll()
		return clipboardReadMsg{content: content, err: err}
	}
}

func (m *TUIModel) scheduleClipboardTick() tea.Cmd {
	interval := m.clipPollInterval
	if interval <= 0 {
		interval = 500 * time.Millisecond
	}
	return tea.Tick(interval, func(time.Time) tea.Msg {
		return clipboardTickMsg{}
	})
}

func (m *TUIModel) updateFileInput(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		m.errMsg = ""
		switch msg.String() {
		case "esc":
			m.fileInput.Blur()
			m.state = stateInputMethod
			return m, nil

		case "enter":
			path := strings.TrimSpace(m.fileInput.Value())
			if path == "" {
				m.errMsg = "ファイルパスを入力してください"
				return m, nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				m.errMsg = fmt.Sprintf("ファイルを読み込めません: %v", err)
				return m, nil
			}
			content := string(data)
			if len(ParseCheckableLines(content)) == 0 {
				m.errMsg = "ファイル内にチェック可能なDNSレコードがありません"
				return m, nil
			}
			m.fileInput.Blur()
			return m.startCheck(content)
		}
	}

	var cmd tea.Cmd
	m.fileInput, cmd = m.fileInput.Update(msg)
	return m, cmd
}

func (m *TUIModel) startCheck(content string) (tea.Model, tea.Cmd) {
	if m.cancelCheck != nil {
		m.cancelCheck()
	}

	lines := ParseCheckableLines(content)
	m.configContent = content
	m.configArea.SetValue(content)
	m.totalLines = len(lines)
	m.completed = 0
	m.liveOK = 0
	m.liveErr = 0
	m.liveUntested = 0
	m.liveRecent = nil
	m.errMsg = ""
	m.toastMsg = ""
	m.state = stateChecking

	ctx, cancel := context.WithCancel(context.Background())
	m.cancelCheck = cancel

	ch := make(chan checkEventMsg, maxInt(len(lines)+2, 16))
	checker := m.checker
	domain := m.domain
	parallel := m.parallel

	go func() {
		summary := checker.CheckContent(ctx, domain, content, parallel, func(res CheckResult) {
			r := res
			ch <- checkEventMsg{result: &r, ch: ch}
		})
		s := summary
		ch <- checkEventMsg{done: &s, ch: ch}
		close(ch)
	}()

	return m, tea.Batch(m.spinner.Tick, waitForCheckEvent(ch))
}

func waitForCheckEvent(ch <-chan checkEventMsg) tea.Cmd {
	return func() tea.Msg {
		ev, ok := <-ch
		if !ok {
			return nil
		}
		return ev
	}
}

func (m *TUIModel) updateChecking(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		if msg.String() == "esc" {
			if m.cancelCheck != nil {
				m.cancelCheck()
			}
			m.toastMsg = "チェックを中断しました"
			return m, nil
		}

	case spinner.TickMsg:
		var cmd tea.Cmd
		m.spinner, cmd = m.spinner.Update(msg)
		return m, cmd

	case checkEventMsg:
		if msg.result != nil {
			m.completed++
			switch msg.result.Status {
			case StatusOK:
				m.liveOK++
			case StatusError:
				m.liveErr++
			case StatusUntested:
				m.liveUntested++
			}
			m.liveRecent = append(m.liveRecent, *msg.result)
			if len(m.liveRecent) > 8 {
				m.liveRecent = m.liveRecent[len(m.liveRecent)-8:]
			}
			if msg.ch != nil {
				return m, waitForCheckEvent(msg.ch)
			}
			return m, nil
		}
		if msg.done != nil {
			m.summary = *msg.done
			m.cancelCheck = nil
			m.filter = filterAll
			m.resultCursor = 0
			m.resultOffset = 0
			m.state = stateResults
			return m, nil
		}
	}
	return m, nil
}

func (m *TUIModel) filteredResults() []CheckResult {
	if m.filter == filterAll {
		return m.summary.Results
	}
	filtered := make([]CheckResult, 0, len(m.summary.Results))
	for _, r := range m.summary.Results {
		switch m.filter {
		case filterError:
			if r.Status == StatusError {
				filtered = append(filtered, r)
			}
		case filterOK:
			if r.Status == StatusOK {
				filtered = append(filtered, r)
			}
		case filterUntested:
			if r.Status == StatusUntested {
				filtered = append(filtered, r)
			}
		}
	}
	return filtered
}

func (m *TUIModel) resultsPageSize() int {
	// Reserve space for header, summary, tabs, detail panel, and help bar.
	size := m.height - 19
	if size < 4 {
		size = 4
	}
	if size > 18 {
		size = 18
	}
	return size
}

func (m *TUIModel) clampResultCursor() {
	items := m.filteredResults()
	if len(items) == 0 {
		m.resultCursor = 0
		m.resultOffset = 0
		return
	}
	if m.resultCursor < 0 {
		m.resultCursor = 0
	}
	if m.resultCursor >= len(items) {
		m.resultCursor = len(items) - 1
	}

	pageSize := m.resultsPageSize()
	if m.resultCursor < m.resultOffset {
		m.resultOffset = m.resultCursor
	}
	if m.resultCursor >= m.resultOffset+pageSize {
		m.resultOffset = m.resultCursor - pageSize + 1
	}
	if m.resultOffset < 0 {
		m.resultOffset = 0
	}
}

func (m *TUIModel) updateResults(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		m.toastMsg = ""
		m.errMsg = ""
		items := m.filteredResults()

		switch msg.String() {
		case "q", "esc":
			return m, tea.Quit

		case "up", "k":
			if m.resultCursor > 0 {
				m.resultCursor--
				m.clampResultCursor()
			}
			return m, nil

		case "down", "j":
			if m.resultCursor < len(items)-1 {
				m.resultCursor++
				m.clampResultCursor()
			}
			return m, nil

		case "pgup":
			m.resultCursor -= m.resultsPageSize()
			m.clampResultCursor()
			return m, nil

		case "pgdown":
			m.resultCursor += m.resultsPageSize()
			m.clampResultCursor()
			return m, nil

		case "g", "home":
			m.resultCursor = 0
			m.clampResultCursor()
			return m, nil

		case "G", "end":
			m.resultCursor = len(items) - 1
			m.clampResultCursor()
			return m, nil

		case "tab", "right", "l":
			m.filter = (m.filter + 1) % 4
			m.resultCursor = 0
			m.resultOffset = 0
			return m, nil

		case "shift+tab", "left", "h":
			m.filter = (m.filter + 3) % 4
			m.resultCursor = 0
			m.resultOffset = 0
			return m, nil

		case "1":
			m.filter = filterAll
			m.resultCursor = 0
			m.resultOffset = 0
			return m, nil

		case "2":
			m.filter = filterError
			m.resultCursor = 0
			m.resultOffset = 0
			return m, nil

		case "3":
			m.filter = filterOK
			m.resultCursor = 0
			m.resultOffset = 0
			return m, nil

		case "4":
			m.filter = filterUntested
			m.resultCursor = 0
			m.resultOffset = 0
			return m, nil

		case "r":
			return m.startCheck(m.configContent)

		case "e":
			m.configArea.SetValue(m.configContent)
			m.configArea.Focus()
			m.state = stateDirectInput
			return m, textarea.Blink

		case "n":
			m.state = stateDomain
			m.recentDomains = m.history.LoadRecentFirst()
			m.historyCursor = -1
			m.domainInput.SetValue("")
			m.domainInput.Focus()
			return m, textinput.Blink

		case "p", "ctrl+p":
			m.parallel = !m.parallel
			if m.parallel {
				m.toastMsg = "並列モードを ON にしました (次回再実行から有効)"
			} else {
				m.toastMsg = "並列モードを OFF にしました (次回再実行から有効)"
			}
			return m, nil

		case "c":
			report := FormatPlainReport(m.summary)
			if err := m.clipboard.WriteAll(report); err != nil {
				m.errMsg = fmt.Sprintf("クリップボードへのコピーに失敗: %v", err)
			} else {
				m.toastMsg = "チェック結果レポートをクリップボードにコピーしました"
			}
			return m, nil
		}
	}
	return m, nil
}

// View renders the active TUI screen.
func (m *TUIModel) View() string {
	var b strings.Builder

	b.WriteString(m.renderHeader())
	b.WriteString("\n\n")

	switch m.state {
	case stateDomain:
		b.WriteString(m.viewDomain())
	case stateInputMethod:
		b.WriteString(m.viewInputMethod())
	case stateDirectInput:
		b.WriteString(m.viewDirectInput())
	case stateClipboardWatch:
		b.WriteString(m.viewClipboardWatch())
	case stateFileInput:
		b.WriteString(m.viewFileInput())
	case stateChecking:
		b.WriteString(m.viewChecking())
	case stateResults:
		b.WriteString(m.viewResults())
	}

	if m.errMsg != "" {
		b.WriteString("\n" + styleError.Render("✗ "+m.errMsg))
	}
	if m.toastMsg != "" {
		b.WriteString("\n" + styleOK.Render("ℹ "+m.toastMsg))
	}

	return b.String()
}

func (m *TUIModel) renderHeader() string {
	title := styleTitle.Render("dnschecker") + " " + styleMuted.Render(version+" • Value-domain DNS Checker")
	var badge string
	if m.parallel {
		badge = styleBadgeParallelOn.Render("並列: ON")
	} else {
		badge = styleBadgeParallelOff.Render("順次実行")
	}

	header := lipgloss.JoinHorizontal(lipgloss.Center, title, "  ", badge)
	if m.domain != "" && m.state != stateDomain {
		header += "  " + styleMuted.Render("Domain:") + " " + styleDomainBadge.Render(m.domain)
	}
	return header
}

func (m *TUIModel) viewDomain() string {
	var b strings.Builder
	b.WriteString(styleSectionTitle.Render("1. チェック対象のドメインを指定"))
	b.WriteString("\n\n")

	inputBox := styleBox.Render("ドメイン名: " + m.domainInput.View())
	b.WriteString(inputBox)
	b.WriteString("\n\n")

	if len(m.recentDomains) > 0 {
		b.WriteString(styleSectionTitle.Render("最近使ったドメイン"))
		b.WriteString(" " + styleMuted.Render("(↑/↓で選択、番号入力も可、dで削除)"))
		b.WriteString("\n")
		for i, d := range m.recentDomains {
			label := fmt.Sprintf("%d. %s", i+1, d)
			if m.historyCursor == i {
				b.WriteString(styleSelectedItem.Render("▸ "+label) + "\n")
			} else {
				b.WriteString(styleNormalItem.Render("  "+label) + "\n")
			}
		}
		b.WriteString("\n")
	}

	b.WriteString(styleHelp.Render("Enter: 決定 • ↑/↓: 履歴選択 • d: 履歴削除 • Ctrl+P: 並列切替 • Esc/Ctrl+C: 終了"))
	return b.String()
}

func (m *TUIModel) viewInputMethod() string {
	var b strings.Builder
	b.WriteString(styleSectionTitle.Render("2. DNS設定の入力方法を選択"))
	b.WriteString("\n\n")

	for i, opt := range inputMethods {
		prefix := fmt.Sprintf("%d. %s", i+1, opt.title)
		if m.methodCursor == i {
			b.WriteString(styleSelectedItem.Render("▸ "+prefix) + "\n")
			b.WriteString("    " + styleMuted.Render(opt.description) + "\n")
		} else {
			b.WriteString(styleNormalItem.Render("  "+prefix) + "\n")
			b.WriteString("    " + styleMuted.Render(opt.description) + "\n")
		}
	}

	if m.goos == "darwin" {
		b.WriteString("\n" + styleWarn.Render("ヒント: macOSのターミナルで1行が1024文字を超える長いレコード(SPF等)がある場合は「2. クリップボード監視」が確実です。"))
		b.WriteString("\n")
	}

	b.WriteString("\n" + styleHelp.Render("↑/↓ or 1-3: 選択 • Enter: 決定 • Ctrl+P: 並列切替 • Esc: 戻る • Ctrl+C: 終了"))
	return b.String()
}

func (m *TUIModel) viewDirectInput() string {
	var b strings.Builder
	recordCount := len(ParseCheckableLines(m.configArea.Value()))
	b.WriteString(styleSectionTitle.Render("3. Value-domain DNS設定を貼り付け・編集"))
	b.WriteString("  " + styleMuted.Render(fmt.Sprintf("検出レコード数: %d 件", recordCount)))
	b.WriteString("\n\n")
	b.WriteString(m.configArea.View())
	b.WriteString("\n\n")
	b.WriteString(styleHelp.Render("Ctrl+D / Ctrl+S: チェック実行 • Esc: 戻る • Ctrl+C: 終了"))
	return b.String()
}

func (m *TUIModel) viewClipboardWatch() string {
	var b strings.Builder
	b.WriteString(styleSectionTitle.Render("3. クリップボード監視中"))
	b.WriteString("\n\n")
	b.WriteString(fmt.Sprintf("%s Value-domainのDNS設定をコピーしてください（変化を検知すると自動実行されます）\n\n", m.spinner.View()))

	if m.clipErr != "" {
		b.WriteString(styleWarn.Render("⚠ "+m.clipErr) + "\n\n")
	}

	if strings.TrimSpace(m.clipCurrent) != "" {
		lines := ParseCheckableLines(m.clipCurrent)
		previewLines := strings.Split(strings.TrimSpace(m.clipCurrent), "\n")
		maxPreview := minInt(len(previewLines), 5)
		preview := strings.Join(previewLines[:maxPreview], "\n")
		if len(previewLines) > maxPreview {
			preview += fmt.Sprintf("\n... (+%d 行)", len(previewLines)-maxPreview)
		}

		boxContent := fmt.Sprintf("現在のクリップボード内容 (検出レコード: %d 件)\n\n%s", len(lines), styleMuted.Render(preview))
		b.WriteString(styleBox.Render(boxContent) + "\n\n")
		b.WriteString(styleOK.Render("既にコピー済みの場合は Enter でこのまま実行できます") + "\n\n")
	}

	b.WriteString(styleHelp.Render("Enter: 現在のクリップボードで実行 • c: クリップボードをクリア • Esc: 戻る • Ctrl+C: 終了"))
	return b.String()
}

func (m *TUIModel) viewFileInput() string {
	var b strings.Builder
	b.WriteString(styleSectionTitle.Render("3. DNS設定ファイルのパスを指定"))
	b.WriteString("\n\n")
	b.WriteString(styleBox.Render("ファイルパス: " + m.fileInput.View()))
	b.WriteString("\n\n")
	b.WriteString(styleHelp.Render("Enter: 読み込んで実行 • Esc: 戻る • Ctrl+C: 終了"))
	return b.String()
}

func (m *TUIModel) viewChecking() string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("%s %s (%d / %d)\n\n",
		m.spinner.View(),
		styleSectionTitle.Render("DNSレコードをチェック中..."),
		m.completed, m.totalLines,
	))

	ratio := 0.0
	if m.totalLines > 0 {
		ratio = float64(m.completed) / float64(m.totalLines)
	}
	b.WriteString(m.progress.ViewAs(ratio) + "\n\n")

	b.WriteString(fmt.Sprintf("%s   %s   %s\n\n",
		styleOK.Render(fmt.Sprintf("✓ OK: %d", m.liveOK)),
		styleError.Render(fmt.Sprintf("✗ Error: %d", m.liveErr)),
		styleWarn.Render(fmt.Sprintf("? Untested: %d", m.liveUntested)),
	))

	if len(m.liveRecent) > 0 {
		b.WriteString(styleMuted.Render("直近のチェック結果:") + "\n")
		for _, r := range m.liveRecent {
			b.WriteString("  " + formatCompactRow(r, m.width-6) + "\n")
		}
		b.WriteString("\n")
	}

	b.WriteString(styleHelp.Render("Esc: 中断 • Ctrl+C: 終了"))
	return b.String()
}

func (m *TUIModel) viewResults() string {
	var b strings.Builder

	// Summary bar
	summaryLine := fmt.Sprintf("%s   %s   %s   %s",
		styleOK.Render(fmt.Sprintf("✓ OK: %d", m.summary.OK)),
		styleError.Render(fmt.Sprintf("✗ Error: %d", m.summary.Error)),
		styleWarn.Render(fmt.Sprintf("? Untested: %d", m.summary.Untested)),
		styleMuted.Render(fmt.Sprintf("Total: %d  (%s)", len(m.summary.Results), m.summary.Duration.Round(time.Millisecond))),
	)
	if m.summary.Canceled {
		summaryLine += "   " + styleWarn.Render("[中断済み]")
	}
	b.WriteString(styleBox.Render(summaryLine))
	b.WriteString("\n\n")

	// Filter tabs
	counts := [4]int{len(m.summary.Results), m.summary.Error, m.summary.OK, m.summary.Untested}
	var tabs []string
	for i := 0; i < 4; i++ {
		f := resultFilter(i)
		label := fmt.Sprintf("[%d] %s (%d)", i+1, f.label(), counts[i])
		if m.filter == f {
			tabs = append(tabs, styleActiveTab.Render(label))
		} else {
			tabs = append(tabs, styleInactiveTab.Render(label))
		}
	}
	b.WriteString(strings.Join(tabs, " "))
	b.WriteString("\n\n")

	items := m.filteredResults()
	if len(items) == 0 {
		b.WriteString(styleMuted.Render("  該当するレコードはありません。") + "\n\n")
	} else {
		pageSize := m.resultsPageSize()
		end := minInt(m.resultOffset+pageSize, len(items))
		rowWidth := maxInt(m.width-6, 40)

		for i := m.resultOffset; i < end; i++ {
			row := formatCompactRow(items[i], rowWidth)
			if i == m.resultCursor {
				b.WriteString(styleSelectedItem.Render("▸ "+row) + "\n")
			} else {
				b.WriteString(styleNormalItem.Render("  "+row) + "\n")
			}
		}

		if len(items) > pageSize {
			b.WriteString(styleMuted.Render(fmt.Sprintf("  (%d-%d / %d 件表示中)", m.resultOffset+1, end, len(items))) + "\n")
		}
		b.WriteString("\n")

		// Detail panel for currently selected item
		selected := items[m.resultCursor]
		b.WriteString(m.renderDetailPanel(selected))
		b.WriteString("\n")
	}

	b.WriteString(styleHelp.Render("↑/↓: 移動 • Tab/1-4: フィルタ • r: 再実行 • e: 設定編集 • n: 新規ドメイン • c: 結果コピー • p: 並列切替 • q: 終了"))
	return b.String()
}

func (m *TUIModel) renderDetailPanel(r CheckResult) string {
	var d strings.Builder
	d.WriteString(styleSectionTitle.Render(fmt.Sprintf("詳細 (Line %d)", r.LineNumber)))
	d.WriteString("  " + statusBadge(r.Status))
	if r.Duration > 0 {
		d.WriteString("  " + styleMuted.Render(r.Duration.Round(time.Millisecond).String()))
	}
	d.WriteString("\n")
	d.WriteString(fmt.Sprintf("Config  : %s\n", r.ConfigLine))
	if r.LookupName != "" {
		d.WriteString(fmt.Sprintf("Type    : %-6s  Lookup: %s\n", strings.ToUpper(r.RecordType), r.LookupName))
	}
	if r.Expected != "" {
		d.WriteString(fmt.Sprintf("Expected: %s\n", r.Expected))
	}
	if r.Status == StatusOK && r.Matched != "" {
		d.WriteString(fmt.Sprintf("Matched : %s\n", styleOK.Render(r.Matched)))
	}
	if len(r.Actual) > 0 && r.Status != StatusOK {
		d.WriteString(fmt.Sprintf("Actual  : %s\n", strings.Join(r.Actual, ", ")))
	}
	if r.Message != "" {
		if r.Status == StatusError {
			d.WriteString(fmt.Sprintf("Detail  : %s", styleError.Render(r.Message)))
		} else {
			d.WriteString(fmt.Sprintf("Detail  : %s", styleWarn.Render(r.Message)))
		}
	}

	boxWidth := maxInt(m.width-4, 44)
	if boxWidth > 120 {
		boxWidth = 120
	}
	return styleBox.Width(boxWidth).Render(strings.TrimRight(d.String(), "\n"))
}

func statusBadge(s RecordStatus) string {
	switch s {
	case StatusOK:
		return styleOK.Render("✓ OK")
	case StatusError:
		return styleError.Render("✗ Error")
	case StatusUntested:
		return styleWarn.Render("? Untested")
	default:
		return styleMuted.Render("- Skipped")
	}
}

func formatCompactRow(r CheckResult, maxWidth int) string {
	var icon string
	switch r.Status {
	case StatusOK:
		icon = styleOK.Render("✓")
	case StatusError:
		icon = styleError.Render("✗")
	case StatusUntested:
		icon = styleWarn.Render("?")
	default:
		icon = styleMuted.Render("-")
	}

	recType := strings.ToUpper(r.RecordType)
	target := r.LookupName
	if target == "" {
		target = r.ConfigLine
	}

	detail := ""
	switch r.Status {
	case StatusOK:
		detail = r.Matched
	case StatusError:
		detail = r.Message
	case StatusUntested:
		detail = r.Message
	}

	line := fmt.Sprintf("%s %-5s %-30s %s", icon, recType, truncateStr(target, 30), detail)
	if maxWidth > 20 {
		// Note: icon includes ANSI escape codes; truncate plain detail conservatively.
		detailLimit := maxWidth - 42
		if detailLimit < 12 {
			detailLimit = 12
		}
		line = fmt.Sprintf("%s %-5s %-30s %s", icon, recType, truncateStr(target, 30), truncateStr(detail, detailLimit))
	}
	return line
}

func truncateStr(s string, maxLen int) string {
	if maxLen <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= maxLen {
		return s
	}
	if maxLen <= 3 {
		return string(runes[:maxLen])
	}
	return string(runes[:maxLen-3]) + "..."
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
