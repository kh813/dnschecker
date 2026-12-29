package main

import (
	"context"
	"fmt"
	"io"
	"os"
)

// version is overridden at build time via -ldflags "-X main.version=v0.1.0".
var version = "dev"

const helpText = `## dnschecker for Value-domain
Value-domainの「簡易DNS設定」で設定した値が、
「DNSサーバーからルックアップした値」と同じかチェックします

使い方(1) 対話モード (TUI)
引数なしで起動すると、インタラクティブなTUIでドメイン選択・DNS設定入力・結果確認ができます

  ./dnschecker
  ./dnschecker -p          # 並列チェックONで起動

使い方(2) コマンドラインモード
ドメイン名とDNS設定ファイルを指定して非対話的に実行します

  ./dnschecker [オプション] <domain> <file>

オプション:
  -p, --parallel   DNSルックアップを並列実行する
  -v, --version    バージョンを表示する
  -h, --help       このヘルプを表示する

使用例:
  ./dnschecker my-domain.com dns-mydomain.conf
  ./dnschecker -p my-domain.com dns-mydomain.conf
`

// cliOptions holds parsed command-line options.
type cliOptions struct {
	parallel    bool
	showHelp    bool
	showVersion bool
	args        []string // positional arguments (excluding program name)
}

func parseCLIArgs(args []string) cliOptions {
	var opts cliOptions
	if len(args) <= 1 {
		return opts
	}
	for _, arg := range args[1:] {
		switch arg {
		case "-p", "--parallel":
			opts.parallel = true
		case "-h", "--help":
			opts.showHelp = true
		case "-v", "--version":
			opts.showVersion = true
		default:
			opts.args = append(opts.args, arg)
		}
	}
	return opts
}

// PrintHelp writes usage information to stdout.
func PrintHelp() {
	fmt.Print(helpText)
}

func runCLI(
	ctx context.Context,
	args []string,
	stdout io.Writer,
	stderr io.Writer,
	checker *Checker,
	launchTUI func(parallel bool) error,
) int {
	opts := parseCLIArgs(args)

	if opts.showHelp {
		fmt.Fprint(stdout, helpText)
		return 0
	}

	if opts.showVersion {
		fmt.Fprintf(stdout, "dnschecker %s\n", version)
		return 0
	}

	// No positional arguments: launch interactive Bubble Tea TUI.
	if len(opts.args) == 0 {
		if err := launchTUI(opts.parallel); err != nil {
			fmt.Fprintf(stderr, "Error running interactive mode: %v\n", err)
			return 1
		}
		return 0
	}

	if len(opts.args) == 1 {
		fmt.Fprint(stdout, helpText)
		return 1
	}

	if len(opts.args) > 2 {
		fmt.Fprint(stdout, "Too many arguments\n\n")
		fmt.Fprint(stdout, helpText)
		return 1
	}

	domain := opts.args[0]
	filename := opts.args[1]

	if _, err := os.Stat(filename); os.IsNotExist(err) {
		fmt.Fprintf(stdout, "File not found : %v \n", filename)
		fmt.Fprint(stdout, helpText)
		return 1
	}

	var onProgress func(CheckResult)
	if !opts.parallel {
		onProgress = func(res CheckResult) {
			fmt.Fprint(stdout, FormatResult(res))
		}
	}

	summary, err := checker.CheckFile(ctx, domain, filename, opts.parallel, onProgress)
	if err != nil {
		fmt.Fprintf(stderr, "Error when opening file: %v\n", err)
		return 1
	}

	if opts.parallel {
		for _, res := range summary.Results {
			fmt.Fprint(stdout, FormatResult(res))
		}
	}

	fmt.Fprint(stdout, FormatSummary(summary))

	if summary.Error > 0 {
		return 1
	}
	return 0
}

func main() {
	restoreConsole := initConsole()
	defer restoreConsole()

	checker := NewChecker(NewNetResolver())
	history := NewHistoryStore(defaultHistoryFile, defaultMaxHistory)
	clip := SystemClipboard{}

	exitCode := runCLI(
		context.Background(),
		os.Args,
		os.Stdout,
		os.Stderr,
		checker,
		func(parallel bool) error {
			return RunTUI(checker, history, clip, parallel)
		},
	)
	if exitCode != 0 {
		os.Exit(exitCode)
	}
}
