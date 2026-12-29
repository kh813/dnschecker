VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

default: help

all: win mac lin

win:
	# Windows x64
	GOOS=windows GOARCH=amd64 go build -ldflags="$(LDFLAGS)" -o dnschecker.exe .

mac:
	# Mac, Apple Silicon
	GOOS=darwin GOARCH=arm64 go build -ldflags="$(LDFLAGS)" -o dnschecker.mac-arm64 .

lin:
	# Linux x64
	GOOS=linux GOARCH=amd64 go build -ldflags="$(LDFLAGS)" -o dnschecker.linux-x64 .
	# For ARM64 Linux
	#GOOS=linux GOARCH=arm64 go build -ldflags="$(LDFLAGS)" -o dnschecker.linux-arm64 .

build:
	go build -ldflags="-X main.version=$(VERSION)" .

test:
	go test -v -race -cover ./...

test-live:
	DNSCHECKER_LIVE_TEST=1 go test -v -run TestLiveDNS_Smoke ./...

zip:
	# Get the current date in YYYYMMDD format
	DATE=$$(date +%Y%m%d); \
	zip -r dnschecker_$${DATE}.zip dnschecker.exe dnschecker.mac* dnschecker.linux* dnschecker.bat dnschecker.command README.md

clean:
	go clean
	rm -f dnschecker
	rm -f dnschecker.exe
	rm -f dnschecker.mac*
	rm -f dnschecker.linux*

help:
	@echo "$${message}"

define message
Usage:
	make <target>

List of targets
	win        : build for Windows/x64
	mac        : build for Mac/arm64
	lin        : build for Linux/x64
	build      : build for local machine
	all        : build for windows, mac, and linux
	test       : run unit, TUI, and local UDP DNS integration tests
	test-live  : run opt-in live DNS smoke test against real OS DNS

Example
	make mac
    -> it'll build binary for macOS

endef
export message
