package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fatih/color"
)

// Package-level compiled regexes.
var (
	// Matches comment lines (starts with # or whitespace).
	commentRegex = regexp.MustCompile(`^#|\s`)

	// Validates a fully qualified domain name.
	fqdnRegex = regexp.MustCompile(`^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$`)
)

// RecordStatus represents the outcome of checking a single DNS configuration line.
type RecordStatus int

const (
	StatusSkipped  RecordStatus = iota // Blank line or comment
	StatusOK                           // Lookup succeeded and matched config value
	StatusError                        // Lookup failed, mismatch, or invalid syntax
	StatusUntested                     // Wildcard or unimplemented/unknown record type
)

func (s RecordStatus) String() string {
	switch s {
	case StatusOK:
		return "OK"
	case StatusError:
		return "Error"
	case StatusUntested:
		return "Untested"
	default:
		return "Skipped"
	}
}

// ConfigLine holds a single non-empty, non-comment line from a DNS config.
type ConfigLine struct {
	LineNumber int
	Raw        string
}

// CheckResult represents the structured result of checking a single DNS record line.
type CheckResult struct {
	Index      int
	LineNumber int
	ConfigLine string
	RecordType string
	LookupName string
	Expected   string
	Actual     []string
	Matched    string
	Status     RecordStatus
	Message    string
	Duration   time.Duration
}

// CheckSummary aggregates all results for a domain check run.
type CheckSummary struct {
	Domain   string
	Results  []CheckResult
	OK       int
	Error    int
	Untested int
	Duration time.Duration
	Canceled bool
}

// Checker verifies Value-domain DNS config lines against a DNSResolver.
type Checker struct {
	Resolver   DNSResolver
	NumWorkers int
}

// NewChecker creates a Checker with the provided DNSResolver.
// If resolver is nil, a default NetResolver is used.
func NewChecker(resolver DNSResolver) *Checker {
	if resolver == nil {
		resolver = NewNetResolver()
	}
	return &Checker{
		Resolver:   resolver,
		NumWorkers: runtime.NumCPU(),
	}
}

// AdjustHostname converts a Value-domain host token into an FQDN for domain.
func AdjustHostname(hostname string, domain string) string {
	hostname = strings.TrimSuffix(hostname, ".")
	domain = strings.TrimSuffix(domain, ".")

	if hostname == "@" || hostname == "" {
		return domain
	}
	if fqdnRegex.MatchString(hostname) {
		return hostname
	}
	return hostname + "." + domain
}

// ParseCheckableLines extracts non-empty, non-comment lines with 1-based line numbers.
func ParseCheckableLines(content string) []ConfigLine {
	var lines []ConfigLine
	scanner := bufio.NewScanner(strings.NewReader(content))
	// Allow long lines (e.g. flattened SPF or DKIM records up to 1MB).
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	lineNum := 0
	for scanner.Scan() {
		lineNum++
		raw := scanner.Text()
		fields := strings.Fields(raw)
		if len(fields) == 0 {
			continue
		}
		if commentRegex.MatchString(fields[0]) {
			continue
		}
		lines = append(lines, ConfigLine{
			LineNumber: lineNum,
			Raw:        raw,
		})
	}
	return lines
}

// CheckLine parses and verifies a single DNS config line.
func (c *Checker) CheckLine(ctx context.Context, line string, lineNum int, domain string) CheckResult {
	start := time.Now()
	domain = strings.TrimSuffix(strings.TrimSpace(domain), ".")
	fields := strings.Fields(line)

	if len(fields) == 0 {
		return CheckResult{LineNumber: lineNum, ConfigLine: line, Status: StatusSkipped}
	}
	if commentRegex.MatchString(fields[0]) {
		return CheckResult{LineNumber: lineNum, ConfigLine: line, Status: StatusSkipped}
	}

	recordType := strings.ToLower(fields[0])
	res := CheckResult{
		LineNumber: lineNum,
		ConfigLine: line,
		RecordType: recordType,
	}

	if len(fields) > 1 && strings.Contains(fields[1], "*") {
		res.Status = StatusUntested
		res.Message = "* (wildcard) used, test manually"
		res.Duration = time.Since(start)
		return res
	}

	switch recordType {
	case "a":
		if len(fields) < 3 {
			res.Status = StatusError
			res.Message = "invalid A record format: expected 'a <host> <ip>'"
		} else {
			c.checkA(ctx, &res, fields[1], fields[2], domain)
		}
	case "cname":
		if len(fields) < 3 {
			res.Status = StatusError
			res.Message = "invalid CNAME record format: expected 'cname <host> <target>'"
		} else {
			c.checkCNAME(ctx, &res, fields[1], fields[2], domain)
		}
	case "mx":
		if len(fields) < 3 || len(fields) > 4 {
			res.Status = StatusError
			res.Message = "invalid MX record format: expected 3 or 4 fields"
		} else {
			c.checkMX(ctx, &res, fields, domain)
		}
	case "txt":
		if len(fields) < 3 {
			res.Status = StatusError
			res.Message = "invalid TXT record format: expected 'txt <host> <value>'"
		} else {
			c.checkTXT(ctx, &res, fields, domain)
		}
	case "ns":
		if len(fields) < 3 {
			res.Status = StatusError
			res.Message = "invalid NS record format: expected 'ns <host> <nameserver>'"
		} else {
			c.checkNS(ctx, &res, fields[1], fields[2], domain)
		}
	case "svr", "srv", "caa", "alias", "aaaa":
		res.Status = StatusUntested
		res.Message = fmt.Sprintf("%s record not yet implemented", recordType)
	default:
		res.Status = StatusUntested
		res.Message = fmt.Sprintf("unsupported record type: %s", recordType)
	}

	res.Duration = time.Since(start)
	return res
}

func (c *Checker) checkA(ctx context.Context, res *CheckResult, inputHost, confValue, domain string) {
	// Config format:
	// a * IP  <skipped as wildcard>
	// a @ IP
	// a subdomain IP
	// a www.subdomain IP -> www.subdomain.<domain>
	trimmedHost := strings.TrimSuffix(inputHost, ".")
	var lookupName string
	if strings.HasPrefix(trimmedHost, "www.") && !strings.HasSuffix(trimmedHost, "."+domain) && trimmedHost != domain {
		// Special case for www.subdomain (e.g. SSL cert validation):
		// AdjustHostname would treat www.subdomain as an FQDN, so append domain explicitly.
		lookupName = trimmedHost + "." + domain
	} else {
		lookupName = AdjustHostname(trimmedHost, domain)
	}

	res.LookupName = lookupName
	res.Expected = confValue

	ips, err := c.Resolver.LookupIP(ctx, lookupName)
	if err != nil {
		res.Status = StatusError
		res.Message = fmt.Sprintf("DNS lookup failed for A record: %v", err)
		return
	}

	for _, ip := range ips {
		ipStr := ip.String()
		res.Actual = append(res.Actual, ipStr)
		if ipStr == confValue {
			res.Matched = ipStr
			res.Status = StatusOK
		}
	}

	if res.Status != StatusOK {
		res.Status = StatusError
		res.Message = fmt.Sprintf("expected %s, got [%s]", confValue, strings.Join(res.Actual, ", "))
	}
}

func (c *Checker) checkCNAME(ctx context.Context, res *CheckResult, inputHost, confValue, domain string) {
	// Config format:
	// cname host FQDN
	var lookupName string
	if strings.Contains(inputHost, domain) {
		lookupName = strings.TrimSuffix(inputHost, ".")
	} else {
		lookupName = AdjustHostname(strings.TrimSuffix(inputHost, "."), domain)
	}

	expected := strings.TrimSuffix(confValue, ".")
	res.LookupName = lookupName
	res.Expected = expected

	cname, err := c.Resolver.LookupCNAME(ctx, lookupName)
	if err != nil {
		res.Status = StatusError
		res.Message = fmt.Sprintf("DNS lookup failed for CNAME record: %v", err)
		return
	}

	res.Actual = []string{cname}
	normalizedActual := strings.TrimSuffix(strings.ToLower(cname), ".")
	normalizedExpected := strings.ToLower(expected)
	adjustedExpected := strings.ToLower(AdjustHostname(expected, domain))

	if normalizedActual == normalizedExpected || normalizedActual == adjustedExpected {
		res.Matched = cname
		res.Status = StatusOK
	} else {
		res.Status = StatusError
		res.Message = fmt.Sprintf("expected %s, got %s", expected, cname)
	}
}

func (c *Checker) checkMX(ctx context.Context, res *CheckResult, configParts []string, domain string) {
	// Value-domain MX config formats:
	// 3 fields: mx @ smtp-server(.)
	// 3 fields: mx smtp-server(.) priority
	// 4 fields: mx smtp-server(.) priority host
	inputHost := configParts[1]
	inputValue := configParts[2]

	var lookupName, expected string
	if len(configParts) == 3 {
		if inputHost == "@" {
			lookupName = domain
			expected = strings.TrimSuffix(inputValue, ".")
		} else {
			lookupName = domain
			expected = strings.TrimSuffix(inputHost, ".")
		}
	} else {
		// 4 fields: configParts[3] is host, configParts[1] is mail server
		lookupName = AdjustHostname(strings.TrimSuffix(configParts[3], "."), domain)
		expected = strings.TrimSuffix(inputHost, ".")
	}

	res.LookupName = lookupName
	res.Expected = expected

	mxRecords, err := c.Resolver.LookupMX(ctx, lookupName)
	if err != nil {
		res.Status = StatusError
		res.Message = fmt.Sprintf("DNS lookup failed for MX record: %v", err)
		return
	}

	for _, mx := range mxRecords {
		host := strings.TrimSuffix(mx.Host, ".")
		res.Actual = append(res.Actual, host)
		if strings.EqualFold(host, expected) {
			res.Matched = host
			res.Status = StatusOK
		}
	}

	if res.Status != StatusOK {
		res.Status = StatusError
		res.Message = fmt.Sprintf("expected %s, got [%s]", expected, strings.Join(res.Actual, ", "))
	}
}

func (c *Checker) checkTXT(ctx context.Context, res *CheckResult, configParts []string, domain string) {
	// Config formats:
	// txt @ v=spf1 array of values
	// txt @ value
	// txt host(.) value...
	// txt x._domainkey value...
	// txt _dmarc value...
	inputHost := configParts[1]
	expected := strings.Join(configParts[2:], " ")

	var lookupName string
	trimmedHost := strings.TrimSuffix(inputHost, ".")
	switch {
	case inputHost == "@":
		lookupName = AdjustHostname(inputHost, domain)
	case strings.Contains(inputHost, domain):
		lookupName = trimmedHost
	case strings.EqualFold(trimmedHost, "_dmarc") || strings.EqualFold(trimmedHost, "dmarc"):
		lookupName = "_dmarc." + domain
	default:
		lookupName = AdjustHostname(trimmedHost, domain)
	}

	res.LookupName = lookupName
	res.Expected = expected

	txtRecords, err := c.Resolver.LookupTXT(ctx, lookupName)
	if err != nil {
		res.Status = StatusError
		res.Message = fmt.Sprintf("DNS lookup failed for TXT record: %v", err)
		return
	}

	for _, txt := range txtRecords {
		res.Actual = append(res.Actual, txt)
		if txt == expected {
			res.Matched = txt
			res.Status = StatusOK
		}
	}

	if res.Status != StatusOK {
		res.Status = StatusError
		res.Message = fmt.Sprintf("expected %q, got %d record(s) with no exact match", expected, len(res.Actual))
	}
}

func (c *Checker) checkNS(ctx context.Context, res *CheckResult, inputHost, confValue, domain string) {
	// Config format:
	// ns subdomain host
	trimmedHost := strings.TrimSuffix(inputHost, ".")
	var lookupName string
	if strings.Contains(trimmedHost, domain) {
		lookupName = trimmedHost
	} else {
		lookupName = AdjustHostname(trimmedHost, domain)
	}

	expected := strings.TrimSuffix(confValue, ".")
	res.LookupName = lookupName
	res.Expected = expected

	nsRecords, err := c.Resolver.LookupNS(ctx, lookupName)
	if err != nil {
		res.Status = StatusError
		res.Message = fmt.Sprintf("DNS lookup failed for NS record: %v", err)
		return
	}

	adjustedExpected := AdjustHostname(expected, domain)
	for _, ns := range nsRecords {
		res.Actual = append(res.Actual, ns.Host)
		trimmedActual := strings.TrimSuffix(ns.Host, ".")
		if strings.EqualFold(trimmedActual, expected) || strings.EqualFold(trimmedActual, adjustedExpected) {
			res.Matched = ns.Host
			res.Status = StatusOK
		}
	}

	if res.Status != StatusOK {
		res.Status = StatusError
		res.Message = fmt.Sprintf("expected %s, got [%s]", expected, strings.Join(res.Actual, ", "))
	}
}

// CheckContent runs DNS checks on all checkable lines in content.
// If parallel is true, checks run concurrently across a worker pool while
// preserving original line order in CheckSummary.Results.
// If onProgress is non-nil, it is called (safely serialized) as each check finishes.
func (c *Checker) CheckContent(ctx context.Context, domain string, content string, parallel bool, onProgress func(CheckResult)) CheckSummary {
	start := time.Now()
	lines := ParseCheckableLines(content)
	summary := CheckSummary{
		Domain:  strings.TrimSuffix(strings.TrimSpace(domain), "."),
		Results: make([]CheckResult, len(lines)),
	}

	if len(lines) == 0 {
		summary.Duration = time.Since(start)
		return summary
	}

	if !parallel {
		completed := 0
		for i, cl := range lines {
			if ctx.Err() != nil {
				summary.Canceled = true
				break
			}
			res := c.CheckLine(ctx, cl.Raw, cl.LineNumber, summary.Domain)
			res.Index = i
			summary.Results[i] = res
			completed++
			tallyResult(&summary, res)
			if onProgress != nil {
				onProgress(res)
			}
		}
		if summary.Canceled {
			summary.Results = summary.Results[:completed]
		}
		summary.Duration = time.Since(start)
		return summary
	}

	// Parallel execution using worker pool.
	workers := c.NumWorkers
	if workers <= 0 {
		workers = runtime.NumCPU()
	}
	if workers > len(lines) {
		workers = len(lines)
	}

	type job struct {
		index int
		line  ConfigLine
	}

	jobs := make(chan job, len(lines))
	for i, cl := range lines {
		jobs <- job{index: i, line: cl}
	}
	close(jobs)

	var (
		wg          sync.WaitGroup
		mu          sync.Mutex
		doneFlags   = make([]bool, len(lines))
		wasCanceled bool
	)

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if ctx.Err() != nil {
					mu.Lock()
					wasCanceled = true
					mu.Unlock()
					return
				}
				res := c.CheckLine(ctx, j.line.Raw, j.line.LineNumber, summary.Domain)
				res.Index = j.index

				mu.Lock()
				summary.Results[j.index] = res
				doneFlags[j.index] = true
				tallyResult(&summary, res)
				if onProgress != nil {
					onProgress(res)
				}
				mu.Unlock()
			}
		}()
	}

	wg.Wait()

	if wasCanceled || ctx.Err() != nil {
		summary.Canceled = true
		filtered := make([]CheckResult, 0, len(lines))
		for i, done := range doneFlags {
			if done {
				filtered = append(filtered, summary.Results[i])
			}
		}
		summary.Results = filtered
	}

	summary.Duration = time.Since(start)
	return summary
}

// CheckFile reads a DNS config file and runs checks on its contents.
func (c *Checker) CheckFile(ctx context.Context, domain string, filename string, parallel bool, onProgress func(CheckResult)) (CheckSummary, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return CheckSummary{}, err
	}
	return c.CheckContent(ctx, domain, string(data), parallel, onProgress), nil
}

func tallyResult(summary *CheckSummary, res CheckResult) {
	switch res.Status {
	case StatusOK:
		summary.OK++
	case StatusError:
		summary.Error++
	case StatusUntested:
		summary.Untested++
	}
}

// FormatResult formats a single CheckResult for standard CLI output.
func FormatResult(res CheckResult) string {
	if res.Status == StatusSkipped {
		return ""
	}
	var out strings.Builder
	out.WriteString("Config : ")
	out.WriteString(res.ConfigLine)
	out.WriteString("\n")

	switch res.Status {
	case StatusUntested:
		out.WriteString(color.YellowString("Untested : %s\n", res.Message))
		out.WriteString("\n")
		return out.String()

	case StatusOK:
		out.WriteString(fmt.Sprintf("Type   : %s\n", res.RecordType))
		out.WriteString(fmt.Sprintf("Name   : %s\n", res.LookupName))
		out.WriteString(fmt.Sprintf("Value  : %s\n", res.Matched))
		out.WriteString(color.GreenString("OK\n"))
		out.WriteString("\n")
		return out.String()

	case StatusError:
		if res.LookupName != "" {
			out.WriteString(fmt.Sprintf("Type   : %s\n", res.RecordType))
			out.WriteString(fmt.Sprintf("Name   : %s\n", res.LookupName))
		}
		if res.Expected != "" {
			out.WriteString(fmt.Sprintf("Expect : %s\n", res.Expected))
		}
		if len(res.Actual) > 0 {
			out.WriteString(fmt.Sprintf("Actual : %s\n", strings.Join(res.Actual, ", ")))
		}
		out.WriteString(color.RedString("Error\n"))
		if res.Message != "" {
			out.WriteString(res.Message + "\n")
		}
		out.WriteString("\n")
		return out.String()
	}

	return ""
}

// FormatSummary formats the CheckSummary footer for standard CLI output.
func FormatSummary(summary CheckSummary) string {
	var out strings.Builder
	out.WriteString("-----------------\n")
	out.WriteString("Summary \n")
	out.WriteString(color.GreenString("OK       : %s\n", strconv.Itoa(summary.OK)))
	out.WriteString(color.RedString("Error    : %s\n", strconv.Itoa(summary.Error)))
	out.WriteString(color.YellowString("Untested : %s\n", strconv.Itoa(summary.Untested)))
	out.WriteString("-----------------\n")
	return out.String()
}

// FormatPlainReport formats a plain-text report (without ANSI codes) suitable for clipboard copy.
func FormatPlainReport(summary CheckSummary) string {
	var out strings.Builder
	out.WriteString(fmt.Sprintf("# dnschecker report: %s\n", summary.Domain))
	out.WriteString(fmt.Sprintf("Summary: OK=%d, Error=%d, Untested=%d (Total=%d, Elapsed=%s)\n\n",
		summary.OK, summary.Error, summary.Untested, len(summary.Results), summary.Duration.Round(time.Millisecond)))

	for _, r := range summary.Results {
		out.WriteString(fmt.Sprintf("[%s] %s\n", r.Status.String(), r.ConfigLine))
		if r.LookupName != "" {
			out.WriteString(fmt.Sprintf("  Type: %s | Name: %s\n", r.RecordType, r.LookupName))
		}
		if r.Status == StatusOK {
			out.WriteString(fmt.Sprintf("  Value: %s\n", r.Matched))
		} else if r.Status == StatusError {
			if r.Expected != "" {
				out.WriteString(fmt.Sprintf("  Expected: %s\n", r.Expected))
			}
			if len(r.Actual) > 0 {
				out.WriteString(fmt.Sprintf("  Actual:   %s\n", strings.Join(r.Actual, ", ")))
			}
			if r.Message != "" {
				out.WriteString(fmt.Sprintf("  Detail:   %s\n", r.Message))
			}
		} else if r.Status == StatusUntested && r.Message != "" {
			out.WriteString(fmt.Sprintf("  Reason: %s\n", r.Message))
		}
	}
	return out.String()
}
