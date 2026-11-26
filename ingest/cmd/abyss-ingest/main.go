// abyss-ingest: offline HAR normalizer emitting abyss.http_message/v1 NDJSON.
//
// It never opens a network connection and never executes anything from the
// input. The command-line contract is identical to the Python reference
// worker (python -I -m abyssinject.passive.worker); see docs/NORMALIZATION.md.
//
// `abyss-ingest version` prints the name and version as one JSON object.
//
// Exit codes: 0 success, 2 invalid input, 3 unsupported format, 4 resource limit,
// 70 internal error (a defect).
package main

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"

	"abyssinject.local/ingest/internal/har"
	"abyssinject.local/ingest/internal/normalize"
	"abyssinject.local/ingest/internal/redact"
	"abyssinject.local/ingest/internal/rules"
)

const (
	ingesterName    = "abyss-ingest-go"
	ingesterVersion = "1.1.0"
	maxReportedSkip = 1000
	exitInput       = 2
	exitUnsupported = 3
	exitLimit       = 4
	// exitInternal reports a defect (a panic). Mirrors EXIT_INTERNAL in passive/worker.py.
	exitInternal = 70
)

var knownFormats = map[string]bool{"har": true, "burp_xml": true, "raw_http": true, "proxy_log": true}

type skipped struct {
	Index  int    `json:"index"`
	Reason string `json:"reason"`
}

type summary struct {
	Contract        string    `json:"contract"`
	Ingester        string    `json:"ingester"`
	IngesterVersion string    `json:"ingester_version"`
	SourceFormat    string    `json:"source_format"`
	EntriesSeen     int       `json:"entries_seen"`
	MessagesEmitted int       `json:"messages_emitted"`
	Skipped         []skipped `json:"skipped"`
	SkippedTotal    int       `json:"skipped_total"`
}

type limitError struct{ msg string }

func (e *limitError) Error() string { return e.msg }

func fail(code int, format string, args ...any) int {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	return code
}

func applyLimits(cpuSeconds, memoryMB int) {
	cpu := uint64(cpuSeconds)
	_ = syscall.Setrlimit(syscall.RLIMIT_CPU, &syscall.Rlimit{Cur: cpu, Max: cpu + 5})
	limit := uint64(memoryMB) * 1024 * 1024
	_ = syscall.Setrlimit(syscall.RLIMIT_AS, &syscall.Rlimit{Cur: limit, Max: limit}) // not enforceable on macOS
	debug.SetMemoryLimit(int64(limit))
}

func readBounded(path string, max int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, &har.InputError{Msg: "file not found: " + path}
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, &har.InputError{Msg: "refusing to follow symbolic link: " + path}
	}
	if !info.Mode().IsRegular() {
		return nil, &har.InputError{Msg: "not a regular file: " + path}
	}
	if info.Size() > max {
		return nil, &limitError{fmt.Sprintf("input is %d bytes; limit is %d", info.Size(), max)}
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, &har.InputError{Msg: err.Error()}
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, &har.InputError{Msg: err.Error()}
	}
	if int64(len(data)) > max {
		return nil, &limitError{"input grew beyond the size limit"}
	}
	return data, nil
}

type result struct {
	msg    *normalize.Message
	reason string
}

func main() {
	defer exitOnPanic()
	os.Exit(run(os.Args[1:]))
}

// exitOnPanic turns a panic into one line and exitInternal. The panic value and stack are
// not printed: they can hold artifact data, and the parent reports stderr to the user.
func exitOnPanic() {
	if r := recover(); r != nil {
		fmt.Fprintln(os.Stderr, "internal error: panic")
		os.Exit(exitInternal)
	}
}

func run(argv []string) int {
	if len(argv) == 1 && argv[0] == "version" {
		// Read by `abyss doctor`; the importer also compares the summary's version.
		fmt.Printf("{\"ingester\":%q,\"ingester_version\":%q}\n", ingesterName, ingesterVersion)
		return 0
	}
	if len(argv) == 0 || argv[0] != "normalize" {
		return fail(exitInput, "usage: abyss-ingest normalize --format har --artifact-id ID --input PATH --rules-dir DIR")
	}
	fs := flag.NewFlagSet("normalize", flag.ContinueOnError)
	format := fs.String("format", "", "source format (only har is implemented in Go)")
	artifactID := fs.String("artifact-id", "", "artifact id")
	input := fs.String("input", "", "input file")
	rulesDir := fs.String("rules-dir", "", "directory holding redaction_rules.json and error_signatures.json")
	fs.String("base-url", "", "accepted for parity; unused for HAR")
	maxInput := fs.Int64("max-input-bytes", 512*1024*1024, "")
	maxDepth := fs.Int("max-json-depth", 128, "")
	maxDisplay := fs.Int("max-display-length", 128, "")
	fs.Int64("max-body-bytes", 32*1024*1024, "accepted for parity; unused for HAR")
	redactEmails := fs.String("redact-emails", "true", "")
	redactIPs := fs.String("redact-ips", "false", "")
	extra := fs.String("extra-sensitive-names", "", "")
	cpuSeconds := fs.Int("cpu-seconds", 300, "")
	memoryMB := fs.Int("memory-mb", 2048, "")
	workers := fs.Int("workers", 1, "")
	if err := fs.Parse(argv[1:]); err != nil {
		return exitInput
	}
	if *artifactID == "" || *input == "" || *rulesDir == "" || *format == "" {
		return fail(exitInput, "--format, --artifact-id, --input and --rules-dir are required")
	}
	for _, b := range []string{*redactEmails, *redactIPs} {
		if b != "true" && b != "false" {
			return fail(exitInput, "boolean flags take true or false")
		}
	}
	applyLimits(*cpuSeconds, *memoryMB)
	if !knownFormats[*format] {
		return fail(exitUnsupported, "unsupported format %s", *format)
	}
	if *format != "har" {
		return fail(exitUnsupported, "format %s is only implemented by the Python reference worker", *format)
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return fail(exitInput, "redaction key missing on stdin")
	}
	key, err := hex.DecodeString(strings.TrimSpace(line))
	if err != nil || len(key) == 0 {
		return fail(exitInput, "redaction key on stdin is not hex")
	}
	redRules, sigs, err := rules.Load(*rulesDir)
	if err != nil {
		return fail(exitInput, "rules: %v", err)
	}
	extraNames := map[string]bool{}
	for _, n := range strings.Split(*extra, ",") {
		if n != "" {
			extraNames[n] = true
		}
	}
	red := redact.New(key, redRules, redact.Settings{
		RedactEmails: *redactEmails == "true", RedactIPs: *redactIPs == "true",
		MaxDisplay: *maxDisplay, Extra: extraNames,
	})
	norm := &normalize.Normalizer{R: red, Signatures: sigs, ArtifactID: *artifactID,
		SourceFormat: "har", MaxJSONDepth: *maxDepth}

	data, err := readBounded(*input, *maxInput)
	var lim *limitError
	if errors.As(err, &lim) {
		return fail(exitLimit, "resource limit: %v", err)
	} else if err != nil {
		return fail(exitInput, "%v", err)
	}
	entries, err := har.Entries(data)
	if err != nil {
		return fail(exitInput, "%v", err)
	}
	data = nil

	out := bufio.NewWriterSize(os.Stdout, 1<<20)
	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)
	sum := summary{Contract: "abyss.ingest_summary/v1", Ingester: ingesterName,
		IngesterVersion: ingesterVersion, SourceFormat: "har", Skipped: []skipped{}}

	n := *workers
	if n < 1 {
		n = 1
	}
	if n > runtime.NumCPU() {
		n = runtime.NumCPU()
	}
	type job struct {
		index int
		res   chan result
	}
	jobs := make(chan job, n*4)
	order := make(chan chan result, n*4)
	for w := 0; w < n; w++ {
		go func() {
			defer exitOnPanic()
			for j := range jobs {
				item := har.ToExchange(j.index, entries[j.index])
				if item.Exchange == nil {
					j.res <- result{reason: item.SkipReason}
					continue
				}
				msg, err := norm.Normalize(item.Exchange)
				var skip *normalize.Skip
				if errors.As(err, &skip) {
					j.res <- result{reason: skip.Reason}
					continue
				}
				j.res <- result{msg: msg}
			}
		}()
	}
	go func() {
		for i := range entries {
			ch := make(chan result, 1)
			order <- ch
			jobs <- job{i, ch}
		}
		close(jobs)
		close(order)
	}()
	index := 0
	for ch := range order {
		r := <-ch
		entries[index] = nil // release memory as we go
		sum.EntriesSeen++
		if r.msg != nil {
			if err := enc.Encode(r.msg); err != nil {
				return fail(exitInput, "write: %v", err)
			}
			sum.MessagesEmitted++
		} else {
			sum.SkippedTotal++
			if len(sum.Skipped) < maxReportedSkip {
				sum.Skipped = append(sum.Skipped, skipped{index, r.reason})
			}
		}
		index++
	}
	if err := enc.Encode(sum); err != nil {
		return fail(exitInput, "write: %v", err)
	}
	if err := out.Flush(); err != nil {
		return fail(exitInput, "write: %v", err)
	}
	return 0
}
