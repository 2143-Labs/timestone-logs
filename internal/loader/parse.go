package loader

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/2143-Labs/timestone-logs/internal/store"
)

// The crash grammar is upstream's UMVC3Hook/code/exception.cpp: the
// capture-started preamble, the full header, the register dump, ResolveAddress
// ("0x%016llX  module+0x%llX" or "<no module>"), the unwind backtrace and the
// loaded characters. Upstream's sanitizer rewrites names, ids, paths and
// addresses of people, never hex addresses, so nothing here depends on the
// rewritten fields.
var (
	crashHeaderRE  = regexp.MustCompile(`(?m)^=== UMVC3Hook crash`)
	captureStarted = "=== UMVC3Hook crash capture started ==="
	versionRE      = regexp.MustCompile(`(?m)^TIMESTONE_VERSION=(\S+)`)
	commitRE       = regexp.MustCompile(`(?m)^commit=(\S+(?: \(dirty\))?)`)
	reasonRE       = regexp.MustCompile(`(?m)^reason=(.*)$`)
	codeRE         = regexp.MustCompile(`code=(0x[0-9A-Fa-f]{8})`)
	faultRE        = regexp.MustCompile(`(?m)^fault: (?:0x[0-9A-Fa-f]+\s+)?(?:([^\s+]+)\+0x([0-9A-Fa-f]+)|<no module>)`)
	frameRE        = regexp.MustCompile(`^\s+#\d+: (.+)$`)
	registerRE     = regexp.MustCompile(`\b(R[A-Z0-9]{1,2}) ?=0x([0-9A-Fa-f]{16})`)
)

const maxFrames = 64

// ParseCrash extracts the facts of the last complete crash block, falling
// back to the last capture-started preamble when the full block never made
// it to disk.
func ParseCrash(body []byte) (store.CrashFacts, error) {
	text := strings.ReplaceAll(string(body), "\r\n", "\n")
	starts := crashHeaderRE.FindAllStringIndex(text, -1)
	if len(starts) == 0 {
		return store.CrashFacts{}, errors.New("no crash header")
	}
	blocks := make([]string, len(starts))
	for i, s := range starts {
		end := len(text)
		if i+1 < len(starts) {
			end = starts[i+1][0]
		}
		blocks[i] = text[s[0]:end]
	}
	block := ""
	for i := len(blocks) - 1; i >= 0; i-- {
		if !strings.HasPrefix(blocks[i], captureStarted) {
			block = blocks[i]
			break
		}
	}
	if block == "" {
		block = blocks[len(blocks)-1]
	}

	var f store.CrashFacts
	f.VersionBody = firstGroup(versionRE, block)
	f.Commit = firstGroup(commitRE, block)
	f.Reason = strings.TrimSpace(firstGroup(reasonRE, block))
	f.Code = firstGroup(codeRE, block)
	if m := faultRE.FindStringSubmatch(block); m != nil && m[1] != "" {
		if off, err := strconv.ParseInt(m[2], 16, 64); err == nil {
			f.Module, f.ModuleOffset = m[1], off
		}
	}
	for _, m := range registerRE.FindAllStringSubmatch(block, -1) {
		if f.Registers == nil {
			f.Registers = map[string]string{}
		}
		if _, seen := f.Registers[m[1]]; !seen {
			f.Registers[m[1]] = m[2]
		}
	}

	lines := strings.Split(block, "\n")
	for i := 0; i < len(lines); i++ {
		switch strings.TrimSpace(lines[i]) {
		case "unwind backtrace:":
			for i+1 < len(lines) {
				m := frameRE.FindStringSubmatch(lines[i+1])
				if m == nil {
					break
				}
				i++
				if len(f.Backtrace) < maxFrames {
					f.Backtrace = append(f.Backtrace, strings.TrimSpace(m[1]))
				}
			}
		case "loaded characters:":
			var chars []string
			for i+1 < len(lines) && strings.HasPrefix(lines[i+1], "  ") {
				i++
				chars = append(chars, strings.TrimSpace(lines[i]))
			}
			f.LoadedCharacters = strings.Join(chars, "\n")
		}
	}
	return f, nil
}

// The session grammar is upstream's environment_log.cpp and the Log Start
// marker in dllmain.cpp.
var (
	cpuRE      = regexp.MustCompile(`Environment: processor "([^"]*)"`)
	coresRE    = regexp.MustCompile(`logical cores=(\d+)`)
	memoryRE   = regexp.MustCompile(`memory=(\d+) MB`)
	windowsRE  = regexp.MustCompile(`Environment: Windows (\d+\.\d+ build \d+)`)
	powerRE    = regexp.MustCompile(`Environment: power source=(\S+)`)
	startRE    = regexp.MustCompile(`=== UMVC3Hook Log Start (\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3})`)
	anyVerRE   = regexp.MustCompile(`TIMESTONE_VERSION=(\S+)`)
	errorRE    = regexp.MustCompile(`(?i)\b(error|failed)\b`)
	maxErrors  = 200
	maxErrLine = 300
)

// ParseSession extracts what a session log says about the machine and run. It
// never fails on content: an empty body gives zero facts.
func ParseSession(body []byte) (store.SessionFacts, error) {
	text := string(body)
	var f store.SessionFacts
	f.CPU = firstGroup(cpuRE, text)
	f.LogicalCores = atoi(firstGroup(coresRE, text))
	f.MemoryMB = atoi(firstGroup(memoryRE, text))
	f.WindowsBuild = firstGroup(windowsRE, text)
	f.PowerSource = firstGroup(powerRE, text)
	f.VersionBody = firstGroup(anyVerRE, text)
	// The player's local wall clock; the zone is unknown, so it is stored as UTC.
	if raw := firstGroup(startRE, text); raw != "" {
		if t, err := time.Parse("2006-01-02 15:04:05.000", raw); err == nil {
			f.StartedAt = &t
		}
	}
	f.LineCount = strings.Count(text, "\n")
	for line := range strings.SplitSeq(text, "\n") {
		if len(f.ErrorLines) == maxErrors {
			break
		}
		if errorRE.MatchString(line) {
			line = strings.TrimRight(line, "\r")
			if len(line) > maxErrLine {
				line = line[:maxErrLine]
			}
			f.ErrorLines = append(f.ErrorLines, line)
		}
	}
	return f, nil
}

func firstGroup(re *regexp.Regexp, s string) string {
	if m := re.FindStringSubmatch(s); m != nil {
		return m[1]
	}
	return ""
}

func atoi(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}
