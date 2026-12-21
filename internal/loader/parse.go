package loader

import (
	"bufio"
	"errors"
	"io"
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
	crashHeader    = "=== UMVC3Hook crash"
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

// eachLine calls fn for each line of r without its trailing "\n". newline is
// true when the line ended with '\n'. A nil reader returns nil.
func eachLine(r io.Reader, fn func(line string, newline bool) error) error {
	if r == nil {
		return nil
	}
	br := bufio.NewReader(r)
	for {
		s, err := br.ReadString('\n')
		if len(s) > 0 {
			newline := strings.HasSuffix(s, "\n")
			if ferr := fn(strings.TrimSuffix(s, "\n"), newline); ferr != nil {
				return ferr
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// ParseCrash extracts the facts of the last complete crash block, falling
// back to the last capture-started preamble when the full block never made
// it to disk. Only the candidate blocks are kept in memory.
func ParseCrash(r io.Reader) (store.CrashFacts, error) {
	var cur strings.Builder
	var lastComplete, lastCapture string
	inBlock := false
	finish := func() {
		if cur.Len() == 0 {
			return
		}
		text := cur.String()
		if strings.HasPrefix(text, captureStarted) {
			lastCapture = text
		} else {
			lastComplete = text
		}
		cur.Reset()
	}
	err := eachLine(r, func(line string, newline bool) error {
		if newline {
			// CRLF line endings read as LF.
			line = strings.TrimSuffix(line, "\r")
		}
		if strings.HasPrefix(line, crashHeader) {
			if inBlock {
				finish()
			}
			inBlock = true
		}
		if inBlock {
			cur.WriteString(line)
			if newline {
				cur.WriteByte('\n')
			}
		}
		return nil
	})
	if err != nil {
		return store.CrashFacts{}, err
	}
	if inBlock {
		finish()
	}
	block := lastComplete
	if block == "" {
		block = lastCapture
	}
	if block == "" {
		return store.CrashFacts{}, errors.New("no crash header")
	}
	return parseCrashBlock(block), nil
}

// parseCrashBlock extracts the facts of one crash block.
func parseCrashBlock(block string) store.CrashFacts {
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
	return f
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

// ParseSession extracts what a session log says about the machine and run,
// one line at a time. Each field takes its first matching line. It never fails
// on content: an empty body gives zero facts.
func ParseSession(r io.Reader) (store.SessionFacts, error) {
	var f store.SessionFacts
	var seenCPU, seenCores, seenMem, seenWin, seenPower, seenVer, seenStart bool
	err := eachLine(r, func(line string, newline bool) error {
		if newline {
			f.LineCount++
		}
		if !seenCPU {
			if m := cpuRE.FindStringSubmatch(line); m != nil {
				seenCPU, f.CPU = true, m[1]
			}
		}
		if !seenCores {
			if m := coresRE.FindStringSubmatch(line); m != nil {
				seenCores, f.LogicalCores = true, atoi(m[1])
			}
		}
		if !seenMem {
			if m := memoryRE.FindStringSubmatch(line); m != nil {
				seenMem, f.MemoryMB = true, atoi(m[1])
			}
		}
		if !seenWin {
			if m := windowsRE.FindStringSubmatch(line); m != nil {
				seenWin, f.WindowsBuild = true, m[1]
			}
		}
		if !seenPower {
			if m := powerRE.FindStringSubmatch(line); m != nil {
				seenPower, f.PowerSource = true, m[1]
			}
		}
		if !seenVer {
			if m := anyVerRE.FindStringSubmatch(line); m != nil {
				seenVer, f.VersionBody = true, m[1]
			}
		}
		if !seenStart {
			if m := startRE.FindStringSubmatch(line); m != nil {
				seenStart = true
				// The player's local wall clock; the zone is unknown, so it is stored as UTC.
				if t, err := time.Parse("2006-01-02 15:04:05.000", m[1]); err == nil {
					f.StartedAt = &t
				}
			}
		}
		if len(f.ErrorLines) < maxErrors && errorRE.MatchString(line) {
			l := strings.TrimRight(line, "\r")
			if len(l) > maxErrLine {
				l = l[:maxErrLine]
			}
			f.ErrorLines = append(f.ErrorLines, l)
		}
		return nil
	})
	if err != nil {
		return f, err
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
