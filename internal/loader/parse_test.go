package loader

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/2143-Labs/timestone-logs/internal/store"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	return b
}

func TestParseCrashFullBlock(t *testing.T) {
	f, err := ParseCrash(bytes.NewReader(fixture(t, "crash.log")))
	if err != nil {
		t.Fatalf("ParseCrash: %v", err)
	}
	if f.VersionBody != "0.6.100" || f.Commit != "abc1234" || f.Reason != "Windows exception" {
		t.Fatalf("header = %+v", f)
	}
	if f.Code != "0xC000001D" {
		t.Fatalf("code = %q", f.Code)
	}
	if f.Module != "d3d9.dll" || f.ModuleOffset != 0x3FB124 {
		t.Fatalf("fault = %q+0x%X", f.Module, f.ModuleOffset)
	}
	if len(f.Backtrace) != 3 || f.Backtrace[1] != "0x00007FF800000001  <no module>" {
		t.Fatalf("backtrace = %q", f.Backtrace)
	}
	if f.Registers["R8"] != "0000000000000006" || f.Registers["RIP"] != "00007FF812345678" || len(f.Registers) != 17 {
		t.Fatalf("registers = %v", f.Registers)
	}
	if want := "team=0 slot=0 object=0x00007FF80000AAAA dti=\"chr/ryu\"\nteam=1 slot=1 object=0x00007FF80000BBBB dti=<unavailable>"; f.LoadedCharacters != want {
		t.Fatalf("loaded characters = %q", f.LoadedCharacters)
	}
	// The full block wins over the capture-started preamble.
	if f.LoadedCharacters == "" {
		t.Fatal("parsed the capture-started block instead of the full one")
	}
}

func TestParseCrashCaptureStartedOnly(t *testing.T) {
	body := []byte("=== UMVC3Hook crash capture started ===\nTIMESTONE_VERSION=0.6.99\nreason=Windows exception\ncommit=deadbee code=0xC0000005 exception=0x1 thread=2 rip=0x0 rsp=0x0\n")
	f, err := ParseCrash(bytes.NewReader(body))
	if err != nil {
		t.Fatalf("ParseCrash: %v", err)
	}
	if f.Code != "0xC0000005" || f.VersionBody != "0.6.99" || f.Commit != "deadbee" {
		t.Fatalf("facts = %+v", f)
	}
	if f.Registers != nil || f.Module != "" {
		t.Fatalf("facts = %+v", f)
	}
}

func TestParseCrashNoHeader(t *testing.T) {
	if _, err := ParseCrash(bytes.NewReader([]byte("Environment: Windows 10.0 build 1\n"))); err == nil {
		t.Fatal("want an error for a body with no crash header")
	}
}

func TestParseCrashDirtyCommitAndNoModule(t *testing.T) {
	body := []byte("=== UMVC3Hook crash 2026-12-13 00:00:00.000 ===\ncommit=abc1234 (dirty)\nreason=w\ncode=0xC0000005 exception=0x1 thread=1\nfault: 0x0000000000000000  <no module>\n")
	f, err := ParseCrash(bytes.NewReader(body))
	if err != nil {
		t.Fatalf("ParseCrash: %v", err)
	}
	if f.Commit != "abc1234 (dirty)" {
		t.Fatalf("commit = %q", f.Commit)
	}
	if f.Module != "" || f.ModuleOffset != 0 || Signature(&f) != "" {
		t.Fatalf("no-module facts = %+v", f)
	}
}

func TestParseSession(t *testing.T) {
	f, err := ParseSession(bytes.NewReader(fixture(t, "session.log")))
	if err != nil {
		t.Fatalf("ParseSession: %v", err)
	}
	if f.CPU != "AMD Ryzen 9 5900X 12-Core Processor" || f.LogicalCores != 24 || f.MemoryMB != 32716 {
		t.Fatalf("cpu facts = %+v", f)
	}
	if f.WindowsBuild != "10.0 build 26100" || f.PowerSource != "mains" {
		t.Fatalf("env facts = %+v", f)
	}
	want := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	if f.StartedAt == nil || !f.StartedAt.Equal(want) {
		t.Fatalf("started = %v, want %v", f.StartedAt, want)
	}
	if f.LineCount != 7 {
		t.Fatalf("line count = %d", f.LineCount)
	}
	if len(f.ErrorLines) != 1 || f.ErrorLines[0] != "hook init failed to load dinput8.dll" {
		t.Fatalf("error lines = %q", f.ErrorLines)
	}
}

func TestParseSessionEmptyBody(t *testing.T) {
	f, err := ParseSession(nil)
	if err != nil {
		t.Fatalf("ParseSession(nil): %v", err)
	}
	if f.CPU != "" || f.StartedAt != nil || len(f.ErrorLines) != 0 {
		t.Fatalf("facts = %+v", f)
	}
}

// replayHeader builds a synthetic TSRP header from upstream's replay.h layout.
func replayHeader(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, replayHeaderBytes)
	le := binary.LittleEndian
	copy(b, "TSRP")
	copy(b[12:], "0.6.107")
	copy(b[36:], "abc1234")
	started := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	le.PutUint64(b[52:], uint64(started.UnixNano()/100)+116444736000000000)
	le.PutUint32(b[60:], 1800)
	le.PutUint32(b[64:], 1234)
	le.PutUint32(b[72:], 7)
	b[82], b[83], b[84] = 2, 0xFF, 1
	for i, c := range []uint32{1, 21, 30, 0, 2, 35} {
		le.PutUint32(b[90+i*4:], c)
	}
	le.PutUint64(b[278:], 0x0123456789abcdef)
	return b
}

func TestParseReplay(t *testing.T) {
	// Input frames follow the header; the parser must not need them.
	f, err := ParseReplay(bytes.NewReader(append(replayHeader(t), "frames"...)))
	if err != nil {
		t.Fatalf("ParseReplay: %v", err)
	}
	started := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	if f.StartedAt == nil || !f.StartedAt.Equal(started) {
		t.Fatalf("started = %v, want %v", f.StartedAt, started)
	}
	f.StartedAt = nil
	want := store.ReplayFacts{
		Build: "0.6.107", Commit: "abc1234", MatchID: "0123456789abcdef",
		Frames: 1800, DesyncFrame: 1234, EndReason: 2, Winner: 255, LocalSide: 1, GameID: 7,
		Chars: [2][3]int{{1, 21, 30}, {0, 2, 35}},
	}
	if f != want {
		t.Fatalf("facts = %+v, want %+v", f, want)
	}
}

func TestParseReplayOldHeaderHasNoMatchOrStart(t *testing.T) {
	b := replayHeader(t)
	clear(b[278:286])
	clear(b[52:60])
	f, err := ParseReplay(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("ParseReplay: %v", err)
	}
	if f.MatchID != "" || f.StartedAt != nil {
		t.Fatalf("match = %q started = %v, want neither", f.MatchID, f.StartedAt)
	}
}

func TestParseReplayRejectsOtherBodies(t *testing.T) {
	for _, body := range [][]byte{nil, []byte("TSRP"), replayHeader(t)[:383], make([]byte, 384)} {
		if _, err := ParseReplay(bytes.NewReader(body)); err == nil || err.Error() != "no replay header" {
			t.Fatalf("%d-byte body: err = %v, want no replay header", len(body), err)
		}
	}
	// A cut gzip stream is a storage problem, not a missing header.
	gz := gzipBytes(t, replayHeader(t))
	body, err := openBody(io.NopCloser(bytes.NewReader(gz[:len(gz)/2])), "k", 1<<20, 1<<20)
	if err != nil {
		t.Fatalf("openBody: %v", err)
	}
	defer body.Close()
	if _, err := ParseReplay(body); err == nil || !strings.HasPrefix(classifyErr(err).Error(), "bad-gzip:") {
		t.Fatalf("truncated gzip: err = %v, want bad-gzip: ...", err)
	}
}

func TestCharacterName(t *testing.T) {
	for id, want := range map[int]string{-1: "?", 0: "None", 1: "Ryu", 51: "Galactus", 52: "?"} {
		if got := CharacterName(id); got != want {
			t.Fatalf("CharacterName(%d) = %q, want %q", id, got, want)
		}
	}
}

func TestParseKey(t *testing.T) {
	for _, tc := range []struct{ key, kind, version, install, day string }{
		{"crash/0.6.100/2026-12-13/7148ca4a7148ca4a7148ca4a7148ca4a-6f1c2d3e-0000-4000-8000-000000000001.log.gz", "crash", "0.6.100", "7148ca4a7148ca4a7148ca4a7148ca4a", "2026-12-13"},
		{"log/unknown/2026-12-13/anonymous-6f1c2d3e-0000-4000-8000-000000000002.log", "log", "unknown", "anonymous", "2026-12-13"},
		{"log/0.6.99/2026-01-01/0123456789abcdef0123456789abcdef-00000000-0000-4000-8000-000000000003.log", "log", "0.6.99", "0123456789abcdef0123456789abcdef", "2026-01-01"},
		{"log/0.6.107/2026-12-21/5ac21d441b42cc8e6919097e17dc0a72-1855ca22-43cc-473e-b1af-3dc0c8b84e72-auto.log.gz", "log", "0.6.107", "5ac21d441b42cc8e6919097e17dc0a72", "2026-12-21"},
		{"crash/0.6.107/2026-12-19/7148ca4a7148ca4a7148ca4a7148ca4a-6f1c2d3e-0000-4000-8000-000000000004-manual.log.gz", "crash", "0.6.107", "7148ca4a7148ca4a7148ca4a7148ca4a", "2026-12-19"},
		{"crash/0.6.103/2026-12-16/b6f5b35149e936fff43b6a2642496a63-580dabdf-ec5b-4a0d-895b-bf037fda5908.tsr.gz", "crashreplay", "0.6.103", "b6f5b35149e936fff43b6a2642496a63", "2026-12-16"},
		{"desync/0.6.107/2026-12-21/0123456789abcdef-g42-7148ca4a7148ca4a7148ca4a7148ca4a-6f1c2d3e-0000-4000-8000-000000000006-auto.tsr.gz", "desync", "0.6.107", "7148ca4a7148ca4a7148ca4a7148ca4a", "2026-12-21"},
		{"desync/0.6.107/2026-12-21/7148ca4a7148ca4a7148ca4a7148ca4a-6f1c2d3e-0000-4000-8000-000000000007.tsr", "desync", "0.6.107", "7148ca4a7148ca4a7148ca4a7148ca4a", "2026-12-21"},
	} {
		kind, version, install, day, err := ParseKey(tc.key)
		if err != nil {
			t.Fatalf("ParseKey(%q): %v", tc.key, err)
		}
		if kind != tc.kind || version != tc.version || install != tc.install || day.Format("2006-01-02") != tc.day {
			t.Fatalf("ParseKey(%q) = %s %s %s %s", tc.key, kind, version, install, day.Format("2006-01-02"))
		}
	}
	for _, bad := range []string{
		"logs/2026/12/13/crash.log.gz", // the retired HMAC path, deliberately unindexed
		"crash/0.6.100/2026-12-13/noid-uuid.log",
		"crash/0.6.100/2026-13-13/7148ca4a7148ca4a7148ca4a7148ca4a-6f1c2d3e-0000-4000-8000-000000000001.log",
		"other/0.6.100/2026-12-13/7148ca4a7148ca4a7148ca4a7148ca4a-6f1c2d3e-0000-4000-8000-000000000001.log",
		"desync/0.6.107/2026-12-21/7148ca4a7148ca4a7148ca4a7148ca4a-6f1c2d3e-0000-4000-8000-000000000008.log.gz", // a desync is a replay
		"log/0.6.107/2026-12-21/7148ca4a7148ca4a7148ca4a7148ca4a-6f1c2d3e-0000-4000-8000-000000000009.tsr.gz",    // a log is not
		"log/0.6.107/2026-12-21/7148ca4a7148ca4a7148ca4a7148ca4a-6f1c2d3e-0000-4000-8000-00000000000a-manualx.log.gz",
		"",
	} {
		if _, _, _, _, err := ParseKey(bad); err == nil {
			t.Fatalf("ParseKey(%q) accepted a key it must reject", bad)
		}
	}
}

// readBody opens raw with openBody and reads it all; err is the first error
// from either step.
func readBody(raw []byte, rawLimit, maxDec int64) ([]byte, error) {
	body, err := openBody(io.NopCloser(bytes.NewReader(raw)), "k", rawLimit, maxDec)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	return io.ReadAll(body)
}

func TestOpenBody(t *testing.T) {
	plain := fixture(t, "session.log")
	out, err := readBody(plain, 1<<20, 1<<20)
	if err != nil || !bytes.Equal(out, plain) {
		t.Fatalf("plain passthrough: err=%v equal=%v", err, bytes.Equal(out, plain))
	}
	out, err = readBody(fixture(t, "session.log.gz"), 1<<20, 1<<20)
	if err != nil || !bytes.Equal(out, plain) {
		t.Fatalf("gunzip: err=%v equal=%v", err, bytes.Equal(out, plain))
	}
	if _, err := readBody([]byte{0x1f, 0x8b, 0, 0}, 1<<20, 1<<20); err == nil || !strings.HasPrefix(classifyErr(err).Error(), "bad-gzip:") {
		t.Fatalf("truncated gzip: err=%v, want bad-gzip: ...", err)
	}
	if _, err := readBody(gzipBytes(t, make([]byte, 1025)), 1<<20, 1024); err == nil || !strings.Contains(err.Error(), "decompressed body over 1 MiB") {
		t.Fatalf("over-cap body: err=%v, want the cap error", err)
	}
	if _, err := readBody(bytes.Repeat([]byte("a"), 101), 100, 1<<20); !errors.Is(err, errTooLarge) {
		t.Fatalf("over raw limit: err=%v, want too-large", err)
	}
}
