package sig

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// The known-answer vector from the wire contract. The C++ client has exactly
// this tuple to hit, so it is hardcoded here rather than recomputed.
const (
	vectorKid    = "test"
	vectorTime   = int64(1700000000)
	vectorNonce  = "00112233445566778899aabbccddeeff"
	vectorSha256 = "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03"
	vectorSize   = int64(6)
	vectorName   = "a.log"
	vectorSig    = "zt6aTPbTuPJzEUB2OffXHhKhAWJqjV9+hVzPwIZXy74="
)

// vectorKey is the secret 0x00..0x1f.
func vectorKey() []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = byte(i)
	}
	return k
}

func TestCanonical(t *testing.T) {
	want := "v1\ntest\n1700000000\n00112233445566778899aabbccddeeff\n" +
		"5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03\n6\na.log"
	got := Canonical(vectorKid, vectorTime, vectorNonce, vectorSha256, vectorName, vectorSize)
	if got != want {
		t.Fatalf("Canonical() = %q, want %q", got, want)
	}
}

func TestKnownAnswerSignature(t *testing.T) {
	ring := Ring{vectorKid: vectorKey()}
	canonical := Canonical(vectorKid, vectorTime, vectorNonce, vectorSha256, vectorName, vectorSize)
	sig, err := base64.StdEncoding.DecodeString(vectorSig)
	if err != nil {
		t.Fatalf("decode vector signature: %v", err)
	}
	if !Verify(ring, vectorKid, []byte(canonical), sig) {
		t.Fatal("Verify rejected the known-answer signature")
	}
	// And signing the same tuple reproduces it.
	got, ok := Sign(ring, vectorKid, canonical)
	if !ok {
		t.Fatal("Sign reported an unknown key")
	}
	if base64.StdEncoding.EncodeToString(got) != vectorSig {
		t.Fatalf("Sign() = %q, want %q", base64.StdEncoding.EncodeToString(got), vectorSig)
	}
}

func TestVerifyRejects(t *testing.T) {
	ring := Ring{vectorKid: vectorKey()}
	canonical := Canonical(vectorKid, vectorTime, vectorNonce, vectorSha256, vectorName, vectorSize)
	sig, _ := Sign(ring, vectorKid, canonical)

	if Verify(ring, "nope", []byte(canonical), sig) {
		t.Fatal("unknown key id verified")
	}
	if Verify(ring, vectorKid, []byte(canonical+"x"), sig) {
		t.Fatal("tampered canonical string verified")
	}
	bad := append([]byte(nil), sig...)
	bad[0] ^= 0xff
	if Verify(ring, vectorKid, []byte(canonical), bad) {
		t.Fatal("tampered signature verified")
	}
	if Verify(Ring{}, vectorKid, []byte(canonical), sig) {
		t.Fatal("empty ring verified")
	}
}

func TestLoadRing(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "keys.json")
	body, _ := json.Marshal([]map[string]string{
		{"id": "2026-12", "secret": base64.StdEncoding.EncodeToString(vectorKey())},
		{"id": "old", "secret": base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))},
	})
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	ring, err := LoadRing(path)
	if err != nil {
		t.Fatalf("LoadRing: %v", err)
	}
	if len(ring) != 2 {
		t.Fatalf("ring has %d keys, want 2", len(ring))
	}
	sig, ok := Sign(ring, "2026-12", "canonical")
	if !ok || !Verify(ring, "2026-12", []byte("canonical"), sig) {
		t.Fatal("loaded key does not verify")
	}

	for name, content := range map[string]string{
		"empty":     `[]`,
		"bad-b64":   `[{"id":"a","secret":"!!!"}]`,
		"short":     `[{"id":"a","secret":""}]`,
		"no-id":     `[{"id":"","secret":"MDEyMzQ1Njc4OWFiY2RlZg=="}]`,
		"duplicate": `[{"id":"a","secret":"MDEyMzQ1Njc4OWFiY2RlZg=="},{"id":"a","secret":"MDEyMzQ1Njc4OWFiY2RlZg=="}]`,
		"not-json":  `{`,
	} {
		p := filepath.Join(dir, name+".json")
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadRing(p); err == nil {
			t.Fatalf("%s: LoadRing accepted a broken ring", name)
		}
	}
	if _, err := LoadRing(filepath.Join(dir, "missing.json")); err == nil {
		t.Fatal("LoadRing accepted a missing file")
	}
}
