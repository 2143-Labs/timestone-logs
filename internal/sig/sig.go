package sig

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
)

// Ring maps a key id to its raw HMAC secret. Several ids may be live at once:
// the client sends X-Timestone-Key to pick one, so an old key keeps working
// until its entry is dropped from the ring.
type Ring map[string][]byte

type ringEntry struct {
	ID     string `json:"id"`
	Secret string `json:"secret"`
}

// LoadRing reads a JSON array of {"id","secret"} objects. The secret is
// base64-standard encoded, the same encoding the generator writes.
func LoadRing(path string) (Ring, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("sig: read key ring: %w", err)
	}
	var entries []ringEntry
	if err := json.Unmarshal(b, &entries); err != nil {
		return nil, fmt.Errorf("sig: parse key ring %s: %w", path, err)
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("sig: key ring %s holds no keys", path)
	}
	ring := make(Ring, len(entries))
	for _, e := range entries {
		if e.ID == "" {
			return nil, fmt.Errorf("sig: key ring %s has an entry with an empty id", path)
		}
		secret, err := base64.StdEncoding.DecodeString(e.Secret)
		if err != nil {
			return nil, fmt.Errorf("sig: key ring %s: key %q: secret is not base64: %w", path, e.ID, err)
		}
		if len(secret) < 16 {
			return nil, fmt.Errorf("sig: key ring %s: key %q: secret is %d bytes, want at least 16", path, e.ID, len(secret))
		}
		if _, dup := ring[e.ID]; dup {
			return nil, fmt.Errorf("sig: key ring %s: duplicate key id %q", path, e.ID)
		}
		ring[e.ID] = secret
	}
	return ring, nil
}

// Sign computes the signature over canonical with the key named by kid. It is
// the server-side counterpart of Verify and is what tests and tooling use to
// produce a valid request.
func Sign(ring Ring, kid, canonical string) ([]byte, bool) {
	secret, ok := ring[kid]
	if !ok {
		return nil, false
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(canonical))
	return mac.Sum(nil), true
}

// Verify reports whether sig is a valid HMAC-SHA256 of canonical under the key
// named by kid. An unknown kid is never valid.
func Verify(ring Ring, kid string, canonical, sig []byte) bool {
	secret, ok := ring[kid]
	if !ok {
		return false
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(canonical))
	return hmac.Equal(mac.Sum(nil), sig)
}
