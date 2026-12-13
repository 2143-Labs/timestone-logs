package app

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/2143-Labs/timestone-logs/internal/sig"
	"github.com/2143-Labs/timestone-logs/internal/store"
)

// uploadHeaders is the signed part of a request.
type uploadHeaders struct {
	kid   string
	unix  int64
	nonce string
	sha   string
	size  int64
	name  string
	sig   []byte
}

// rejection is a refused upload: the status, the reject_reason row value and
// the response body.
type rejection struct {
	status int
	reason string
	msg    string
}

type uploadResponse struct {
	ID     string `json:"id"`
	Sha256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

func constantTimeEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// handleUpload is the signed ingest endpoint.
func (s *Server) handleUpload(w http.ResponseWriter, r *http.Request) {
	now := s.now()
	ip := clientIP(r)

	if ok, wait := s.limiter.allow(ip, now); !ok {
		w.Header().Set("Retry-After", retryAfterSeconds(wait))
		http.Error(w, "too many uploads", http.StatusTooManyRequests)
		return
	}

	id, err := newUUID()
	if err != nil {
		s.log.Error("upload: cannot mint an id", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	rec := store.Rec{
		ID:         id,
		ReceivedAt: now,
		RemoteIP:   forwardedIP(r),
		Status:     "rejected",
	}

	var h uploadHeaders
	h.kid = strings.TrimSpace(r.Header.Get("X-Timestone-Key"))
	rec.KeyID = strPtr(h.kid)
	if _, known := s.ring[h.kid]; h.kid == "" || !known {
		s.rejectUpload(w, rec, rejection{http.StatusUnauthorized, "unknown-key", "unknown key"})
		return
	}

	unix, err := strconv.ParseInt(strings.TrimSpace(r.Header.Get("X-Timestone-Time")), 10, 64)
	if err != nil {
		s.rejectUpload(w, rec, rejection{http.StatusBadRequest, "bad-time", "X-Timestone-Time is not a unix timestamp"})
		return
	}
	h.unix = unix

	h.nonce = strings.ToLower(strings.TrimSpace(r.Header.Get("X-Timestone-Nonce")))
	if !isHex(h.nonce, 32) {
		s.rejectUpload(w, rec, rejection{http.StatusBadRequest, "bad-signature", "X-Timestone-Nonce is not 32 hex characters"})
		return
	}

	h.sha = strings.ToLower(strings.TrimSpace(r.Header.Get("X-Timestone-Sha256")))
	rec.Sha256 = strPtr(h.sha)
	if !isHex(h.sha, 64) {
		s.rejectUpload(w, rec, rejection{http.StatusBadRequest, "bad-digest", "X-Timestone-Sha256 is not 64 hex characters"})
		return
	}

	size, err := strconv.ParseInt(strings.TrimSpace(r.Header.Get("X-Timestone-Size")), 10, 64)
	if err != nil || size < 0 {
		s.rejectUpload(w, rec, rejection{http.StatusBadRequest, "bad-digest", "X-Timestone-Size is not a byte count"})
		return
	}
	h.size = size
	rec.SizeBytes = &size

	name, err := url.PathUnescape(r.Header.Get("X-Timestone-Name"))
	if err != nil || strings.TrimSpace(name) == "" {
		s.rejectUpload(w, rec, rejection{http.StatusBadRequest, "bad-name", "X-Timestone-Name is missing or not percent-encoded"})
		return
	}
	h.name = name
	rec.Filename = &name

	signature, err := base64.StdEncoding.DecodeString(strings.TrimSpace(r.Header.Get("X-Timestone-Signature")))
	if err != nil {
		s.rejectUpload(w, rec, rejection{http.StatusUnauthorized, "bad-signature", "X-Timestone-Signature is not base64"})
		return
	}
	h.sig = signature

	canonical := sig.Canonical(h.kid, h.unix, h.nonce, h.sha, h.name, h.size)
	if !sig.Verify(s.ring, h.kid, []byte(canonical), h.sig) {
		s.rejectUpload(w, rec, rejection{http.StatusUnauthorized, "bad-signature", "signature does not verify"})
		return
	}

	// 900 s tolerates a game PC's clock; the nonce, not the clock, blocks a replay.
	if skew := now.Unix() - h.unix; skew > 900 || skew < -900 {
		s.rejectUpload(w, rec, rejection{http.StatusBadRequest, "bad-time", "X-Timestone-Time is more than 900 seconds from now"})
		return
	}
	if !allowedName(h.name) {
		s.rejectUpload(w, rec, rejection{http.StatusUnsupportedMediaType, "bad-name", "only .log, .txt, .zip and .gz uploads are accepted"})
		return
	}
	if h.size > s.cfg.MaxUploadBytes {
		s.rejectUpload(w, rec, rejection{http.StatusRequestEntityTooLarge, "too-large", "file exceeds MAX_UPLOAD_BYTES"})
		return
	}
	if !s.nonces.take(h.kid+":"+h.nonce, now) {
		// No row: a flood of replays must not fill the table.
		w.Header().Set("Retry-After", "900")
		http.Error(w, "nonce already used", http.StatusTooManyRequests)
		return
	}
	if !s.spool.HasRoom(h.size) {
		s.rejectUpload(w, rec, rejection{http.StatusInsufficientStorage, "spool-full", "spool is full"})
		return
	}

	rev, rej := s.receive(w, r, h)
	if rej != nil {
		s.rejectUpload(w, rec, *rej)
		return
	}

	final, err := s.spool.Commit(rev.tempPath, rec.ID, h.name, rec.ReceivedAt)
	if err != nil {
		os.Remove(rev.tempPath)
		status, reason := spoolStatus(err)
		s.rejectUpload(w, rec, rejection{status, reason, "could not commit the upload"})
		return
	}

	rec.Status = "spooled"
	rec.Meta = rev.meta
	if err := s.st.Insert(r.Context(), rec); err != nil {
		s.spool.Drop(final)
		s.log.Error("upload: insert failed", "id", rec.ID, "error", err)
		http.Error(w, "database unavailable", http.StatusServiceUnavailable)
		return
	}

	s.log.Info("upload accepted", "id", rec.ID, "size", rev.size, "key", h.kid, "ip", ip)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(uploadResponse{ID: rec.ID, Sha256: rev.sha, Size: rev.size})
}

// rejectUpload records a rejected row best-effort and answers the client. A
// failed insert never changes the response.
func (s *Server) rejectUpload(w http.ResponseWriter, rec store.Rec, rej rejection) {
	rec.Status = "rejected"
	reason := rej.reason
	rec.RejectReason = &reason

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.st.Insert(ctx, rec); err != nil {
		s.log.Error("upload: rejected row not stored", "id", rec.ID, "reason", rej.reason, "error", err)
	}
	http.Error(w, rej.msg, rej.status)
}

// received is the outcome of streaming a body to the spool.
type received struct {
	tempPath string
	size     int64
	sha      string
	meta     []byte
}

// receive streams the request body to a temp spool file while hashing it. The
// hash covers the multipart `file` part only, not the boundaries or meta.
func (s *Server) receive(w http.ResponseWriter, r *http.Request, h uploadHeaders) (received, *rejection) {
	f, tempPath, err := s.spool.Create()
	if err != nil {
		status, reason := spoolStatus(err)
		s.log.Error("upload: cannot open a spool file", "error", err)
		return received{}, &rejection{status, reason, "could not open the spool"}
	}
	keep := false
	defer func() {
		f.Close()
		if !keep {
			os.Remove(tempPath)
		}
	}()

	hsh := sha256.New()
	var written int64
	var meta []byte

	isMultipart := strings.HasPrefix(strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type"))), "multipart/form-data")
	if isMultipart {
		// The file cap is enforced on the declared size and re-checked against
		// the stream; this bound only keeps a runaway body off the disk.
		r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxUploadBytes+1<<20)
		mr, err := r.MultipartReader()
		if err != nil {
			return received{}, &rejection{http.StatusBadRequest, "bad-digest", "malformed multipart body"}
		}
		files := 0
		for {
			part, err := mr.NextPart()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return received{}, mapBodyErr(err)
			}
			switch part.FormName() {
			case "file":
				files++
				if files > 1 {
					return received{}, &rejection{http.StatusBadRequest, "bad-digest", "more than one file part"}
				}
				n, err := io.Copy(io.MultiWriter(f, hsh), part)
				if err != nil {
					return received{}, mapBodyErr(err)
				}
				written = n
			case "meta":
				b, err := io.ReadAll(io.LimitReader(part, 1<<20))
				if err != nil {
					return received{}, mapBodyErr(err)
				}
				meta = b
			default:
				if _, err := io.Copy(io.Discard, part); err != nil {
					return received{}, mapBodyErr(err)
				}
			}
		}
		if files != 1 {
			return received{}, &rejection{http.StatusBadRequest, "bad-digest", "no file part"}
		}
	} else {
		r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxUploadBytes)
		n, err := io.Copy(io.MultiWriter(f, hsh), r.Body)
		if err != nil {
			return received{}, mapBodyErr(err)
		}
		written = n
	}

	if err := f.Sync(); err != nil {
		status, reason := spoolStatus(err)
		s.log.Error("upload: spool flush failed", "error", err)
		return received{}, &rejection{status, reason, "could not flush the spool file"}
	}
	if written != h.size {
		return received{}, &rejection{http.StatusBadRequest, "bad-digest", "body size does not match X-Timestone-Size"}
	}
	digest := hex.EncodeToString(hsh.Sum(nil))
	if digest != h.sha {
		return received{}, &rejection{http.StatusBadRequest, "bad-digest", "body digest does not match X-Timestone-Sha256"}
	}
	if len(meta) > 0 && !json.Valid(meta) {
		return received{}, &rejection{http.StatusBadRequest, "bad-digest", "the meta part is not valid JSON"}
	}
	keep = true
	return received{tempPath: tempPath, size: written, sha: digest, meta: meta}, nil
}

func mapBodyErr(err error) *rejection {
	var maxErr *http.MaxBytesError
	switch {
	case errors.As(err, &maxErr):
		return &rejection{http.StatusRequestEntityTooLarge, "too-large", "file exceeds MAX_UPLOAD_BYTES"}
	case errors.Is(err, syscall.ENOSPC), errors.Is(err, syscall.EDQUOT):
		return &rejection{http.StatusInsufficientStorage, "spool-full", "spool is full"}
	default:
		return &rejection{http.StatusBadRequest, "bad-digest", "could not read the request body"}
	}
}

// nonceSet remembers upload nonces for a window so a captured request cannot be
// replayed. It is in memory: one replica, one process.
type nonceSet struct {
	mu     sync.Mutex
	window time.Duration
	seen   map[string]time.Time
}

func newNonceSet(window time.Duration) *nonceSet {
	return &nonceSet{window: window, seen: make(map[string]time.Time)}
}

// take records key and reports whether it was unused.
func (n *nonceSet) take(key string, now time.Time) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.seen) > 4096 {
		for k, t := range n.seen {
			if now.Sub(t) >= n.window || now.Before(t) {
				delete(n.seen, k)
			}
		}
	}
	if t, ok := n.seen[key]; ok && now.Sub(t) < n.window && !now.Before(t) {
		return false
	}
	n.seen[key] = now
	return true
}

// ipLimiter is the per-client-IP upload budget: a minute and an hour bucket.
type ipLimiter struct {
	mu        sync.Mutex
	perMinute int
	perHour   int
	clients   map[string]*ipCounters
}

type ipCounters struct {
	minuteStart time.Time
	minute      int
	hourStart   time.Time
	hour        int
}

func newIPLimiter(perMinute, perHour int) *ipLimiter {
	return &ipLimiter{perMinute: perMinute, perHour: perHour, clients: make(map[string]*ipCounters)}
}

// allow consumes one upload from ip's budget, or reports how long to wait.
func (l *ipLimiter) allow(ip string, now time.Time) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.clients) > 10000 {
		for k, c := range l.clients {
			if now.Sub(c.minuteStart) >= 2*time.Hour {
				delete(l.clients, k)
			}
		}
	}
	c := l.clients[ip]
	if c == nil {
		c = &ipCounters{minuteStart: now.Truncate(time.Minute), hourStart: now.Truncate(time.Hour)}
		l.clients[ip] = c
	}
	if !now.Before(c.minuteStart.Add(time.Minute)) {
		c.minuteStart = now.Truncate(time.Minute)
		c.minute = 0
	}
	if !now.Before(c.hourStart.Add(time.Hour)) {
		c.hourStart = now.Truncate(time.Hour)
		c.hour = 0
	}
	if c.minute >= l.perMinute {
		return false, c.minuteStart.Add(time.Minute).Sub(now)
	}
	if c.hour >= l.perHour {
		return false, c.hourStart.Add(time.Hour).Sub(now)
	}
	c.minute++
	c.hour++
	return true, 0
}
