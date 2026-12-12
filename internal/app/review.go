package app

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"html/template"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/2143-Labs/timestone-logs/internal/store"
)

const (
	sessionCookieName = "tsl_session"
	stateCookieName   = "tsl_auth"
	reviewPageSize    = 200
)

// sessionSubject validates the signed session cookie and returns the subject.
func (s *Server) sessionSubject(r *http.Request) (string, bool) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil {
		return "", false
	}
	payloadB64, macB64, ok := strings.Cut(c.Value, ".")
	if !ok {
		return "", false
	}
	payload, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil {
		return "", false
	}
	mac, err := base64.RawURLEncoding.DecodeString(macB64)
	if err != nil {
		return "", false
	}
	want := hmac.New(sha256.New, s.sessionKey)
	want.Write(payload)
	if !hmac.Equal(want.Sum(nil), mac) {
		return "", false
	}
	sub, expStr, ok := strings.Cut(string(payload), "|")
	if !ok || sub == "" {
		return "", false
	}
	exp, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil || s.now().Unix() >= exp {
		return "", false
	}
	return sub, true
}

// sessionCookie is base64(sub|exp) "." base64(HMAC-SHA256(session_key, payload)).
func (s *Server) sessionCookie(sub string) *http.Cookie {
	exp := s.now().Add(24 * time.Hour).Unix()
	payload := []byte(sub + "|" + strconv.FormatInt(exp, 10))
	mac := hmac.New(sha256.New, s.sessionKey)
	mac.Write(payload)
	return &http.Cookie{
		Name:     sessionCookieName,
		Value:    base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)),
		Path:     "/",
		MaxAge:   86400,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	}
}

func expiredCookie(name string) *http.Cookie {
	return &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	}
}

type reviewRow struct {
	ID       string
	Received string
	Filename string
	Size     string
	Sha256   string
	KeyID    string
	IP       string
	Status   string
	Note     string
	Download bool
}

type reviewPage struct {
	Subject    string
	Rows       []reviewRow
	NextBefore string
}

// handleReview is the admin list: newest first, every status, 200 rows a page.
func (s *Server) handleReview(w http.ResponseWriter, r *http.Request) {
	sub, ok := s.sessionSubject(r)
	if !ok {
		http.Redirect(w, r, "/auth/login", http.StatusFound)
		return
	}
	before := s.now().UTC()
	if raw := r.URL.Query().Get("before"); raw != "" {
		t, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			http.Error(w, "before must be an RFC3339 timestamp", http.StatusBadRequest)
			return
		}
		before = t
	}

	rows, err := s.st.List(r.Context(), before, reviewPageSize)
	if err != nil {
		s.log.Error("review: list failed", "error", err)
		http.Error(w, "database unavailable", http.StatusServiceUnavailable)
		return
	}

	page := reviewPage{Subject: sub, Rows: make([]reviewRow, 0, len(rows))}
	for _, rec := range rows {
		row := reviewRow{
			ID:       rec.ID,
			Received: rec.ReceivedAt.Local().Format("2006-01-02 15:04:05"),
			Filename: derefStr(rec.Filename),
			Size:     humanSize(derefInt64(rec.SizeBytes)),
			Sha256:   derefStr(rec.Sha256),
			KeyID:    derefStr(rec.KeyID),
			IP:       derefStr(rec.RemoteIP),
			Status:   rec.Status,
		}
		switch rec.Status {
		case "rejected":
			row.Note = derefStr(rec.RejectReason)
		case "failed":
			row.Note = derefStr(rec.LastError)
		case "spooled", "shipped":
			row.Download = rec.Filename != nil
		}
		page.Rows = append(page.Rows, row)
	}
	if len(rows) == reviewPageSize {
		page.NextBefore = rows[len(rows)-1].ReceivedAt.UTC().Format(time.RFC3339Nano)
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if err := reviewTemplate.Execute(w, page); err != nil {
		s.log.Error("review: render failed", "error", err)
	}
}

// handleFile streams a blob: the spool copy while it exists, else the S3
// object, else 410 for a row that never produced a blob.
func (s *Server) handleFile(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.sessionSubject(r); !ok {
		http.Redirect(w, r, "/auth/login", http.StatusFound)
		return
	}
	rec, err := s.st.Get(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.log.Error("file: get failed", "error", err)
		http.Error(w, "database unavailable", http.StatusServiceUnavailable)
		return
	}
	name := derefStr(rec.Filename)
	if name == "" {
		http.Error(w, "no blob for this upload", http.StatusGone)
		return
	}

	if f, err := os.Open(s.spool.Path(rec.ID, name, rec.ReceivedAt)); err == nil {
		defer f.Close()
		size := int64(-1)
		if info, err := f.Stat(); err == nil {
			size = info.Size()
		}
		writeAttachment(w, name, size, f)
		return
	}

	if rec.ObjectKey != nil && s.s3 != nil {
		body, size, err := s.s3.Get(r.Context(), *rec.ObjectKey)
		if err == nil {
			defer body.Close()
			writeAttachment(w, name, size, body)
			return
		}
		s.log.Error("file: s3 get failed", "id", rec.ID, "key", *rec.ObjectKey, "error", err)
		http.Error(w, "blob storage unavailable", http.StatusBadGateway)
		return
	}

	http.Error(w, "no blob for this upload", http.StatusGone)
}

func writeAttachment(w http.ResponseWriter, name string, size int64, body io.Reader) {
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Disposition", `attachment; filename="`+cleanName(name)+`"`)
	if size >= 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	}
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, body)
}

var reviewTemplate = template.Must(template.New("review").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>timestone log review</title>
<style>
body{font:14px/1.45 system-ui,sans-serif;margin:1.5rem;color:#1a1a1a}
h1{font-size:1.25rem;margin:0 0 .25rem}
p.bar{margin:.25rem 0 1rem;color:#555}
table{border-collapse:collapse;width:100%}
th,td{text-align:left;padding:.35rem .5rem;border-bottom:1px solid #e3e3e3;vertical-align:top}
th{font-size:.8rem;text-transform:uppercase;letter-spacing:.04em;color:#666}
td.sha{font-family:ui-monospace,monospace;font-size:.75rem;color:#666;max-width:16rem;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.status{font-weight:600}
.s-rejected .status{color:#a33}.s-failed .status{color:#a33}.s-spooled .status{color:#a60}.s-shipped .status{color:#276}
.note{color:#a33}
</style>
</head>
<body>
<h1>timestone log review</h1>
<p class="bar">{{.Subject}} · <form method="post" action="/auth/logout" style="display:inline"><button type="submit">sign out</button></form></p>
<table>
<thead><tr><th>received</th><th>name</th><th>size</th><th>status</th><th>key</th><th>ip</th><th>sha256</th><th></th></tr></thead>
<tbody>
{{range .Rows}}
<tr class="s-{{.Status}}">
<td>{{.Received}}</td>
<td>{{.Filename}}</td>
<td>{{.Size}}</td>
<td><span class="status">{{.Status}}</span>{{if .Note}} <span class="note">{{.Note}}</span>{{end}}</td>
<td>{{.KeyID}}</td>
<td>{{.IP}}</td>
<td class="sha">{{.Sha256}}</td>
<td>{{if .Download}}<a href="/file/{{.ID}}">download</a>{{end}}</td>
</tr>
{{else}}
<tr><td colspan="8">No uploads yet.</td></tr>
{{end}}
</tbody>
</table>
{{if .NextBefore}}<p><a href="/?before={{.NextBefore}}">older &rarr;</a></p>{{end}}
</body>
</html>
`))
