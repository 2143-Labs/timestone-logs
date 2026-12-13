package app

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"html/template"
	"net/http"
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
	ID     string
	Key    string
	Kind   string
	Day    string
	Size   string
	Status string
	Note   string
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
	f := store.Filter{Limit: reviewPageSize}
	if raw := r.URL.Query().Get("before"); raw != "" {
		t, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			http.Error(w, "before must be an RFC3339 timestamp", http.StatusBadRequest)
			return
		}
		f.Before = t
	}

	objs, err := s.st.ListObjects(r.Context(), f)
	if err != nil {
		s.log.Error("review: list failed", "error", err)
		http.Error(w, "database unavailable", http.StatusServiceUnavailable)
		return
	}

	page := reviewPage{Subject: sub, Rows: make([]reviewRow, 0, len(objs))}
	for _, o := range objs {
		row := reviewRow{
			ID:     o.ID,
			Key:    o.Key,
			Kind:   o.Kind,
			Day:    o.Day.Format("2006-01-02"),
			Size:   humanSize(o.SizeBytes),
			Status: o.Status,
		}
		if o.LastError != nil {
			row.Note = *o.LastError
		}
		page.Rows = append(page.Rows, row)
	}
	if len(objs) == reviewPageSize {
		page.NextBefore = objs[len(objs)-1].LastModified.UTC().Format(time.RFC3339Nano)
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if err := reviewTemplate.Execute(w, page); err != nil {
		s.log.Error("review: render failed", "error", err)
	}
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
.s-failed .status{color:#a33}.s-new .status{color:#a60}.s-parsed .status{color:#276}
.note{color:#a33}
</style>
</head>
<body>
<h1>timestone log review</h1>
<p class="bar">{{.Subject}} · <form method="post" action="/auth/logout" style="display:inline"><button type="submit">sign out</button></form></p>
<table>
<thead><tr><th>kind</th><th>day</th><th>key</th><th>size</th><th>status</th></tr></thead>
<tbody>
{{range .Rows}}
<tr class="s-{{.Status}}">
<td>{{.Kind}}</td>
<td>{{.Day}}</td>
<td>{{.Key}}</td>
<td>{{.Size}}</td>
<td><span class="status">{{.Status}}</span>{{if .Note}} <span class="note">{{.Note}}</span>{{end}}</td>
</tr>
{{else}}
<tr><td colspan="5">no objects indexed yet — the logloader runs every 5 minutes</td></tr>
{{end}}
</tbody>
</table>
{{if .NextBefore}}<p><a href="/?before={{.NextBefore}}">older &rarr;</a></p>{{end}}
</body>
</html>
`))
