package app

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/2143-Labs/timestone-logs/internal/loader"
	"github.com/2143-Labs/timestone-logs/internal/store"
)

const (
	sessionCookieName = "tsl_session"
	stateCookieName   = "tsl_auth"
	reviewPageSize    = 200
)

// Bucket is the object store the review UI reads bodies from.
type Bucket interface {
	Get(ctx context.Context, key string) (io.ReadCloser, int64, error)
	BucketOK(ctx context.Context) error
}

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
	Kind     string
	Version  string
	Day      string
	Install  string
	FullIDs  string
	Size     string
	Status   string
	Note     string
	Modified string
}

type reviewPage struct {
	Subject    string
	Kind       string
	Rows       []reviewRow
	NextBefore string
}

// requireSession redirects to the sign-in page when the request carries no
// valid session cookie.
func (s *Server) requireSession(w http.ResponseWriter, r *http.Request) (string, bool) {
	sub, ok := s.sessionSubject(r)
	if !ok {
		http.Redirect(w, r, "/auth/login", http.StatusFound)
	}
	return sub, ok
}

// handleReview is the admin list: newest first, every status, 200 rows a page.
func (s *Server) handleReview(w http.ResponseWriter, r *http.Request) {
	sub, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	f := store.Filter{
		Limit:     reviewPageSize,
		Kind:      q.Get("kind"),
		InstallID: q.Get("install"),
		Version:   q.Get("version"),
		Status:    q.Get("status"),
	}
	if raw := q.Get("before"); raw != "" {
		t, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			http.Error(w, "before must be an RFC3339 timestamp", http.StatusBadRequest)
			return
		}
		f.Before = t
	}
	if raw := q.Get("day"); raw != "" {
		d, err := time.Parse("2006-01-02", raw)
		if err != nil {
			http.Error(w, "day must be YYYY-MM-DD", http.StatusBadRequest)
			return
		}
		f.Day = d
	}

	objs, err := s.st.ListObjects(r.Context(), f)
	if err != nil {
		s.log.Error("review: list failed", "error", err)
		http.Error(w, "database unavailable", http.StatusServiceUnavailable)
		return
	}

	page := reviewPage{Subject: sub, Kind: f.Kind, Rows: make([]reviewRow, 0, len(objs))}
	for _, o := range objs {
		row := reviewRow{
			ID:       o.ID,
			Kind:     o.Kind,
			Version:  o.VersionKey,
			Day:      o.Day.Format("2006-01-02"),
			Install:  truncate(o.InstallID, 8),
			FullIDs:  o.InstallID,
			Size:     humanSize(o.SizeBytes),
			Status:   o.Status,
			Modified: o.LastModified.Local().Format("2006-01-02 15:04"),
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

type fact struct{ Name, Value string }

type detailPage struct {
	Subject    string
	Object     store.Object
	Kind       string
	Version    string
	Facts      []fact
	Backtrace  []string
	Registers  []fact
	Loaded     string
	ErrorLines []string
	Note       string
	Analyses   []analysisView
}

type analysisView struct{ Analyzer, Version, Score, Output string }

// handleObject renders one object's facts and analyses.
func (s *Server) handleObject(w http.ResponseWriter, r *http.Request) {
	sub, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if !store.IsUUID(id) {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	o, err := s.st.GetObject(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.log.Error("object: get failed", "id", id, "error", err)
		http.Error(w, "database unavailable", http.StatusServiceUnavailable)
		return
	}

	page := detailPage{Subject: sub, Object: o, Kind: o.Kind, Version: o.VersionKey}
	if o.LastError != nil {
		page.Note = *o.LastError
	}
	switch o.Kind {
	case "crash":
		c, found, err := s.st.GetCrashFacts(ctx, id)
		if err != nil {
			s.log.Error("object: crash facts failed", "id", id, "error", err)
			http.Error(w, "database unavailable", http.StatusServiceUnavailable)
			return
		}
		if found {
			if c.VersionBody != "" {
				page.Version = c.VersionBody
			}
			page.Facts = []fact{
				{"code", c.Code}, {"reason", c.Reason}, {"commit", c.Commit},
				{"signature", loader.Signature(&c)}, {"object", o.Key},
			}
			page.Backtrace = c.Backtrace
			page.Loaded = c.LoadedCharacters
			for name, v := range c.Registers {
				page.Registers = append(page.Registers, fact{name, v})
			}
			sort.Slice(page.Registers, func(i, j int) bool { return page.Registers[i].Name < page.Registers[j].Name })
		}
	case "log":
		f, found, err := s.st.GetSessionFacts(ctx, id)
		if err != nil {
			s.log.Error("object: session facts failed", "id", id, "error", err)
			http.Error(w, "database unavailable", http.StatusServiceUnavailable)
			return
		}
		if found {
			if f.VersionBody != "" {
				page.Version = f.VersionBody
			}
			started := ""
			if f.StartedAt != nil {
				started = f.StartedAt.UTC().Format("2006-01-02 15:04:05.000") + " (player local time)"
			}
			page.Facts = []fact{
				{"windows build", f.WindowsBuild},
				{"cpu", f.CPU},
				{"logical cores", strconv.Itoa(f.LogicalCores)},
				{"memory", strconv.Itoa(f.MemoryMB) + " MB"},
				{"power source", f.PowerSource},
				{"session started", started},
				{"line count", strconv.Itoa(f.LineCount)},
				{"object", o.Key},
			}
			page.ErrorLines = f.ErrorLines
		}
	case "desync", "crashreplay":
		f, found, err := s.st.GetReplayFacts(ctx, id)
		if err != nil {
			s.log.Error("object: replay facts failed", "id", id, "error", err)
			http.Error(w, "database unavailable", http.StatusServiceUnavailable)
			return
		}
		if found {
			page.Facts = replayFacts(o, f)
		}
	}
	page.Analyses = s.analyses(ctx, id)

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if err := detailTemplate.Execute(w, page); err != nil {
		s.log.Error("object: render failed", "error", err)
	}
}

// replayFacts renders a replay's header facts as detail rows. The start time
// and the match are left out when the header has none.
func replayFacts(o store.Object, f store.ReplayFacts) []fact {
	at := fact{"crash frame", strconv.Itoa(f.CrashFrame)}
	if o.Kind == "desync" {
		at = fact{"desync frame", strconv.Itoa(f.DesyncFrame)}
	}
	facts := []fact{
		{"teams", teamName(f.Chars[0]) + " vs " + teamName(f.Chars[1])},
		{"frames", strconv.Itoa(f.Frames)},
		at,
		{"end reason", endReasonName(f.EndReason)},
		{"winner", sideName(f.Winner)},
		{"recorded by", sideName(f.LocalSide)},
		{"build", f.Build},
		{"commit", f.Commit},
	}
	if f.StartedAt != nil {
		facts = append(facts, fact{"start time", f.StartedAt.UTC().Format("2006-01-02 15:04:05")})
	}
	if f.MatchID != "" {
		facts = append(facts, fact{"match", f.MatchID})
	}
	return append(facts, fact{"game", strconv.FormatInt(f.GameID, 10)}, fact{"object", o.Key})
}

func teamName(chars [3]int) string {
	return loader.CharacterName(chars[0]) + "/" + loader.CharacterName(chars[1]) + "/" + loader.CharacterName(chars[2])
}

// endReasonName names the header's endReason (upstream's replay.h).
func endReasonName(n int) string {
	names := []string{"none", "result", "abandoned", "crash", "lost"}
	if n < 0 || n >= len(names) {
		return strconv.Itoa(n)
	}
	return names[n]
}

// sideName names a player side; anything else (255 is "no winner") is empty.
func sideName(n int) string {
	switch n {
	case 0:
		return "P1"
	case 1:
		return "P2"
	}
	return ""
}

// analyses returns every analyzer's output for one object.
func (s *Server) analyses(ctx context.Context, id string) []analysisView {
	a, ok := s.st.(analysisLister)
	if !ok {
		return nil
	}
	list, err := a.ListAnalyses(ctx, id)
	if err != nil {
		s.log.Error("object: analyses failed", "id", id, "error", err)
		return nil
	}
	out := make([]analysisView, 0, len(list))
	for _, an := range list {
		out = append(out, analysisView{
			Analyzer: an.Analyzer, Version: an.AnalyzerVersion,
			Score: strconv.FormatFloat(an.Score, 'f', -1, 64), Output: string(an.Output),
		})
	}
	return out
}

// analysisLister is implemented by stores that can list an object's analyses.
// It is optional so a test store need not provide it.
type analysisLister interface {
	ListAnalyses(ctx context.Context, objectID string) ([]store.Analysis, error)
}

// handleRaw streams the stored body: the gzipped bytes exactly as the Worker
// stored them.
func (s *Server) handleRaw(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireSession(w, r); !ok {
		return
	}
	id := r.PathValue("id")
	if !store.IsUUID(id) {
		http.NotFound(w, r)
		return
	}
	o, err := s.st.GetObject(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.log.Error("raw: get failed", "id", id, "error", err)
		http.Error(w, "database unavailable", http.StatusServiceUnavailable)
		return
	}
	if s.s3 == nil {
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}
	body, size, err := s.s3.Get(r.Context(), o.Key)
	if err != nil {
		s.log.Error("raw: s3 get failed", "id", id, "key", o.Key, "error", err)
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}
	defer body.Close()

	name := path.Base(o.Key)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
	switch {
	case o.Gzip:
		w.Header().Set("Content-Type", "application/gzip")
	case strings.HasSuffix(o.Key, ".tsr"):
		w.Header().Set("Content-Type", "application/octet-stream")
	default:
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	}
	if size >= 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	}
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, body)
}

// maxViewBytes caps what the plain-text route returns. The Worker refuses a
// crash over 1 MB and a log over 2 MB compressed, so a body is only cut here
// if a caller raises those caps.
const maxViewBytes = 16 << 20

// handleText serves the object decompressed: the body as the mod wrote it.
// Inline by default so a browser can read it; ?download=1 attaches it.
func (s *Server) handleText(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireSession(w, r); !ok {
		return
	}
	id := r.PathValue("id")
	if !store.IsUUID(id) {
		http.NotFound(w, r)
		return
	}
	o, err := s.st.GetObject(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.log.Error("text: get failed", "id", id, "error", err)
		http.Error(w, "database unavailable", http.StatusServiceUnavailable)
		return
	}
	if s.s3 == nil {
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}
	body, _, err := s.s3.Get(r.Context(), o.Key)
	if err != nil {
		s.log.Error("text: s3 get failed", "id", id, "key", o.Key, "error", err)
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}
	defer body.Close()

	text, truncated, err := readBodyText(body, o.Gzip)
	if err != nil {
		s.log.Error("text: decompress failed", "id", id, "key", o.Key, "error", err)
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}
	name := strings.TrimSuffix(path.Base(o.Key), ".gz")
	if name == "" {
		name = "body.log"
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if r.URL.Query().Get("download") != "" {
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
	} else {
		w.Header().Set("Content-Disposition", "inline")
	}
	if truncated {
		w.Header().Set("X-Truncated", "true")
	}
	_, _ = w.Write(text)
}

// readBodyText decompresses a stored body, capped at maxViewBytes. A body that
// is not gzip is returned as it is, whatever the key says.
func readBodyText(body io.Reader, gzipped bool) ([]byte, bool, error) {
	raw, err := io.ReadAll(io.LimitReader(body, maxViewBytes+1))
	if err != nil {
		return nil, false, err
	}
	if len(raw) < 2 || raw[0] != 0x1f || raw[1] != 0x8b {
		return raw, false, nil
	}
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, false, err
	}
	defer zr.Close()
	out, err := io.ReadAll(io.LimitReader(zr, maxViewBytes+1))
	if err != nil {
		return nil, false, err
	}
	if len(out) > maxViewBytes {
		return out[:maxViewBytes], true, nil
	}
	return out, false, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

const pageHead = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>timestone log review</title>
<style>
body{font:14px/1.45 system-ui,sans-serif;margin:1.5rem;color:#1a1a1a}
h1{font-size:1.25rem;margin:0 0 .25rem}
h2{font-size:1rem;margin:1.5rem 0 .4rem}
p.bar{margin:.25rem 0 1rem;color:#555}
table{border-collapse:collapse;width:100%}
th,td{text-align:left;padding:.35rem .5rem;border-bottom:1px solid #e3e3e3;vertical-align:top}
th{font-size:.8rem;text-transform:uppercase;letter-spacing:.04em;color:#666}
.mono{font-family:ui-monospace,monospace;font-size:.8rem}
.status{font-weight:600}
.s-failed .status{color:#a33}.s-new .status{color:#a60}.s-parsed .status{color:#276}
.note{color:#a33}
pre{background:#f6f6f6;padding:.6rem;overflow:auto;font-size:.8rem}
form.filters input{width:8.5rem}
table.regs{width:auto}
</style>
</head>
<body>
`

const pageNav = `<h1>timestone log review</h1>
<p class="bar">{{.Subject}} · <form method="post" action="/auth/logout" style="display:inline"><button type="submit">sign out</button></form></p>
`

const pageFoot = `</body>
</html>
`

var reviewTemplate = template.Must(template.New("list").Parse(pageHead + pageNav + `
<form class="filters" method="get">
kind <select name="kind"><option value="">any</option><option value="crash"{{if eq .Kind "crash"}} selected{{end}}>crash</option><option value="log"{{if eq .Kind "log"}} selected{{end}}>log</option><option value="desync"{{if eq .Kind "desync"}} selected{{end}}>desync</option><option value="crashreplay"{{if eq .Kind "crashreplay"}} selected{{end}}>crashreplay</option></select>
day <input name="day" placeholder="2026-12-13">
version <input name="version" placeholder="0.6.100">
install <input name="install" placeholder="first 8 hex">
status <select name="status"><option value="">any</option><option>new</option><option>parsed</option><option>failed</option></select>
<button type="submit">filter</button>
</form>
<table>
<thead><tr><th>kind</th><th>version</th><th>day</th><th>install</th><th>size</th><th>modified</th><th>status</th><th></th></tr></thead>
<tbody>
{{range .Rows}}
<tr class="s-{{.Status}}">
<td>{{.Kind}}</td>
<td>{{.Version}}</td>
<td>{{.Day}}</td>
<td class="mono" title="{{.FullIDs}}">{{.Install}}</td>
<td>{{.Size}}</td>
<td>{{.Modified}}</td>
<td><span class="status">{{.Status}}</span>{{if .Note}} <span class="note">{{.Note}}</span>{{end}}</td>
<td><a href="/object/{{.ID}}">facts</a>{{if or (eq .Kind "crash") (eq .Kind "log")}} · <a href="/object/{{.ID}}/text">view</a>{{end}} · <a href="/object/{{.ID}}/raw">raw</a></td>
</tr>
{{else}}
<tr><td colspan="8">no objects indexed yet — the logloader runs every 5 minutes</td></tr>
{{end}}
</tbody>
</table>
{{if .NextBefore}}<p><a href="/?before={{.NextBefore}}">older &rarr;</a></p>{{end}}
` + pageFoot))

var detailTemplate = template.Must(template.New("detail").Parse(pageHead + pageNav + `
<p><a href="/">&larr; all objects</a>{{if or (eq .Object.Kind "crash") (eq .Object.Kind "log")}} · <a href="/object/{{.Object.ID}}/text">view body</a> · <a href="/object/{{.Object.ID}}/text?download=1">download .log</a>{{end}} · <a href="/object/{{.Object.ID}}/raw">download raw</a></p>
<h1>{{.Kind}} · {{.Version}}</h1>
<p class="bar">{{.Object.Day.Format "2006-01-02"}} · {{.Object.Status}}{{if .Note}} · <span class="note">{{.Note}}</span>{{end}}</p>
<table>
{{range .Facts}}<tr><th>{{.Name}}</th><td class="mono">{{.Value}}</td></tr>
{{end}}</table>
{{if .Backtrace}}<h2>backtrace</h2>
<ol>{{range .Backtrace}}<li class="mono">{{.}}</li>{{end}}</ol>{{end}}
{{if .Registers}}<h2>registers</h2>
<table class="regs">{{range .Registers}}<tr><th>{{.Name}}</th><td class="mono">{{.Value}}</td></tr>{{end}}</table>{{end}}
{{if .Loaded}}<h2>loaded characters</h2>
<pre>{{.Loaded}}</pre>{{end}}
{{if .ErrorLines}}<h2>error lines</h2>
<pre>{{range .ErrorLines}}{{.}}
{{end}}</pre>{{end}}
{{if .Analyses}}<h2>analyses</h2>
{{range .Analyses}}<h2>{{.Analyzer}} v{{.Version}} · score {{.Score}}</h2>
<pre>{{.Output}}</pre>{{end}}{{end}}
` + pageFoot))
