package app

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const oidcCacheTTL = time.Hour

// oidcProvider caches the issuer's discovery document for an hour.
type oidcProvider struct {
	issuer string
	httpc  *http.Client

	mu     sync.Mutex
	cached *oidcDiscovery
	at     time.Time
}

type oidcDiscovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
}

func (p *oidcProvider) discover(ctx context.Context) (*oidcDiscovery, error) {
	p.mu.Lock()
	if p.cached != nil && time.Since(p.at) < oidcCacheTTL {
		d := p.cached
		p.mu.Unlock()
		return d, nil
	}
	p.mu.Unlock()

	httpc := p.httpc
	if httpc == nil {
		httpc = &http.Client{Timeout: 10 * time.Second}
	}
	u := strings.TrimSuffix(p.issuer, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, fmt.Errorf("oidc: discovery request: %w", err)
	}
	resp, err := httpc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("oidc: discovery: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("oidc: discovery returned %s", resp.Status)
	}
	var d oidcDiscovery
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&d); err != nil {
		return nil, fmt.Errorf("oidc: discovery decode: %w", err)
	}
	if d.AuthorizationEndpoint == "" || d.TokenEndpoint == "" || d.UserinfoEndpoint == "" {
		return nil, fmt.Errorf("oidc: discovery from %s is missing an endpoint", p.issuer)
	}
	p.mu.Lock()
	p.cached, p.at = &d, time.Now()
	p.mu.Unlock()
	return &d, nil
}

type authState struct {
	State    string `json:"state"`
	Nonce    string `json:"nonce"`
	Verifier string `json:"verifier"`
}

// handleLogin starts the code flow: state, nonce and a PKCE verifier live in a
// short-lived cookie, and the challenge goes to the identity provider.
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	d, err := s.oidc.discover(r.Context())
	if err != nil {
		s.log.Error("login: discovery failed", "error", err)
		http.Error(w, "identity provider unavailable", http.StatusBadGateway)
		return
	}

	state, err := randomHex(16)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	nonce, err := randomHex(16)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	verifierBytes := make([]byte, 32)
	if _, err := rand.Read(verifierBytes); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	verifier := base64.RawURLEncoding.EncodeToString(verifierBytes)
	challenge := pkceChallenge(verifier)

	payload, err := json.Marshal(authState{State: state, Nonce: nonce, Verifier: verifier})
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     stateCookieName,
		Value:    base64.RawURLEncoding.EncodeToString(payload),
		Path:     "/",
		MaxAge:   600,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})

	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", s.cfg.OIDCClientID)
	q.Set("redirect_uri", s.cfg.OIDCRedirectURL)
	q.Set("scope", loginScope)
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	http.Redirect(w, r, d.AuthorizationEndpoint+"?"+q.Encode(), http.StatusFound)
}

func pkceChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// handleCallback finishes the code flow and, if the user is in the allowed
// loginScope is what the authorization request asks for. "groups" is not
// decoration: Pocket ID only includes the groups claim in userinfo when it is
// requested, and the callback reads that claim to decide who may review logs.
// Without it every account looks like it is in no group.
const loginScope = "openid profile email groups"

// group, plants the signed session cookie.
func (s *Server) handleCallback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("error") != "" {
		http.Error(w, "identity provider returned an error: "+q.Get("error"), http.StatusBadRequest)
		return
	}
	code := q.Get("code")
	if code == "" {
		http.Error(w, "missing code", http.StatusBadRequest)
		return
	}

	c, err := r.Cookie(stateCookieName)
	if err != nil {
		http.Error(w, "missing login cookie", http.StatusBadRequest)
		return
	}
	raw, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil {
		http.Error(w, "malformed login cookie", http.StatusBadRequest)
		return
	}
	var st authState
	if err := json.Unmarshal(raw, &st); err != nil || st.State == "" || st.Verifier == "" {
		http.Error(w, "malformed login cookie", http.StatusBadRequest)
		return
	}
	if subtle.ConstantTimeCompare([]byte(st.State), []byte(q.Get("state"))) != 1 {
		http.Error(w, "state mismatch", http.StatusBadRequest)
		return
	}
	http.SetCookie(w, expiredCookie(stateCookieName))

	d, err := s.oidc.discover(r.Context())
	if err != nil {
		s.log.Error("callback: discovery failed", "error", err)
		http.Error(w, "identity provider unavailable", http.StatusBadGateway)
		return
	}

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", s.cfg.OIDCRedirectURL)
	form.Set("client_id", s.cfg.OIDCClientID)
	form.Set("client_secret", s.oidcSecret)
	form.Set("code_verifier", st.Verifier)

	tokenReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, d.TokenEndpoint,
		strings.NewReader(form.Encode()))
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	tokenReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokenResp, err := s.oidc.http().Do(tokenReq)
	if err != nil {
		s.log.Error("callback: token exchange failed", "error", err)
		http.Error(w, "identity provider unavailable", http.StatusBadGateway)
		return
	}
	defer tokenResp.Body.Close()
	if tokenResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(tokenResp.Body, 4096))
		s.log.Error("callback: token exchange refused", "status", tokenResp.Status, "body", string(body))
		http.Error(w, "identity provider refused the code", http.StatusBadGateway)
		return
	}
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(tokenResp.Body, 1<<20)).Decode(&tok); err != nil || tok.AccessToken == "" {
		http.Error(w, "identity provider returned no access token", http.StatusBadGateway)
		return
	}

	userReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, d.UserinfoEndpoint, nil)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	userReq.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	userResp, err := s.oidc.http().Do(userReq)
	if err != nil {
		s.log.Error("callback: userinfo failed", "error", err)
		http.Error(w, "identity provider unavailable", http.StatusBadGateway)
		return
	}
	defer userResp.Body.Close()
	if userResp.StatusCode != http.StatusOK {
		s.log.Error("callback: userinfo refused", "status", userResp.Status)
		http.Error(w, "identity provider refused the userinfo request", http.StatusBadGateway)
		return
	}
	var claims struct {
		Sub    string   `json:"sub"`
		Groups []string `json:"groups"`
	}
	if err := json.NewDecoder(io.LimitReader(userResp.Body, 1<<20)).Decode(&claims); err != nil || claims.Sub == "" {
		http.Error(w, "identity provider returned no subject", http.StatusBadGateway)
		return
	}
	if !containsString(claims.Groups, s.cfg.OIDCAllowedGroup) {
		s.log.Warn("callback: user not in the allowed group", "sub", claims.Sub,
			"want", s.cfg.OIDCAllowedGroup, "groups", claims.Groups)
		http.Error(w, "you are not in "+s.cfg.OIDCAllowedGroup, http.StatusForbidden)
		return
	}

	http.SetCookie(w, s.sessionCookie(claims.Sub))
	http.Redirect(w, r, "/", http.StatusFound)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, expiredCookie(sessionCookieName))
	http.Redirect(w, r, "/auth/login", http.StatusFound)
}

func (p *oidcProvider) http() *http.Client {
	if p.httpc != nil {
		return p.httpc
	}
	return &http.Client{Timeout: 15 * time.Second}
}

func containsString(haystack []string, needle string) bool {
	for _, s := range haystack {
		if s == needle {
			return true
		}
	}
	return false
}
