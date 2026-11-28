package admin

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	oidcCallback = "/admin/oidc/callback"
	oidcCookie   = "__Host-frameio-oidc"
	oidcFlowTTL  = 5 * time.Minute
)

// OIDCConfig optionally enables sign-in with an OpenID Connect provider.
type OIDCConfig struct {
	Issuer       string
	ClientID     string
	ClientSecret string
}

type oidcFlow struct {
	nonce    string
	verifier string
	next     string
	expires  time.Time
}

type oidcLogin struct {
	config   OIDCConfig
	redirect string
	client   *http.Client

	mu       sync.Mutex
	provider *oidc.Provider
	pending  map[string]oidcFlow
}

func newOIDCLogin(cfg OIDCConfig, publicOrigin string) (*oidcLogin, error) {
	if cfg == (OIDCConfig{}) {
		return nil, nil
	}
	issuer, issuerErr := url.Parse(cfg.Issuer)
	origin, originErr := url.Parse(publicOrigin)
	if issuerErr != nil || issuer.Scheme != "https" || issuer.Hostname() == "" ||
		issuer.User != nil || issuer.RawQuery != "" || issuer.Fragment != "" ||
		cfg.ClientID == "" || cfg.ClientSecret == "" {
		return nil, errors.New("admin: OIDC requires an HTTPS issuer, client ID and secret")
	}
	if originErr != nil || origin.Scheme != "https" || origin.Hostname() == "" ||
		origin.User != nil || origin.RawQuery != "" || origin.Fragment != "" ||
		(origin.Path != "" && origin.Path != "/") {
		return nil, errors.New("admin: OIDC requires an HTTPS public origin")
	}
	return &oidcLogin{
		config:   cfg,
		redirect: strings.TrimRight(publicOrigin, "/") + oidcCallback,
		client:   &http.Client{Timeout: 8 * time.Second},
		pending:  make(map[string]oidcFlow),
	}, nil
}

func (o *oidcLogin) connect(ctx context.Context) (*oidc.Provider, oauth2.Config, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.provider == nil {
		provider, err := oidc.NewProvider(ctx, o.config.Issuer)
		if err != nil {
			return nil, oauth2.Config{}, err
		}
		o.provider = provider
	}
	return o.provider, oauth2.Config{
		ClientID:     o.config.ClientID,
		ClientSecret: o.config.ClientSecret,
		Endpoint:     o.provider.Endpoint(),
		RedirectURL:  o.redirect,
		Scopes:       []string{oidc.ScopeOpenID, "email"},
	}, nil
}

func (o *oidcLogin) remember(state string, flow oidcFlow) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	now := time.Now()
	for key, entry := range o.pending {
		if !entry.expires.After(now) {
			delete(o.pending, key)
		}
	}
	if len(o.pending) >= 512 {
		return false
	}
	o.pending[state] = flow
	return true
}

func (o *oidcLogin) consume(state string) (oidcFlow, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	flow, found := o.pending[state]
	delete(o.pending, state)
	return flow, found && flow.expires.After(time.Now())
}

func oidcStateCookie(w http.ResponseWriter, state string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: oidcCookie, Value: state, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) handleOIDCStart(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	o := s.oidc
	ctx := oidc.ClientContext(r.Context(), o.client)
	_, config, err := o.connect(ctx)
	if err != nil {
		http.Redirect(w, r, "/admin/login?error=Sign-in+provider+unavailable", http.StatusSeeOther)
		return
	}
	state, err := randomHex(32)
	if err != nil {
		http.Error(w, "sign-in unavailable", http.StatusInternalServerError)
		return
	}
	nonce, err := randomHex(32)
	if err != nil {
		http.Error(w, "sign-in unavailable", http.StatusInternalServerError)
		return
	}
	if cookie, err := r.Cookie(oidcCookie); err == nil {
		o.consume(cookie.Value)
	}
	flow := oidcFlow{
		nonce: nonce, verifier: oauth2.GenerateVerifier(),
		next: adminDestination(r.URL.Query().Get("next")), expires: time.Now().Add(oidcFlowTTL),
	}
	if !o.remember(state, flow) {
		http.Error(w, "too many pending sign-ins; try again later", http.StatusTooManyRequests)
		return
	}
	oidcStateCookie(w, state, int(oidcFlowTTL.Seconds()))
	http.Redirect(w, r, config.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(flow.verifier)), http.StatusSeeOther)
}

func (s *Server) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	o := s.oidc
	state := r.URL.Query().Get("state")
	cookie, err := r.Cookie(oidcCookie)
	if err != nil || state == "" || subtle.ConstantTimeCompare([]byte(state), []byte(cookie.Value)) != 1 {
		http.Error(w, "invalid sign-in state", http.StatusBadRequest)
		return
	}
	flow, found := o.consume(state)
	oidcStateCookie(w, "", -1)
	if !found {
		http.Error(w, "expired sign-in state", http.StatusBadRequest)
		return
	}
	code := r.URL.Query().Get("code")
	if code == "" || !o.verify(r.Context(), flow, code) {
		http.Redirect(w, r, "/admin/login?error=OpenID+Connect+sign-in+failed", http.StatusSeeOther)
		return
	}
	s.completeLogin(w, r, flow.next, true)
}

func (o *oidcLogin) verify(ctx context.Context, flow oidcFlow, code string) bool {
	ctx = oidc.ClientContext(ctx, o.client)
	provider, config, err := o.connect(ctx)
	if err != nil {
		return false
	}
	token, err := config.Exchange(ctx, code, oauth2.VerifierOption(flow.verifier))
	if err != nil {
		return false
	}
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok {
		return false
	}
	idToken, err := provider.VerifierContext(ctx, &oidc.Config{ClientID: config.ClientID}).Verify(ctx, rawIDToken)
	if err != nil || idToken.Subject == "" || idToken.Nonce != flow.nonce {
		return false
	}
	var claims struct {
		AuthorizedParty string `json:"azp"`
		Email           string `json:"email"`
		EmailVerified   bool   `json:"email_verified"`
	}
	if err := idToken.Claims(&claims); err != nil || claims.Email == "" || !claims.EmailVerified {
		return false
	}
	if len(idToken.Audience) > 1 || claims.AuthorizedParty != "" {
		return claims.AuthorizedParty == config.ClientID
	}
	return true
}
