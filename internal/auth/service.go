package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/InfraSecID/yara-registry-scanner/internal/store"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/oauth2"
)

const (
	sessionCookie = "scanner_session"
	sessionTTL    = 12 * time.Hour
)

type Config struct {
	BootstrapUsername string
	BootstrapPassword string
	CookieSecure      bool
	OIDCIssuer        string
	OIDCClientID      string
	OIDCClientSecret  string
	OIDCCallbackURL   string
}

type Service struct {
	store         *store.Store
	cookieSecure  bool
	oidcProvider  *oidc.Provider
	oidcVerifier  *oidc.IDTokenVerifier
	oauthConfig   *oauth2.Config
	loginAttempts map[string][]time.Time
	mu            sync.Mutex
}

type userContextKey struct{}

func New(ctx context.Context, db *store.Store, cfg Config) (*Service, error) {
	if db == nil {
		return nil, errors.New("auth store is required")
	}
	if len(cfg.BootstrapPassword) < 16 {
		return nil, errors.New("BOOTSTRAP_ADMIN_PASSWORD must be at least 16 characters")
	}
	if len(cfg.BootstrapUsername) < 3 || len(cfg.BootstrapUsername) > 64 {
		return nil, errors.New("BOOTSTRAP_ADMIN_USERNAME must be 3 to 64 characters")
	}
	passwordHash, err := bcrypt.GenerateFromPassword([]byte(cfg.BootstrapPassword), bcrypt.DefaultCost)
	if err != nil {
		return nil, fmt.Errorf("hash bootstrap password: %w", err)
	}
	if err := db.EnsureBootstrapAdmin(ctx, cfg.BootstrapUsername, string(passwordHash)); err != nil {
		return nil, err
	}

	s := &Service{store: db, cookieSecure: cfg.CookieSecure, loginAttempts: make(map[string][]time.Time)}
	oidcParts := []string{cfg.OIDCIssuer, cfg.OIDCClientID, cfg.OIDCClientSecret, cfg.OIDCCallbackURL}
	configured := 0
	for _, part := range oidcParts {
		if strings.TrimSpace(part) != "" {
			configured++
		}
	}
	if configured != 0 && configured != len(oidcParts) {
		return nil, errors.New("OIDC_ISSUER, OIDC_CLIENT_ID, OIDC_CLIENT_SECRET and OIDC_CALLBACK_URL must be configured together")
	}
	if configured == len(oidcParts) {
		provider, err := oidc.NewProvider(ctx, cfg.OIDCIssuer)
		if err != nil {
			return nil, fmt.Errorf("discover OIDC provider: %w", err)
		}
		s.oidcProvider = provider
		s.oidcVerifier = provider.Verifier(&oidc.Config{ClientID: cfg.OIDCClientID})
		s.oauthConfig = &oauth2.Config{
			ClientID: cfg.OIDCClientID, ClientSecret: cfg.OIDCClientSecret,
			Endpoint: provider.Endpoint(), RedirectURL: cfg.OIDCCallbackURL,
			Scopes: []string{oidc.ScopeOpenID, "profile", "email"},
		}
	}
	return s, nil
}

func (s *Service) OIDCEnabled() bool { return s.oidcProvider != nil }

func (s *Service) Login(ctx context.Context, remoteAddr, username, password string) (store.User, error) {
	ip := remoteIP(remoteAddr)
	if !s.allowLogin(ip) {
		return store.User{}, errors.New("invalid username or password")
	}
	u, err := s.store.UserByUsername(ctx, strings.TrimSpace(username))
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		slog.Error("could not load login account", "error", err)
		return store.User{}, errors.New("sign-in is temporarily unavailable")
	}
	if err != nil || u.Disabled || u.PasswordHash == "" || bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(password)) != nil {
		return store.User{}, errors.New("invalid username or password")
	}
	s.clearLoginAttempts(ip)
	return u, nil
}

func (s *Service) SetSession(w http.ResponseWriter, r *http.Request, userID int64) error {
	rawToken, err := randomToken(32)
	if err != nil {
		return err
	}
	csrf, err := randomToken(32)
	if err != nil {
		return err
	}
	expires := time.Now().UTC().Add(sessionTTL)
	if err := s.store.CreateSession(r.Context(), tokenHash(rawToken), userID, csrf, expires); err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: rawToken, Path: "/", Expires: expires, MaxAge: int(sessionTTL.Seconds()),
		HttpOnly: true, Secure: s.cookieSecure, SameSite: http.SameSiteLaxMode,
	})
	return nil
}

func (s *Service) ClearSession(w http.ResponseWriter, r *http.Request) error {
	if c, err := r.Cookie(sessionCookie); err == nil {
		if err := s.store.DeleteSession(r.Context(), tokenHash(c.Value)); err != nil {
			return err
		}
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: s.cookieSecure, SameSite: http.SameSiteStrictMode,
	})
	return nil
}

func (s *Service) Session(r *http.Request) (store.Session, error) {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return store.Session{}, store.ErrNotFound
	}
	return s.store.SessionByToken(r.Context(), tokenHash(c.Value))
}

func (s *Service) RequireRoles(roles ...string) func(http.Handler) http.Handler {
	allowed := make(map[string]bool, len(roles))
	for _, role := range roles {
		allowed[role] = true
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
			}
			session, err := s.Session(r)
			if err != nil {
				if !errors.Is(err, store.ErrNotFound) {
					http.Error(w, "authentication service unavailable", http.StatusInternalServerError)
					return
				}
				http.Redirect(w, r, "/login", http.StatusSeeOther)
				return
			}
			if !allowed[session.User.Role] {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			ctx := context.WithValue(r.Context(), userContextKey{}, session.User)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func UserFromContext(ctx context.Context) (store.User, bool) {
	u, ok := ctx.Value(userContextKey{}).(store.User)
	return u, ok
}

func (s *Service) CSRFValid(r *http.Request) bool {
	session, err := s.Session(r)
	if err != nil {
		return false
	}
	if !sameOrigin(r) {
		return false
	}
	token := r.Header.Get("X-CSRF-Token")
	if token == "" {
		token = r.FormValue("csrf")
	}
	return len(token) == len(session.CSRFToken) && subtle.ConstantTimeCompare([]byte(token), []byte(session.CSRFToken)) == 1
}

func LoginCSRFValid(r *http.Request) bool { return sameOrigin(r) }

func (s *Service) OIDCStart(w http.ResponseWriter, r *http.Request) {
	if s.oauthConfig == nil {
		http.NotFound(w, r)
		return
	}
	state, err := randomToken(32)
	if err != nil {
		http.Error(w, "could not start sign-in", http.StatusInternalServerError)
		return
	}
	nonce, err := randomToken(32)
	if err != nil {
		http.Error(w, "could not start sign-in", http.StatusInternalServerError)
		return
	}
	verifier := oauth2.GenerateVerifier()
	setTransientCookie(w, "oidc_state", state, s.cookieSecure)
	setTransientCookie(w, "oidc_nonce", nonce, s.cookieSecure)
	setTransientCookie(w, "oidc_verifier", verifier, s.cookieSecure)
	http.Redirect(w, r, s.oauthConfig.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)), http.StatusFound)
}

func (s *Service) OIDCCallback(w http.ResponseWriter, r *http.Request) {
	if s.oauthConfig == nil {
		http.NotFound(w, r)
		return
	}
	state, stateErr := r.Cookie("oidc_state")
	nonce, nonceErr := r.Cookie("oidc_nonce")
	verifier, verifierErr := r.Cookie("oidc_verifier")
	clearTransientCookies(w, s.cookieSecure)
	if stateErr != nil || nonceErr != nil || verifierErr != nil || subtle.ConstantTimeCompare([]byte(state.Value), []byte(r.URL.Query().Get("state"))) != 1 {
		http.Error(w, "invalid sign-in state", http.StatusBadRequest)
		return
	}
	if providerErr := r.URL.Query().Get("error"); providerErr != "" {
		http.Error(w, "identity provider rejected sign-in", http.StatusUnauthorized)
		return
	}
	token, err := s.oauthConfig.Exchange(r.Context(), r.URL.Query().Get("code"), oauth2.VerifierOption(verifier.Value))
	if err != nil {
		http.Error(w, "identity provider sign-in failed", http.StatusUnauthorized)
		return
	}
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok {
		http.Error(w, "identity provider response is incomplete", http.StatusUnauthorized)
		return
	}
	idToken, err := s.oidcVerifier.Verify(r.Context(), rawIDToken)
	if err != nil {
		http.Error(w, "identity token is invalid", http.StatusUnauthorized)
		return
	}
	var claims struct {
		Subject       string `json:"sub"`
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
		Nonce         string `json:"nonce"`
	}
	if err := idToken.Claims(&claims); err != nil || claims.Subject == "" || claims.Email == "" || !claims.EmailVerified ||
		subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(nonce.Value)) != 1 {
		http.Error(w, "identity claims are invalid", http.StatusUnauthorized)
		return
	}

	u, err := s.store.UserByOIDCSubject(r.Context(), claims.Subject)
	if errors.Is(err, store.ErrNotFound) {
		name := "oidc-" + tokenHash(claims.Subject)[:16]
		u, err = s.store.CreateUser(r.Context(), name, claims.Email, "viewer", "", claims.Subject)
	}
	if err != nil || u.Disabled {
		http.Error(w, "account is unavailable", http.StatusForbidden)
		return
	}
	if err := s.SetSession(w, r, u.ID); err != nil {
		http.Error(w, "could not create session", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Service) allowLogin(ip string) bool {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.loginAttempts[ip]; !exists && len(s.loginAttempts) >= 10000 {
		for candidate, attempts := range s.loginAttempts {
			recent := attempts[:0]
			for _, attempt := range attempts {
				if now.Sub(attempt) < 15*time.Minute {
					recent = append(recent, attempt)
				}
			}
			if len(recent) == 0 {
				delete(s.loginAttempts, candidate)
			} else {
				s.loginAttempts[candidate] = recent
			}
		}
		if len(s.loginAttempts) >= 10000 {
			return false
		}
	}
	recent := s.loginAttempts[ip][:0]
	for _, attempt := range s.loginAttempts[ip] {
		if now.Sub(attempt) < 15*time.Minute {
			recent = append(recent, attempt)
		}
	}
	s.loginAttempts[ip] = recent
	if len(recent) >= 10 {
		return false
	}
	s.loginAttempts[ip] = append(recent, now)
	return true
}

func (s *Service) clearLoginAttempts(ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.loginAttempts, ip)
}

func sameOrigin(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site == "cross-site" {
		return false
	}
	origin := r.Header.Get("Origin")
	if origin != "" {
		return origin == "https://"+r.Host || origin == "http://"+r.Host
	}
	if r.Header.Get("Sec-Fetch-Site") == "same-origin" {
		return true
	}
	referer := r.Referer()
	return referer == "https://"+r.Host || strings.HasPrefix(referer, "https://"+r.Host+"/") ||
		referer == "http://"+r.Host || strings.HasPrefix(referer, "http://"+r.Host+"/")
}

func randomToken(bytes int) (string, error) {
	b := make([]byte, bytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func tokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func setTransientCookie(w http.ResponseWriter, name, value string, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: "/auth/oidc", MaxAge: 600,
		HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode,
	})
}

func clearTransientCookies(w http.ResponseWriter, secure bool) {
	for _, name := range []string{"oidc_state", "oidc_nonce", "oidc_verifier"} {
		http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/auth/oidc", MaxAge: -1, HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode})
	}
}

func remoteIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}
