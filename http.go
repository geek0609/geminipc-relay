package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"log"
	"math"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	authSessionTTL  = 10 * time.Minute
	pollIntervalSec = 2
	authCookieName  = "geminipc_auth"
	// Sign-ins kept in the database while they wait for a Google account, about 3 MB. When full, the oldest is
	// dropped instead of refusing new ones. That takes 34 IPv4 addresses that send as much as they may.
	maxOpenSignIns = 5000
)

var validMachineID = regexp.MustCompile(`^[a-zA-Z0-9_-]{8,80}$`)

type Server struct {
	store        *Store
	prov         *Provisioner
	google       GoogleAuth
	apiBaseURL   string
	cookieSecret []byte
	secureCookie bool
	site         siteInfo
	// allowedEmails limits who can sign in. nil allows everyone.
	allowedEmails map[string]bool

	health dbHealth

	setupWait time.Duration // for one try of a sign-in

	startLimit   *rateLimiter
	siteLimit    *rateLimiter
	pollLimit    *rateLimiter
	connectLimit *rateLimiter
}

func NewServer(store *Store, prov *Provisioner, google GoogleAuth, apiBaseURL, cookieSecret string) *Server {
	base := strings.TrimRight(apiBaseURL, "/")
	return &Server{
		store:        store,
		prov:         prov,
		google:       google,
		apiBaseURL:   base,
		cookieSecret: []byte(cookieSecret),
		secureCookie: strings.HasPrefix(base, "https://"),
		setupWait:    18 * time.Second,
		startLimit:   newRateLimiter(15, time.Minute),
		siteLimit:    newRateLimiter(60, time.Minute),
		pollLimit:    newRateLimiter(90, time.Minute),
		// For each computer. The worst connection makes geminipc ask about 19 times in 5 minutes. All computers share
		// Cloudflare's limit of 1200 calls in 5 minutes, and one request takes up to about 5 of them.
		connectLimit: newRateLimiter(30, 5*time.Minute),
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("GET /{$}", s.handlePage("home"))
	mux.HandleFunc("GET /privacy", s.handlePage("privacy"))
	mux.HandleFunc("GET /terms", s.handlePage("terms"))
	mux.HandleFunc("POST /v1/auth/start", s.handleAuthStartAPI)
	mux.HandleFunc("POST /v1/auth/poll", s.handleAuthPollAPI)
	mux.HandleFunc("GET /auth/start", s.handleBrowserStart)
	mux.HandleFunc("GET /auth/google/callback", s.handleGoogleCallback)
	mux.HandleFunc("POST /auth/approve", s.handleBrowserApprove)
	mux.HandleFunc("POST /v1/tunnels/connect", s.handleTunnelConnect)
	mux.HandleFunc("POST /v1/tunnels/unlink", s.handleTunnelUnlink)
	mux.HandleFunc("POST /v1/account/delete", s.handleAccountDelete)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		mux.ServeHTTP(w, r)
	})
}

func (s *Server) handleAuthStartAPI(w http.ResponseWriter, r *http.Request) {
	// A single home or server can have a /48 of IPv6 addresses, which is 65536 networks of its own. Some providers
	// share one among customers, so requests over the smaller limit don't count here.
	ip := clientIP(r)
	if !s.startLimit.allow(networkOf(ip, 64)) || !s.siteLimit.allow(networkOf(ip, 48)) {
		w.Header().Set("Retry-After", "60")
		writeJSON(w, 429, map[string]string{"error": "too many login attempts; wait a minute and try again"})
		return
	}
	var req struct {
		MachineID     string `json:"machine_id"`
		MachineLabel  string `json:"machine_label"`
		CodeChallenge string `json:"code_challenge"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "invalid request body"})
		return
	}
	if !validMachineID.MatchString(req.MachineID) {
		writeJSON(w, 400, map[string]string{"error": "invalid machine_id"})
		return
	}
	if len(req.CodeChallenge) < 32 || len(req.CodeChallenge) > 128 {
		writeJSON(w, 400, map[string]string{"error": "invalid code_challenge"})
		return
	}
	label := sanitizeLabel(req.MachineLabel)
	now := time.Now().UTC()
	sess := AuthSession{
		LoginID:       randomHex(16),
		UserCode:      randomUserCode(),
		MachineID:     req.MachineID,
		MachineLabel:  label,
		CodeChallenge: req.CodeChallenge,
		OAuthState:    randomHex(16),
		CSRFToken:     randomHex(16),
		Status:        "pending",
		ExpiresAt:     now.Add(authSessionTTL),
		CreatedAt:     now,
	}
	if err := s.store.CreateAuthSession(r.Context(), sess); err != nil {
		log.Printf("auth/start create session: %v", err)
		writeJSON(w, 500, map[string]string{"error": "could not start sign-in"})
		return
	}
	if err := s.store.DropOldestSignIns(r.Context(), maxOpenSignIns); err != nil {
		log.Printf("auth/start drop old sessions: %v", err)
	}
	writeJSON(w, 200, map[string]any{
		"login_id":      sess.LoginID,
		"user_code":     sess.UserCode,
		"auth_url":      s.apiBaseURL + "/auth/start?id=" + sess.LoginID,
		"expires_in":    int(authSessionTTL.Seconds()),
		"poll_interval": pollIntervalSec,
	})
}

func (s *Server) handleBrowserStart(w http.ResponseWriter, r *http.Request) {
	loginID := strings.TrimSpace(r.URL.Query().Get("id"))
	sess, err := s.store.GetAuthSession(r.Context(), loginID)
	logDBError("open sign-in", err)
	if err != nil || time.Now().UTC().After(sess.ExpiresAt) || (sess.Status != "pending" && sess.Status != "google_verified") {
		s.renderHTML(w, 400, "Link expired", "This sign-in link has expired or was already used. Start geminipc again in your terminal.")
		return
	}
	s.setSignedCookie(w, sess.LoginID+"."+sess.OAuthState)
	http.Redirect(w, r, s.google.AuthURL(sess.OAuthState, s.nonce(sess.OAuthState)), http.StatusFound)
}

func (s *Server) handleGoogleCallback(w http.ResponseWriter, r *http.Request) {
	if errParam := r.URL.Query().Get("error"); errParam != "" {
		s.renderHTML(w, 400, "Sign-in cancelled", "Google sign-in was cancelled. You can close this tab.")
		return
	}
	state := r.URL.Query().Get("state")
	code := r.URL.Query().Get("code")
	if state == "" || code == "" {
		s.renderHTML(w, 400, "Invalid callback", "Missing OAuth parameters. Start geminipc again in your terminal.")
		return
	}
	sess, err := s.store.GetAuthSessionByState(r.Context(), state)
	logDBError("google callback", err)
	if err != nil || time.Now().UTC().After(sess.ExpiresAt) {
		s.renderHTML(w, 400, "Link expired", "This sign-in session expired. Start geminipc again in your terminal.")
		return
	}
	cookieVal, ok := s.readSignedCookie(r)
	if !ok || !hmac.Equal([]byte(cookieVal), []byte(sess.LoginID+"."+sess.OAuthState)) {
		s.renderHTML(w, 400, "Browser check failed", "Please open the sign-in link directly in this browser and try again.")
		return
	}

	ident, err := s.google.ExchangeAndVerify(r.Context(), code, s.nonce(sess.OAuthState))
	if err != nil {
		log.Printf("google callback verify failed: %v", err)
		s.renderHTML(w, 400, "Google sign-in failed", "Could not verify your Google account. Make sure your account has a verified email address.")
		return
	}
	if !s.emailAllowed(ident.Email) {
		s.renderNotAllowed(w, r, sess.LoginID)
		return
	}
	if !s.accountAllowed(w, r, sess.LoginID, ident.Sub) {
		return
	}
	updated, err := s.store.MarkAuthSessionGoogleVerified(r.Context(), sess.LoginID, ident.Sub, ident.Email)
	logDBError("save google account", err)
	if err != nil || !updated {
		s.renderHTML(w, 400, "Link expired", "This sign-in session is no longer valid. Start geminipc again.")
		return
	}
	s.renderApprovePage(w, sess.LoginID, sess.CSRFToken, sess.UserCode, sess.MachineLabel, ident.Email)
}

func (s *Server) emailAllowed(email string) bool {
	return s.allowedEmails == nil || s.allowedEmails[normalizeEmail(email)]
}

// endRefused stops the geminipc that waits for this sign-in. It hears the same as after Cancel, and only the browser says why:
// whoever started the sign-in may have sent the link to someone else to find out if that person's account is accepted.
func (s *Server) endRefused(r *http.Request, loginID string) {
	if err := s.store.RefuseAuthSession(r.Context(), loginID); err != nil {
		log.Printf("end refused sign-in: %v", err)
	}
}

func (s *Server) renderNotAllowed(w http.ResponseWriter, r *http.Request, loginID string) {
	s.endRefused(r, loginID)
	s.renderHTML(w, 403, "Account not allowed", "This service only accepts certain Google accounts, and this isn't one of them. To use another account, start geminipc again in your terminal. To get access, ask the person who runs this service.")
}

// accountAllowed shows why a Google account can't sign in, and returns false. A refusal ends the sign-in, a failed check does not.
func (s *Server) accountAllowed(w http.ResponseWriter, r *http.Request, loginID, sub string) bool {
	err := s.prov.CheckAccount(r.Context(), sub)
	switch {
	case err == nil:
		return true
	case errors.Is(err, ErrUserDisabled):
		s.endRefused(r, loginID)
		s.renderHTML(w, 403, "Account disabled", "This Google account is not allowed to use this service.")
	case errors.Is(err, ErrAccountDeleting):
		s.endRefused(r, loginID)
		s.renderHTML(w, 409, "Deletion in progress", "The data of this account is still being deleted. Try again in about 15 minutes.")
	default:
		log.Printf("check account: %v", err)
		s.renderHTML(w, 500, "Server error", "Could not check your account. Please try again.")
	}
	return false
}

func (s *Server) handleBrowserApprove(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		s.renderHTML(w, 400, "Invalid request", "Could not read form data.")
		return
	}
	loginID := r.PostFormValue("login_id")
	csrf := r.PostFormValue("csrf_token")
	decision := r.PostFormValue("decision")

	sess, err := s.store.GetAuthSession(r.Context(), loginID)
	logDBError("approve", err)
	if err != nil || time.Now().UTC().After(sess.ExpiresAt) || sess.Status != "google_verified" {
		s.renderHTML(w, 400, "Link expired", "This sign-in session has expired or was already completed.")
		return
	}
	cookieVal, ok := s.readSignedCookie(r)
	if !ok || !hmac.Equal([]byte(cookieVal), []byte(sess.LoginID+"."+sess.OAuthState)) || !hmac.Equal([]byte(csrf), []byte(sess.CSRFToken)) {
		s.renderHTML(w, 403, "Session mismatch", "Could not verify your browser session. Start geminipc again.")
		return
	}
	s.clearCookie(w)

	if decision != "approve" {
		_, _ = s.store.DecideAuthSession(r.Context(), sess.LoginID, "denied")
		s.renderHTML(w, 200, "Sign-in denied", "This computer was not connected. You can close this tab.")
		return
	}
	// The list may have changed since the callback, which saved the address in the session.
	if !s.emailAllowed(sess.Email) {
		s.renderNotAllowed(w, r, sess.LoginID)
		return
	}
	// The account is saved only now, so cancelling leaves nothing behind. It has to exist before the session is approved,
	// because geminipc may ask for its tunnel right after that.
	if !s.accountAllowed(w, r, sess.LoginID, sess.GoogleSub) {
		return
	}
	user, err := s.store.UpsertUser(r.Context(), sess.GoogleSub, sess.Email)
	if err != nil {
		log.Printf("upsert user: %v", err)
		s.renderHTML(w, 500, "Server error", "Could not save your account. Start geminipc again in your terminal.")
		return
	}
	if (user.DisabledAt != "" || user.DeletingAt != "") && !s.accountAllowed(w, r, sess.LoginID, sess.GoogleSub) {
		return
	}
	ok, err = s.store.DecideAuthSession(r.Context(), sess.LoginID, "approved")
	logDBError("approve", err)
	if err != nil || !ok {
		s.renderHTML(w, 400, "Already handled", "This sign-in request was already processed or expired.")
		return
	}
	s.renderPage(w, 200, pageData{Title: "Sign-in approved", State: "success", Email: sess.Email, Body: "Close this tab and return to your terminal to finish connecting."})
}

func (s *Server) handleAuthPollAPI(w http.ResponseWriter, r *http.Request) {
	if !s.pollLimit.allow(networkOf(clientIP(r), 64)) {
		w.Header().Set("Retry-After", "5")
		writeJSON(w, 429, map[string]string{"error": "polling too fast"})
		return
	}
	var req struct {
		LoginID      string `json:"login_id"`
		CodeVerifier string `json:"code_verifier"`
		OriginPort   int    `json:"origin_port"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "invalid request body"})
		return
	}
	sess, err := s.store.GetAuthSession(r.Context(), req.LoginID)
	if err != nil && !errors.Is(err, ErrNotFound) {
		log.Printf("poll: read sign-in: %v", err)
		writeJSON(w, 500, map[string]string{"error": "could not check the sign-in; try again in a moment"})
		return
	}
	if err != nil {
		writeJSON(w, 404, map[string]string{"status": "expired", "error": "sign-in session not found"})
		return
	}
	// Verify PKCE before revealing status beyond pending/expired.
	sum := sha256.Sum256([]byte(req.CodeVerifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	if !hmac.Equal([]byte(challenge), []byte(sess.CodeChallenge)) {
		writeJSON(w, 403, map[string]string{"error": "invalid code_verifier"})
		return
	}
	if time.Now().UTC().After(sess.ExpiresAt) {
		writeJSON(w, 410, map[string]string{"status": "expired", "error": "sign-in timed out"})
		return
	}
	switch sess.Status {
	case "pending", "google_verified":
		writeJSON(w, 202, map[string]string{"status": "pending"})
		return
	case "denied":
		writeJSON(w, 403, map[string]string{"status": "denied", "error": "sign-in was denied in the browser"})
		return
	case "consumed":
		writeJSON(w, 410, map[string]string{"status": "expired", "error": "sign-in session was already used"})
		return
	case "approved":
	default:
		writeJSON(w, 400, map[string]string{"error": "invalid session state"})
		return
	}

	// geminipc hangs up after 20 seconds and asks again. The sign-in must be open again by then, or it hears "already used".
	saveCtx := context.WithoutCancel(r.Context())
	ctx, cancel := context.WithTimeout(r.Context(), s.setupWait)
	defer cancel()
	consumed, err := s.store.ConsumeAuthSession(saveCtx, sess.LoginID)
	if err != nil {
		log.Printf("poll: use sign-in: %v", err)
		writeJSON(w, 500, map[string]string{"error": "could not check the sign-in; try again in a moment"})
		return
	}
	if !consumed {
		writeJSON(w, 410, map[string]string{"status": "expired", "error": "sign-in session was already used"})
		return
	}

	res, err := s.prov.EnsureProvisioned(ctx, sess.GoogleSub, sess.MachineID, sess.MachineLabel, req.OriginPort, true)
	if err != nil {
		// Reopen session on transient upstream/concurrency failures so the CLI poll can retry seamlessly.
		var pe PauseError
		if errors.As(err, &pe) || errors.Is(err, ErrClaimLost) ||
			(!errors.Is(err, ErrMachineLimitReached) && !errors.Is(err, ErrZoneCapacityReached) && !errors.Is(err, ErrUserDisabled) && !errors.Is(err, ErrAccountDeleting)) {
			s.reopen(saveCtx, sess.LoginID)
		}
		// Installed versions ask again after 429 and any 5xx, and give up with the message of any other error.
		switch {
		case errors.Is(err, ErrZoneCapacityReached):
			writeJSON(w, 409, map[string]string{"error": "this sign-in server is full and can't connect more computers right now; try again another day"})
		case errors.Is(err, ErrClaimLost):
			writeJSON(w, 503, map[string]string{"error": "this computer was changed at the same time; try again in a moment"})
		default:
			s.writeProvisionError(w, err)
		}
		return
	}

	relayToken := "gpc_" + randomHex(32)
	if err := s.store.SetMachineTokenHash(r.Context(), sess.GoogleSub, sess.MachineID, hashToken(relayToken)); err != nil {
		log.Printf("save token hash: %v", err)
		s.reopen(saveCtx, sess.LoginID)
		writeJSON(w, 500, map[string]string{"error": "could not save machine token"})
		return
	}

	log.Printf("provisioned login host=%s reused=%v", res.Hostname, res.Reused)
	writeJSON(w, 200, map[string]any{
		"status":       "approved",
		"email":        sess.Email,
		"hostname":     res.Hostname,
		"relay_token":  relayToken,
		"tunnel_token": res.TunnelToken,
	})
}

func (s *Server) reopen(ctx context.Context, loginID string) {
	if err := s.store.ReopenAuthSession(ctx, loginID); err != nil {
		log.Printf("reopen sign-in: %v", err)
	}
}

func (s *Server) authenticateMachine(r *http.Request) (Machine, User, int, string) {
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" {
		return Machine{}, User{}, 401, "missing bearer token; run geminipc login"
	}
	m, u, err := s.store.LookupMachineByTokenHash(r.Context(), hashToken(token))
	if errors.Is(err, ErrUserDisabled) {
		return Machine{}, User{}, 403, "this Google account has been disabled"
	}
	if err != nil && !errors.Is(err, ErrNotFound) {
		// Not 401, because that ends a running geminipc and tells the user to sign in again.
		log.Printf("check token: %v", err)
		return Machine{}, User{}, 500, "could not check the sign-in; try again in a moment"
	}
	if err != nil {
		return Machine{}, User{}, 401, "invalid or revoked sign-in; run geminipc login"
	}
	return m, u, 0, ""
}

func (s *Server) handleTunnelConnect(w http.ResponseWriter, r *http.Request) {
	m, u, code, msg := s.authenticateMachine(r)
	if code != 0 {
		writeJSON(w, code, map[string]string{"error": msg})
		return
	}
	// Any answer except 401 and 403 makes geminipc use its saved tunnel, or try again later.
	if !s.connectLimit.allow(m.UserSub + "/" + m.MachineID) {
		w.Header().Set("Retry-After", "60")
		writeJSON(w, 429, map[string]string{"error": "this computer connected too often; wait a few minutes and try again"})
		return
	}
	var req struct {
		OriginPort int  `json:"origin_port"`
		Recover    bool `json:"recover"`
	}
	_ = readJSON(w, r, &req)
	res, err := s.prov.EnsureProvisioned(r.Context(), m.UserSub, m.MachineID, m.MachineLabel, req.OriginPort, !req.Recover)
	if err != nil {
		s.writeProvisionError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{
		"email":        u.Email,
		"hostname":     res.Hostname,
		"tunnel_token": res.TunnelToken,
	})
}

func (s *Server) handleTunnelUnlink(w http.ResponseWriter, r *http.Request) {
	m, _, code, msg := s.authenticateMachine(r)
	if code != 0 {
		writeJSON(w, code, map[string]string{"error": msg})
		return
	}
	if err := s.prov.Unlink(r.Context(), m.UserSub, m.MachineID, true); err != nil {
		var pe PauseError
		if errors.As(err, &pe) {
			w.Header().Set("Retry-After", strconv.Itoa(max(1, int(math.Ceil(pe.RetryAfter.Seconds())))))
			writeJSON(w, 503, map[string]string{"error": pe.Error()})
			return
		}
		log.Printf("unlink failed host=%s: %v", m.Hostname, err)
		writeJSON(w, 500, map[string]string{"error": "signed out locally, but cleanup on Cloudflare failed; it will be retried"})
		return
	}
	log.Printf("unlinked host=%s", m.Hostname)
	writeJSON(w, 200, map[string]string{"status": "unlinked", "hostname": m.Hostname})
}

// handleAccountDelete deletes the account that the machine is signed in to, with all of its machines.
// Marking it already signs out this machine, so when Cloudflare fails the maintenance loop finishes the work, not the caller.
func (s *Server) handleAccountDelete(w http.ResponseWriter, r *http.Request) {
	m, _, code, msg := s.authenticateMachine(r)
	if code != 0 {
		writeJSON(w, code, map[string]string{"error": msg})
		return
	}
	if err := s.store.MarkUserDeleting(r.Context(), m.UserSub); err != nil {
		log.Printf("mark account for deletion host=%s: %v", m.Hostname, err)
		writeJSON(w, 500, map[string]string{"error": "could not delete the account; try again"})
		return
	}
	// geminipc waits 20 seconds for the answer. Closing the connection must not stop the work.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 12*time.Second)
	defer cancel()
	if err := s.prov.FinishDeletion(ctx, m.UserSub); err != nil && !errors.Is(err, ErrNotFound) {
		log.Printf("account deletion will be retried: %v", err)
		writeJSON(w, 202, map[string]string{"status": "deleting"})
		return
	}
	log.Print("deleted an account on request")
	writeJSON(w, 200, map[string]string{"status": "deleted"})
}

func (s *Server) writeProvisionError(w http.ResponseWriter, err error) {
	var pe PauseError
	switch {
	case errors.As(err, &pe):
		w.Header().Set("Retry-After", strconv.Itoa(max(1, int(math.Ceil(pe.RetryAfter.Seconds())))))
		writeJSON(w, 503, map[string]string{"error": pe.Error()})
	case errors.Is(err, ErrMachineLimitReached):
		writeJSON(w, 403, map[string]string{"error": err.Error() + ". Run geminipc logout on an unused computer to free a slot."})
	case errors.Is(err, ErrZoneCapacityReached):
		writeJSON(w, 503, map[string]string{"error": "subdomain capacity is currently full; try again later"})
	case errors.Is(err, ErrUserDisabled):
		writeJSON(w, 403, map[string]string{"error": "this Google account is disabled"})
	case errors.Is(err, ErrAccountDeleting):
		writeJSON(w, 403, map[string]string{"error": "the data of this account is still being deleted; try again in about 15 minutes"})
	case errors.Is(err, ErrClaimLost):
		writeJSON(w, 409, map[string]string{"error": "concurrent update in progress; please retry"})
	default:
		log.Printf("provision error: %v", err)
		writeJSON(w, 502, map[string]string{"error": "could not provision tunnel right now; try again in a moment"})
	}
}

// --- Cookie, crypto, HTML, and rate-limiting helpers ---

func (s *Server) signCookieValue(val string) string {
	mac := hmac.New(sha256.New, s.cookieSecret)
	mac.Write([]byte("cookie:" + val))
	return val + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// nonce ties Google's answer to one sign-in. It is derived from the session, so it needs no storage.
func (s *Server) nonce(oauthState string) string {
	mac := hmac.New(sha256.New, s.cookieSecret)
	mac.Write([]byte("nonce:" + oauthState))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *Server) setSignedCookie(w http.ResponseWriter, val string) {
	http.SetCookie(w, &http.Cookie{
		Name:     authCookieName,
		Value:    s.signCookieValue(val),
		Path:     "/auth/",
		MaxAge:   int(authSessionTTL.Seconds()),
		HttpOnly: true,
		Secure:   s.secureCookie,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) clearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     authCookieName,
		Value:    "",
		Path:     "/auth/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   s.secureCookie,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) readSignedCookie(r *http.Request) (string, bool) {
	c, err := r.Cookie(authCookieName)
	if err != nil {
		return "", false
	}
	idx := strings.LastIndex(c.Value, ".")
	if idx <= 0 {
		return "", false
	}
	val := c.Value[:idx]
	expected := s.signCookieValue(val)
	if !hmac.Equal([]byte(c.Value), []byte(expected)) {
		return "", false
	}
	return val, true
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func randomUserCode() string {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	out := make([]byte, 9)
	for i := range 8 {
		pos := i
		if i >= 4 {
			pos = i + 1
		}
		out[pos] = alphabet[int(b[i])%len(alphabet)]
	}
	out[4] = '-'
	return string(out)
}

func sanitizeLabel(s string) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	for _, r := range s {
		if r >= 0x20 && r <= 0x7e && b.Len() < 64 {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "this computer"
	}
	return b.String()
}

// clientIP trusts the header only because nothing but Cloudflare can reach the relay. See the README.
func clientIP(r *http.Request) netip.Addr {
	if ip, err := netip.ParseAddr(strings.TrimSpace(r.Header.Get("CF-Connecting-IP"))); err == nil {
		return ip.Unmap()
	}
	addr, _ := netip.ParseAddrPort(r.RemoteAddr)
	return addr.Addr().Unmap()
}

// networkOf returns what a rate limit counts: an IPv4 address, or the network that an IPv6 address belongs to.
func networkOf(ip netip.Addr, bits int) string {
	if prefix, err := ip.Prefix(bits); err == nil && ip.Is6() {
		return prefix.String()
	}
	return ip.String()
}

func readJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	data, err := io.ReadAll(r.Body)
	if err != nil {
		return err
	}
	if len(bytesTrimSpace(data)) == 0 {
		return nil
	}
	return json.Unmarshal(data, dst)
}

func bytesTrimSpace(b []byte) []byte {
	return []byte(strings.TrimSpace(string(b)))
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

//go:embed signin.html
var signInHTML string

var signInPage = template.Must(template.New("signin").Parse(signInHTML))

type pageData struct {
	Title, Body, State                     string
	LoginID, CSRFToken, Code, Label, Email string
	HasPolicy                              bool
}

func (s *Server) renderPage(w http.ResponseWriter, status int, data pageData) {
	data.HasPolicy = s.site.hasPolicy()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", pageCSP)
	w.Header().Set("Cache-Control", noTransform)
	w.WriteHeader(status)
	if err := signInPage.Execute(w, data); err != nil {
		log.Printf("render sign-in: %v", err)
	}
}

func (s *Server) renderHTML(w http.ResponseWriter, status int, title, body string) {
	s.renderPage(w, status, pageData{Title: title, Body: body, State: "notice"})
}

func (s *Server) renderApprovePage(w http.ResponseWriter, loginID, csrfToken, userCode, label, email string) {
	s.renderPage(w, 200, pageData{Title: "Confirm sign-in", State: "verify", LoginID: loginID, CSRFToken: csrfToken, Code: userCode, Label: label, Email: email})
}

// maxRateKeys limits the memory of a rate limiter.
const maxRateKeys = 10000

// rateLimiter allows max requests for each key in a window, which starts with the first request.
type rateLimiter struct {
	mu      sync.Mutex
	max     int
	window  time.Duration
	entries map[string]rateWindow
}

type rateWindow struct {
	start time.Time
	n     int
}

func newRateLimiter(max int, window time.Duration) *rateLimiter {
	return &rateLimiter{max: max, window: window, entries: map[string]rateWindow{}}
}

func (l *rateLimiter) allow(key string) bool {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	e, known := l.entries[key]
	if !known && len(l.entries) >= maxRateKeys {
		l.makeRoom(now)
	}
	if now.Sub(e.start) >= l.window {
		e = rateWindow{start: now}
	}
	if e.n >= l.max {
		return false
	}
	e.n++
	l.entries[key] = e
	return true
}

// makeRoom removes what is over. If that isn't enough, it forgets a tenth of the rest, because refusing new keys
// would let a flood lock everyone out.
func (l *rateLimiter) makeRoom(now time.Time) {
	for k, e := range l.entries {
		if now.Sub(e.start) >= l.window {
			delete(l.entries, k)
		}
	}
	for k := range l.entries {
		if len(l.entries) <= maxRateKeys*9/10 {
			return
		}
		delete(l.entries, k)
	}
}
