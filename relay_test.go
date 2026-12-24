package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeCF struct {
	mu           sync.Mutex
	tunnels      map[string]*CFTunnel
	configs      map[string][]IngressRule
	tokens       map[string]string
	inUse        map[string]bool
	dns          map[string]CFDNSRecord
	nextID       int
	pauseErr     error
	createCalls  int
	tokenCalls   int
	getCalls     int
	deleteCalls  int
	dnsDelCalls  int
	disconnCalls int
}

func newFakeCF() *fakeCF {
	return &fakeCF{
		tunnels: map[string]*CFTunnel{},
		configs: map[string][]IngressRule{},
		tokens:  map[string]string{},
		inUse:   map[string]bool{},
		dns:     map[string]CFDNSRecord{},
	}
}

func (f *fakeCF) FindTunnelByName(_ context.Context, name string) (*CFTunnel, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.pauseErr != nil {
		return nil, f.pauseErr
	}
	for _, t := range f.tunnels {
		if t.Name == name && t.DeletedAt == "" {
			cp := *t
			return &cp, nil
		}
	}
	return nil, ErrNotFound
}

func (f *fakeCF) GetTunnel(_ context.Context, tunnelID string) (*CFTunnel, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.getCalls++
	if f.pauseErr != nil {
		return nil, f.pauseErr
	}
	t, ok := f.tunnels[tunnelID]
	if !ok || t.DeletedAt != "" {
		return nil, ErrNotFound
	}
	cp := *t
	return &cp, nil
}

func (f *fakeCF) CreateTunnel(_ context.Context, name string) (*CFTunnel, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.createCalls++
	if f.pauseErr != nil {
		return nil, f.pauseErr
	}
	f.nextID++
	id := fmt.Sprintf("tun-%d", f.nextID)
	t := &CFTunnel{
		ID:        id,
		Name:      name,
		Status:    "inactive",
		CreatedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}
	f.tunnels[id] = t
	f.tokens[id] = "tok-" + id
	cp := *t
	return &cp, nil
}

func (f *fakeCF) PutTunnelConfig(_ context.Context, tunnelID string, ingress []IngressRule) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.pauseErr != nil {
		return f.pauseErr
	}
	if _, ok := f.tunnels[tunnelID]; !ok {
		return ErrNotFound
	}
	f.configs[tunnelID] = append([]IngressRule(nil), ingress...)
	return nil
}

func (f *fakeCF) GetTunnelToken(_ context.Context, tunnelID string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tokenCalls++
	if f.pauseErr != nil {
		return "", f.pauseErr
	}
	tok, ok := f.tokens[tunnelID]
	if !ok {
		return "", ErrNotFound
	}
	return tok, nil
}

func (f *fakeCF) DisconnectTunnel(_ context.Context, tunnelID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.disconnCalls++
	f.inUse[tunnelID] = false
	return nil
}

func (f *fakeCF) DeleteTunnel(_ context.Context, tunnelID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deleteCalls++
	if f.pauseErr != nil {
		return f.pauseErr
	}
	if f.inUse[tunnelID] {
		return ErrTunnelInUse
	}
	delete(f.tunnels, tunnelID)
	delete(f.configs, tunnelID)
	delete(f.tokens, tunnelID)
	return nil
}

func (f *fakeCF) ListDNSRecords(_ context.Context, hostname string) ([]CFDNSRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.pauseErr != nil {
		return nil, f.pauseErr
	}
	var out []CFDNSRecord
	for _, r := range f.dns {
		if r.Name == hostname {
			out = append(out, r)
		}
	}
	return out, nil
}

func (f *fakeCF) CreateDNSRecord(_ context.Context, rec CFDNSRecord) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.pauseErr != nil {
		return "", f.pauseErr
	}
	f.nextID++
	rec.ID = fmt.Sprintf("dns-%d", f.nextID)
	f.dns[rec.ID] = rec
	return rec.ID, nil
}

func (f *fakeCF) UpdateDNSRecord(_ context.Context, id string, rec CFDNSRecord) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.pauseErr != nil {
		return f.pauseErr
	}
	if _, ok := f.dns[id]; !ok {
		return ErrNotFound
	}
	rec.ID = id
	f.dns[id] = rec
	return nil
}

func (f *fakeCF) DeleteDNSRecord(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dnsDelCalls++
	if f.pauseErr != nil {
		return f.pauseErr
	}
	delete(f.dns, id)
	return nil
}

type fakeGoogle struct {
	ident     GoogleIdentity
	err       error
	sent, got string // nonces
}

func (g *fakeGoogle) AuthURL(state, nonce string) string {
	g.sent = nonce
	return "https://google.test/auth?state=" + url.QueryEscape(state)
}

func (g *fakeGoogle) ExchangeAndVerify(_ context.Context, _, nonce string) (GoogleIdentity, error) {
	g.got = nonce
	return g.ident, g.err
}

type testEnv struct {
	store  *Store
	cf     *fakeCF
	prov   *Provisioner
	google *fakeGoogle
	srv    *Server
	ts     *httptest.Server
}

func newTestEnv(t *testing.T, maxUser, maxDNS int) *testEnv {
	t.Helper()
	store, err := OpenStore(filepath.Join(t.TempDir(), "relay.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })

	cf := newFakeCF()
	prov := NewProvisioner(store, cf, ProvisionConfig{
		BaseDomain:          "relay.example.org",
		ServerSalt:          "test-salt-1234",
		MaxMachinesPerUser:  maxUser,
		MaxActiveDNSRecords: maxDNS,
		IdleReapDays:        defaultIdleReapDays,
	})
	google := &fakeGoogle{ident: GoogleIdentity{Sub: "sub-alice", Email: "alice@example.com"}}
	srv := NewServer(store, prov, google, "http://127.0.0.1", "test-cookie-secret")
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	srv.apiBaseURL = ts.URL
	return &testEnv{store: store, cf: cf, prov: prov, google: google, srv: srv, ts: ts}
}

func pkcePair() (verifier, challenge string) {
	verifier = randomHex(32)
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return verifier, challenge
}

func completeLogin(t *testing.T, env *testEnv, machineID, label string) (status int, body map[string]any) {
	t.Helper()
	verifier, challenge := pkcePair()

	startReq, _ := json.Marshal(map[string]any{
		"machine_id":     machineID,
		"machine_label":  label,
		"code_challenge": challenge,
	})
	resp, err := http.Post(env.ts.URL+"/v1/auth/start", "application/json", bytes.NewReader(startReq))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("start status = %d", resp.StatusCode)
	}
	var started struct {
		LoginID  string `json:"login_id"`
		UserCode string `json:"user_code"`
		AuthURL  string `json:"auth_url"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&started); err != nil {
		t.Fatal(err)
	}

	jar, _ := cookiejar.New(nil)
	browser := &http.Client{
		Jar: jar,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// Browser visits /auth/start -> sets cookie and redirects to Google.
	r1, err := browser.Get(started.AuthURL)
	if err != nil {
		t.Fatal(err)
	}
	r1.Body.Close()
	if r1.StatusCode != 302 {
		t.Fatalf("auth/start status = %d", r1.StatusCode)
	}
	loc, _ := url.Parse(r1.Header.Get("Location"))
	state := loc.Query().Get("state")

	// Google redirects back to /auth/google/callback.
	r2, err := browser.Get(env.ts.URL + "/auth/google/callback?code=fake-code&state=" + url.QueryEscape(state))
	if err != nil {
		t.Fatal(err)
	}
	pageBytes, _ := io.ReadAll(r2.Body)
	r2.Body.Close()
	if r2.StatusCode != 200 {
		t.Fatalf("callback status = %d body=%s", r2.StatusCode, pageBytes)
	}
	if !strings.Contains(string(pageBytes), started.UserCode) {
		t.Fatalf("approve page missing user_code %q", started.UserCode)
	}

	// Extract CSRF token from form.
	sess, err := env.store.GetAuthSession(context.Background(), started.LoginID)
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{
		"login_id":   {started.LoginID},
		"csrf_token": {sess.CSRFToken},
		"decision":   {"approve"},
	}
	r3, err := browser.PostForm(env.ts.URL+"/auth/approve", form)
	if err != nil {
		t.Fatal(err)
	}
	r3.Body.Close()
	if r3.StatusCode != 200 {
		t.Fatalf("approve status = %d", r3.StatusCode)
	}

	// CLI polls with PKCE verifier.
	pollReq, _ := json.Marshal(map[string]any{
		"login_id":      started.LoginID,
		"code_verifier": verifier,
		"origin_port":   3006,
	})
	r4, err := http.Post(env.ts.URL+"/v1/auth/poll", "application/json", bytes.NewReader(pollReq))
	if err != nil {
		t.Fatal(err)
	}
	defer r4.Body.Close()
	_ = json.NewDecoder(r4.Body).Decode(&body)
	return r4.StatusCode, body
}

func TestFullLoginConnectLogoutFlow(t *testing.T) {
	env := newTestEnv(t, 3, 190)

	// 1. Login provisions deterministic subdomain + tunnel + path-restricted ingress.
	code, body := completeLogin(t, env, "machine-alpha-001", "Work Laptop")
	if code != 200 {
		t.Fatalf("login poll status=%d body=%v", code, body)
	}
	host := body["hostname"].(string)
	relayToken := body["relay_token"].(string)
	tunToken := body["tunnel_token"].(string)
	if !strings.HasPrefix(host, "pc-") || !strings.HasSuffix(host, ".relay.example.org") {
		t.Fatalf("unexpected hostname %q", host)
	}
	if strings.Count(strings.TrimSuffix(host, ".relay.example.org"), ".") != 0 {
		t.Fatalf("hostname must be single-level subdomain for Free Universal SSL: %q", host)
	}
	if relayToken == "" || tunToken == "" {
		t.Fatalf("missing tokens: %v", body)
	}

	// Verify ingress rules restrict paths & target loopback only.
	if len(env.cf.configs) != 1 {
		t.Fatalf("expected 1 tunnel config, got %d", len(env.cf.configs))
	}
	for _, rules := range env.cf.configs {
		if len(rules) != 2 || rules[0].Service != "http://127.0.0.1:3006" || rules[0].Path != allowedIngressPathRegex || rules[1].Service != "http_status:404" {
			t.Fatalf("unexpected ingress rules: %+v", rules)
		}
	}

	// 2. Startup /v1/tunnels/connect reuses existing tunnel without recreating it.
	createsBefore := env.cf.createCalls
	req, _ := http.NewRequest("POST", env.ts.URL+"/v1/tunnels/connect", strings.NewReader(`{"origin_port":3006}`))
	req.Header.Set("Authorization", "Bearer "+relayToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var connResp map[string]string
	_ = json.NewDecoder(resp.Body).Decode(&connResp)
	resp.Body.Close()
	if resp.StatusCode != 200 || connResp["hostname"] != host || connResp["tunnel_token"] != tunToken {
		t.Fatalf("connect failed: status=%d body=%v", resp.StatusCode, connResp)
	}
	if env.cf.createCalls != createsBefore {
		t.Fatalf("expected tunnel reuse, got extra create calls")
	}

	// 3. Re-login on same machine returns the exact same deterministic hostname.
	code2, body2 := completeLogin(t, env, "machine-alpha-001", "Work Laptop")
	if code2 != 200 || body2["hostname"] != host {
		t.Fatalf("re-login changed hostname: got %v want %s", body2, host)
	}
	relayToken = body2["relay_token"].(string)

	// 4. Logout revokes token and tears down DNS + tunnel (even if active).
	for tid := range env.cf.tunnels {
		env.cf.inUse[tid] = true
	}
	ureq, _ := http.NewRequest("POST", env.ts.URL+"/v1/tunnels/unlink", nil)
	ureq.Header.Set("Authorization", "Bearer "+relayToken)
	uresp, err := http.DefaultClient.Do(ureq)
	if err != nil {
		t.Fatal(err)
	}
	uresp.Body.Close()
	if uresp.StatusCode != 200 {
		t.Fatalf("unlink status=%d", uresp.StatusCode)
	}
	if len(env.cf.tunnels) != 0 || len(env.cf.dns) != 0 || env.cf.disconnCalls != 1 {
		t.Fatalf("expected tunnel+DNS deleted after force disconnect: tunnels=%d dns=%d disconn=%d",
			len(env.cf.tunnels), len(env.cf.dns), env.cf.disconnCalls)
	}

	// Old token is now rejected.
	creq, _ := http.NewRequest("POST", env.ts.URL+"/v1/tunnels/connect", nil)
	creq.Header.Set("Authorization", "Bearer "+relayToken)
	cresp, err := http.DefaultClient.Do(creq)
	if err != nil {
		t.Fatal(err)
	}
	cresp.Body.Close()
	if cresp.StatusCode != 401 {
		t.Fatalf("expected 401 after unlink, got %d", cresp.StatusCode)
	}
}

func TestMachineLimitAndZoneCap(t *testing.T) {
	env := newTestEnv(t, 3, 4)
	for i := 1; i <= 3; i++ {
		code, body := completeLogin(t, env, fmt.Sprintf("machine-0000000%d", i), "PC")
		if code != 200 {
			t.Fatalf("machine %d failed: %d %v", i, code, body)
		}
	}
	// 4th distinct machine for same user is rejected.
	code, body := completeLogin(t, env, "machine-00000004", "Fourth PC")
	if code != 403 {
		t.Fatalf("expected 403 at 4th machine, got %d %v", code, body)
	}
	// Re-login on an existing machine still works at cap!
	code, _ = completeLogin(t, env, "machine-00000002", "PC2")
	if code != 200 {
		t.Fatalf("re-login at cap failed: %d", code)
	}
	// Another user can take slot 4 (reaching global maxDNS=4), then slot 5 fails with 503.
	env.google.ident = GoogleIdentity{Sub: "sub-bob", Email: "bob@example.com"}
	code, _ = completeLogin(t, env, "bob-machine-0001", "Bob PC 1")
	if code != 200 {
		t.Fatalf("bob machine 1 failed: %d", code)
	}
	code, _ = completeLogin(t, env, "bob-machine-0002", "Bob PC 2")
	if code != 409 {
		t.Fatalf("expected 409 at global DNS cap, got %d", code)
	}
}

func TestIdleReaperAndSelfHealingConnect(t *testing.T) {
	env := newTestEnv(t, 3, 190)
	code, body := completeLogin(t, env, "machine-idle-001", "Old PC")
	if code != 200 {
		t.Fatalf("login failed: %d", code)
	}
	host := body["hostname"].(string)
	relayToken := body["relay_token"].(string)

	// Started four days ago but still connected: keep it.
	old := time.Now().UTC().AddDate(0, 0, -4).Format(time.RFC3339Nano)
	if _, err := env.store.db.Exec(`UPDATE machines SET last_connected_at = ?`, old); err != nil {
		t.Fatal(err)
	}
	for _, tun := range env.cf.tunnels {
		tun.Status = "healthy"
	}
	if n, err := env.prov.ReapIdle(context.Background()); n != 0 || err != nil {
		t.Fatalf("reaped a connected computer: (%d, %v)", n, err)
	}

	// Disconnected for longer than the limit: free it.
	_, err := env.store.db.Exec(`UPDATE machines SET last_connected_at = ?`, old)
	if err != nil {
		t.Fatal(err)
	}
	for _, tun := range env.cf.tunnels {
		tun.Status = "down"
		tun.ConnsInactiveAt = old
	}

	reaped, err := env.prov.ReapIdle(context.Background())
	if err != nil || reaped != 1 {
		t.Fatalf("reap got (%d, %v), want (1, nil)", reaped, err)
	}
	if len(env.cf.tunnels) != 0 || len(env.cf.dns) != 0 {
		t.Fatalf("expected tunnel and DNS reclaimed, got tunnels=%d dns=%d", len(env.cf.tunnels), len(env.cf.dns))
	}

	// Returning user reconnects with existing relayToken -> transparently gets the EXACT same hostname back!
	req, _ := http.NewRequest("POST", env.ts.URL+"/v1/tunnels/connect", strings.NewReader(`{"origin_port":3006}`))
	req.Header.Set("Authorization", "Bearer "+relayToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var connResp map[string]string
	_ = json.NewDecoder(resp.Body).Decode(&connResp)
	resp.Body.Close()
	if resp.StatusCode != 200 || connResp["hostname"] != host {
		t.Fatalf("self-heal connect failed: status=%d body=%v want host=%s", resp.StatusCode, connResp, host)
	}
	if len(env.cf.tunnels) != 1 || len(env.cf.dns) != 1 {
		t.Fatalf("expected recreated tunnel+DNS, got tunnels=%d dns=%d", len(env.cf.tunnels), len(env.cf.dns))
	}
}

func TestCloudflarePauseAndBan(t *testing.T) {
	env := newTestEnv(t, 3, 190)
	code, body := completeLogin(t, env, "machine-ban-0001", "Laptop")
	if code != 200 {
		t.Fatalf("login failed: %d", code)
	}
	host := body["hostname"].(string)
	relayToken := body["relay_token"].(string)

	// Simulate Cloudflare 429 pause -> 503 + Retry-After.
	env.cf.pauseErr = PauseError{RetryAfter: 25 * time.Second}
	req, _ := http.NewRequest("POST", env.ts.URL+"/v1/tunnels/connect", strings.NewReader(`{"origin_port":3006,"recover":true}`))
	req.Header.Set("Authorization", "Bearer "+relayToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 503 || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("expected 503 with Retry-After, got %d (%q)", resp.StatusCode, resp.Header.Get("Retry-After"))
	}
	env.cf.pauseErr = nil

	// Ban by hostname tears down everything and blocks future connects.
	email, removed, err := env.prov.BanTarget(context.Background(), host)
	if err != nil || email != "alice@example.com" || removed != 1 {
		t.Fatalf("ban got (%q, %d, %v)", email, removed, err)
	}
	if len(env.cf.tunnels) != 0 || len(env.cf.dns) != 0 {
		t.Fatalf("expected resources torn down on ban")
	}
	req2, _ := http.NewRequest("POST", env.ts.URL+"/v1/tunnels/connect", nil)
	req2.Header.Set("Authorization", "Bearer "+relayToken)
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != 401 && resp2.StatusCode != 403 {
		t.Fatalf("expected 401/403 for banned user, got %d", resp2.StatusCode)
	}
}

func TestGoogleOIDCSignatureVerification(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	kid := "test-kid-1"
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		eBytes := big.NewInt(int64(priv.PublicKey.E)).Bytes()
		writeJSON(w, 200, map[string]any{
			"keys": []map[string]any{{
				"kid": kid,
				"kty": "RSA",
				"n":   base64.RawURLEncoding.EncodeToString(priv.PublicKey.N.Bytes()),
				"e":   base64.RawURLEncoding.EncodeToString(eBytes),
			}},
		})
	}))
	defer jwks.Close()

	signJWT := func(claims map[string]any) string {
		h, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": kid})
		p, _ := json.Marshal(claims)
		unsigned := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p)
		sum := sha256.Sum256([]byte(unsigned))
		sig, err := rsa.SignPKCS1v15(rand.Reader, priv, 5 /* crypto.SHA256 */, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		return unsigned + "." + base64.RawURLEncoding.EncodeToString(sig)
	}

	g := NewGoogleOIDC("client-123", "secret-xyz", "https://api.example.com/auth/google/callback")
	g.jwksURL = jwks.URL

	good := signJWT(map[string]any{
		"iss":            "https://accounts.google.com",
		"aud":            "client-123",
		"sub":            "10987654321",
		"email":          "User@Example.com",
		"email_verified": true,
		"nonce":          "nonce-1",
		"exp":            time.Now().Add(time.Hour).Unix(),
	})
	for _, nonce := range []string{"", "other"} {
		if _, err := g.verifyIDToken(context.Background(), good, nonce); err == nil {
			t.Fatalf("nonce %q was accepted", nonce)
		}
	}
	noNonce := signJWT(map[string]any{
		"iss": "https://accounts.google.com", "aud": "client-123", "sub": "1", "email": "user@example.com",
		"email_verified": true, "exp": time.Now().Add(time.Hour).Unix(),
	})
	for _, nonce := range []string{"", "nonce-1"} {
		if _, err := g.verifyIDToken(context.Background(), noNonce, nonce); err == nil {
			t.Fatalf("a token without a nonce was accepted for %q", nonce)
		}
	}
	ident, err := g.verifyIDToken(context.Background(), good, "nonce-1")
	if err != nil || ident.Sub != "10987654321" || ident.Email != "user@example.com" {
		t.Fatalf("verify good token: (%+v, %v)", ident, err)
	}

	unverified := signJWT(map[string]any{
		"iss":            "https://accounts.google.com",
		"aud":            "client-123",
		"sub":            "10987654321",
		"email":          "user@example.com",
		"email_verified": false,
		"nonce":          "nonce-1",
		"exp":            time.Now().Add(time.Hour).Unix(),
	})
	if _, err := g.verifyIDToken(context.Background(), unverified, "nonce-1"); err == nil {
		t.Fatal("expected unverified email to be rejected")
	}

	// Ensure wrong PKCE verifier is rejected on poll.
	env := newTestEnv(t, 3, 190)
	_, ch := pkcePair()
	sreq, _ := json.Marshal(map[string]any{"machine_id": "machine-pkce-001", "code_challenge": ch})
	sresp, _ := http.Post(env.ts.URL+"/v1/auth/start", "application/json", bytes.NewReader(sreq))
	var started struct {
		LoginID string `json:"login_id"`
	}
	_ = json.NewDecoder(sresp.Body).Decode(&started)
	sresp.Body.Close()

	preq, _ := json.Marshal(map[string]any{"login_id": started.LoginID, "code_verifier": "wrong-verifier"})
	presp, _ := http.Post(env.ts.URL+"/v1/auth/poll", "application/json", bytes.NewReader(preq))
	presp.Body.Close()
	if presp.StatusCode != 403 {
		t.Fatalf("expected 403 for wrong PKCE verifier, got %d", presp.StatusCode)
	}
	if !errors.Is(ErrNotFound, ErrNotFound) {
		t.Fatal("unreachable")
	}
}

func TestApprovalMarkup(t *testing.T) {
	w := httptest.NewRecorder()
	(&Server{}).renderApprovePage(w, "login", "csrf", "ABCD-2345", "<script>alert(1)</script>", "user@example.com")
	html := w.Body.String()
	for _, part := range []string{"ABCD-2345", "user@example.com", "&lt;script&gt;", `name="login_id" value="login"`, `name="csrf_token" value="csrf"`, `value="approve"`, `value="deny"`} {
		if !strings.Contains(html, part) {
			t.Errorf("missing %s", part)
		}
	}
	if strings.Contains(html, "<script>") {
		t.Fatal("unescaped computer label")
	}
}
