package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func post(t *testing.T, env *testEnv, path, token string) int {
	t.Helper()
	req, _ := http.NewRequest("POST", env.ts.URL+path, strings.NewReader(`{"origin_port":3006}`))
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func login(t *testing.T, env *testEnv, machine string) (host, token string) {
	t.Helper()
	code, body := completeLogin(t, env, machine, "PC")
	if code != 200 {
		t.Fatalf("login: %d %v", code, body)
	}
	return body["hostname"].(string), body["relay_token"].(string)
}

func count(t *testing.T, env *testEnv, query string, args ...any) (n int) {
	t.Helper()
	if err := env.store.db.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// openSignIn goes through Google and stops at the approval page.
func openSignIn(t *testing.T, env *testEnv) (*http.Client, string, *http.Response, string) {
	t.Helper()
	_, challenge := pkcePair()
	raw, _ := json.Marshal(map[string]any{"machine_id": "machine-open-001", "code_challenge": challenge})
	resp, err := http.Post(env.ts.URL+"/v1/auth/start", "application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	var started struct {
		LoginID string `json:"login_id"`
		AuthURL string `json:"auth_url"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&started)
	resp.Body.Close()
	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err = browser.Get(started.AuthURL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	to, _ := url.Parse(resp.Header.Get("Location"))
	resp, err = browser.Get(env.ts.URL + "/auth/google/callback?code=c&state=" + to.Query().Get("state"))
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return browser, started.LoginID, resp, string(page)
}

func decide(t *testing.T, env *testEnv, browser *http.Client, loginID, decision string) int {
	t.Helper()
	sess, err := env.store.GetAuthSession(context.Background(), loginID)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := browser.PostForm(env.ts.URL+"/auth/approve", url.Values{"login_id": {loginID}, "csrf_token": {sess.CSRFToken}, "decision": {decision}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func TestPublicPages(t *testing.T) {
	env := newTestEnv(t, 3, 190)
	get := func(path string) (*http.Response, string) {
		resp, err := http.Get(env.ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp, string(body)
	}
	for path, want := range map[string]int{"/": 200, "/privacy": 404, "/terms": 404, "/other": 404} {
		if resp, body := get(path); resp.StatusCode != want || strings.Contains(body, `href="/privacy"`) {
			t.Errorf("without contact settings, %s: %d", path, resp.StatusCode)
		}
	}
	env.srv.site = siteInfo{Operator: "Sam <Example>", Contact: "help@example.org"}
	for path, want := range map[string][]string{
		"/":        {`href="/privacy"`, "3 by default", "not affiliated", "it doesn't contact this service to connect that way."},
		"/privacy": {"Sam &lt;Example&gt;", `href="mailto:help@example.org"`, "about 3 days", "12 months", "geminipc delete-account", "it doesn't contact this service to connect that way, but data from an earlier Google sign-in stays here until it is deleted as described below."},
		"/terms":   {"Sam &lt;Example&gt;", "Report abuse"},
	} {
		resp, body := get(path)
		if resp.StatusCode != 200 || !strings.Contains(resp.Header.Get("Cache-Control"), "no-transform") || !strings.HasSuffix(strings.TrimSpace(body), "</html>") {
			t.Errorf("%s: %d %v", path, resp.StatusCode, resp.Header)
		}
		for _, part := range want {
			if !strings.Contains(body, part) {
				t.Errorf("%s has no %q", path, part)
			}
		}
	}
	if resp, _ := get("/other"); resp.StatusCode != 404 {
		t.Errorf("/other: %d", resp.StatusCode)
	}
	_, _, _, page := openSignIn(t, env)
	if strings.Count(page, `href="/privacy"`) != 2 {
		t.Error("the approval page has no privacy links")
	}
	w := httptest.NewRecorder()
	env.srv.renderHTML(w, 400, "Link expired", "x")
	if !strings.Contains(w.Body.String(), `href="/privacy"`) {
		t.Error("the notice page has no privacy link")
	}
}

func TestSavedOnlyWhenApproved(t *testing.T) {
	env := newTestEnv(t, 3, 190)
	browser, id, resp, _ := openSignIn(t, env)
	if resp.StatusCode != 200 || env.google.sent == "" || env.google.sent != env.google.got {
		t.Fatalf("callback %d, nonce sent %q, checked %q", resp.StatusCode, env.google.sent, env.google.got)
	}
	first := env.google.sent
	if code := decide(t, env, browser, id, "deny"); code != 200 || count(t, env, `SELECT COUNT(*) FROM users`) != 0 {
		t.Fatalf("cancelling saved the account (%d)", code)
	}
	browser, id, _, _ = openSignIn(t, env)
	if env.google.sent == first {
		t.Error("two sign-ins used the same nonce")
	}
	if code := decide(t, env, browser, id, "approve"); code != 200 || count(t, env, `SELECT COUNT(*) FROM users`) != 1 {
		t.Fatalf("approving did not save the account (%d)", code)
	}
}

func TestDeleteAccount(t *testing.T) {
	env := newTestEnv(t, 3, 190)
	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)

	env.google.ident = GoogleIdentity{Sub: "sub-bob", Email: "bob@example.com"}
	_, bobToken := login(t, env, "bob-machine-0001")
	env.google.ident = GoogleIdentity{Sub: "sub-alice", Email: "alice@example.com"}
	host, token := login(t, env, "machine-one-001")
	_, second := login(t, env, "machine-two-001")

	// Cloudflare fails: the account is signed out at once and the maintenance loop finishes later.
	env.cf.pauseErr = PauseError{RetryAfter: time.Second}
	if code := post(t, env, "/v1/account/delete", token); code != 202 {
		t.Fatalf("delete while Cloudflare is paused: %d", code)
	}
	for _, tok := range []string{token, second} {
		if code := post(t, env, "/v1/tunnels/connect", tok); code != 401 {
			t.Errorf("connect during deletion: %d", code)
		}
	}
	if _, _, resp, _ := openSignIn(t, env); resp.StatusCode != 409 {
		t.Errorf("sign-in during deletion: %d", resp.StatusCode)
	}
	if err := env.prov.CleanUp(context.Background()); err == nil {
		t.Error("cleanup hid the Cloudflare error")
	}
	env.cf.pauseErr = nil
	if err := env.prov.CleanUp(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"users WHERE google_sub", "machines WHERE user_sub", "auth_sessions WHERE google_sub"} {
		if n := count(t, env, `SELECT COUNT(*) FROM `+table+` = 'sub-alice'`); n != 0 {
			t.Errorf("%d rows left in %s", n, table)
		}
	}
	if len(env.cf.tunnels) != 1 || len(env.cf.dns) != 1 || post(t, env, "/v1/tunnels/connect", bobToken) != 200 {
		t.Error("another user's connection was touched")
	}

	// Signing up again gives the same address, and deletion finishes at once when Cloudflare works.
	again, token := login(t, env, "machine-one-001")
	if again != host {
		t.Errorf("address changed from %s to %s", host, again)
	}
	for id := range env.cf.tunnels {
		env.cf.inUse[id] = true
	}
	if code := post(t, env, "/v1/account/delete", token); code != 200 || count(t, env, `SELECT COUNT(*) FROM users`) != 1 {
		t.Errorf("delete: %d", code)
	}
	if code := post(t, env, "/v1/account/delete", token); code != 401 {
		t.Errorf("second delete: %d", code)
	}
	if code := post(t, env, "/v1/tunnels/unlink", bobToken); code != 200 {
		t.Errorf("unlink: %d", code)
	}
	if strings.Contains(logs.String(), "@") || !strings.Contains(logs.String(), "unlinked host=") {
		t.Errorf("logs: %s", logs.String())
	}
}

func TestDeletedAccountStaysBanned(t *testing.T) {
	env := newTestEnv(t, 3, 190)
	ctx := context.Background()
	host, _ := login(t, env, "machine-ban-0001")
	if _, _, err := env.prov.BanTarget(ctx, host); err != nil {
		t.Fatal(err)
	}
	u, err := env.prov.FindUser(ctx, "ALICE@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := env.store.MarkUserDeleting(ctx, u.GoogleSub); err != nil {
		t.Fatal(err)
	}
	if err := env.prov.FinishDeletion(ctx, u.GoogleSub); err != nil {
		t.Fatal(err)
	}
	if n := count(t, env, `SELECT COUNT(*) FROM users`) + count(t, env, `SELECT COUNT(*) FROM machines`); n != 0 {
		t.Errorf("%d rows left", n)
	}
	if _, _, resp, _ := openSignIn(t, env); resp.StatusCode != 403 {
		t.Errorf("a banned account signed in again: %d", resp.StatusCode)
	}
	if err := env.store.RemoveBan(ctx, env.prov.BanID(u.GoogleSub)); err != nil {
		t.Fatal(err)
	}
	login(t, env, "machine-ban-0001")
}

// hookCF runs a function right after Cloudflare created something, while the setup has not saved it yet.
type hookCF struct {
	*fakeCF
	tunnel, dns func()
}

func (h *hookCF) CreateTunnel(ctx context.Context, name string) (*CFTunnel, error) {
	tun, err := h.fakeCF.CreateTunnel(ctx, name)
	if h.tunnel != nil {
		h.tunnel()
	}
	return tun, err
}

func (h *hookCF) CreateDNSRecord(ctx context.Context, rec CFDNSRecord) (string, error) {
	id, err := h.fakeCF.CreateDNSRecord(ctx, rec)
	if h.dns != nil {
		h.dns()
	}
	return id, err
}

func TestDeleteDuringSetup(t *testing.T) {
	ctx := context.Background()
	for _, when := range []string{"tunnel", "dns"} {
		for _, finished := range []bool{true, false} {
			env := newTestEnv(t, 3, 190)
			remove := func() {
				if err := env.store.MarkUserDeleting(ctx, "sub-alice"); err != nil {
					t.Fatal(err)
				}
				// The setup's own objects are not saved yet. Unfinished means the deletion comes back later.
				if finished {
					env.cf.mu.Lock()
					tunnels, dns := env.cf.tunnels, env.cf.dns
					env.cf.tunnels, env.cf.dns = map[string]*CFTunnel{}, map[string]CFDNSRecord{} // Cloudflare's lists lag behind
					env.cf.mu.Unlock()
					// from another process, as admin delete-user does
					if err := NewProvisioner(env.store, env.cf, env.prov.cfg).FinishDeletion(ctx, "sub-alice"); err != nil {
						t.Fatal(err)
					}
					env.cf.mu.Lock()
					env.cf.tunnels, env.cf.dns = tunnels, dns
					env.cf.mu.Unlock()
				} else if _, err := env.store.ClaimRevoke(ctx, "sub-alice", "machine-race-001"); err != nil {
					t.Fatal(err)
				}
			}
			hook := &hookCF{fakeCF: env.cf}
			if when == "tunnel" {
				hook.tunnel = remove
			} else {
				hook.dns = remove
			}
			env.prov.cf = hook
			if _, err := env.store.UpsertUser(ctx, "sub-alice", "alice@example.com"); err != nil {
				t.Fatal(err)
			}
			if _, err := env.prov.EnsureProvisioned(ctx, "sub-alice", "machine-race-001", "PC", 3006, true); !errors.Is(err, ErrClaimLost) {
				t.Errorf("%s: setup returned %v", when, err)
			}
			if err := env.prov.CleanUp(ctx); err != nil {
				t.Fatal(err)
			}
			if len(env.cf.tunnels)+len(env.cf.dns)+count(t, env, `SELECT COUNT(*) FROM users`) != 0 {
				t.Errorf("%s, finished=%v: tunnels %d, DNS records %d", when, finished, len(env.cf.tunnels), len(env.cf.dns))
			}
		}
	}
}

func TestCleanUpRetriesAndRetention(t *testing.T) {
	env := newTestEnv(t, 3, 1)
	ctx := context.Background()
	_, token := login(t, env, "machine-old-0001")
	env.cf.pauseErr = PauseError{RetryAfter: time.Second}
	if code := post(t, env, "/v1/tunnels/unlink", token); code != 503 {
		t.Fatalf("unlink: %d", code)
	}
	env.cf.pauseErr = nil

	// The leftover record still counts, and a fresh failure is left to the request that may still be running.
	env.google.ident = GoogleIdentity{Sub: "sub-bob", Email: "bob@example.com"}
	if code, _ := completeLogin(t, env, "bob-machine-0001", "PC"); code != 409 {
		t.Errorf("a leftover DNS record was not counted: %d", code)
	}
	if err := env.prov.CleanUp(ctx); err != nil || len(env.cf.tunnels) != 1 {
		t.Fatalf("cleanup was too early: %v", err)
	}
	age := func(d time.Duration) {
		if _, err := env.store.db.Exec(`UPDATE machines SET updated_at = ?; UPDATE users SET updated_at = ?`,
			time.Now().UTC().Add(-d).Format(time.RFC3339Nano), time.Now().UTC().Add(-d).Format(time.RFC3339Nano)); err != nil {
			t.Fatal(err)
		}
	}
	age(time.Hour)
	if err := env.prov.CleanUp(ctx); err != nil || len(env.cf.tunnels)+len(env.cf.dns) != 0 {
		t.Fatalf("the failed logout was not cleaned up: %v", err)
	}

	// A setup that never finished gives its slot back.
	if _, err := env.store.ReserveMachine(ctx, "sub-bob", "bob-machine-0002", "PC", "pc-x.relay.example.org", "geminipc-pc-x", 3006, 3, 190); err != nil {
		t.Fatal(err)
	}
	age(25 * time.Hour)
	if err := env.prov.CleanUp(ctx); err != nil || count(t, env, `SELECT COUNT(*) FROM machines WHERE status = 'provisioning'`) != 0 {
		t.Errorf("an unfinished setup kept its slot: %v", err)
	}

	host, _ := login(t, env, "bob-machine-0003") // connected, so it stays
	env.google.ident = GoogleIdentity{Sub: "sub-eve", Email: "eve@example.com"}
	env.store.UpsertUser(ctx, "sub-eve", "eve@example.com")
	env.store.SetUserDisabled(ctx, "sub-eve", true)
	env.store.UpsertUser(ctx, "sub-vip", "vip@example.com")
	env.store.SetUserMaxMachines(ctx, "sub-vip", 9)
	age(300 * 24 * time.Hour)
	env.prov.CleanUp(ctx)
	if n := count(t, env, `SELECT COUNT(*) FROM users`); n != 4 {
		t.Errorf("%d accounts after 300 days, want 4", n)
	}
	age(370 * 24 * time.Hour)
	if err := env.prov.CleanUp(ctx); err != nil {
		t.Fatal(err)
	}
	if n := count(t, env, `SELECT COUNT(*) FROM users WHERE google_sub IN ('sub-bob', 'sub-eve', 'sub-vip')`); n != 3 || count(t, env, `SELECT COUNT(*) FROM users`) != 3 {
		t.Error("retention deleted the wrong accounts")
	}
	if count(t, env, `SELECT COUNT(*) FROM machines`) != 1 || count(t, env, `SELECT COUNT(*) FROM machines WHERE hostname = ?`, host) != 1 {
		t.Error("retention deleted the wrong machines")
	}
}

func TestMigrationAndSharedEmail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE users (google_sub TEXT PRIMARY KEY, email TEXT NOT NULL, max_machines INTEGER,
		disabled_at TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
		INSERT INTO users VALUES ('a', 'same@example.com', 5, '', 'x', 'x'), ('b', 'same@example.com', NULL, '', 'x', 'x')`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	for range 2 { // opening twice must not add the column twice
		store, err := OpenStore(path)
		if err != nil {
			t.Fatal(err)
		}
		if u, err := store.GetUser(context.Background(), "a"); err != nil || u.MaxMachines.Int64 != 5 || u.DeletingAt != "" {
			t.Errorf("got %+v, %v", u, err)
		}
		if _, err := store.GetUserByEmail(context.Background(), "same@example.com"); !errors.Is(err, ErrSeveralAccounts) {
			t.Errorf("shared email: %v", err)
		}
		store.Close()
	}
}
