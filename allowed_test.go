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
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

const refused = "This service only accepts certain Google accounts"

func allow(t *testing.T, env *testEnv, list string) {
	t.Helper()
	allowed, err := parseAllowedEmails(list)
	if err != nil {
		t.Fatal(err)
	}
	env.srv.allowedEmails = allowed
}

// checkNothingStored looks for the test account in every table that can name one.
func checkNothingStored(t *testing.T, env *testEnv) {
	t.Helper()
	if n := count(t, env, `SELECT (SELECT COUNT(*) FROM users) + (SELECT COUNT(*) FROM machines) + (SELECT COUNT(*) FROM banned_accounts)
		+ (SELECT COUNT(*) FROM auth_sessions WHERE google_sub != '' OR email != '')`); n != 0 {
		t.Errorf("%d rows about a refused account", n)
	}
}

func TestAllowedEmailsSetting(t *testing.T) {
	for _, name := range []string{"BASE_DOMAIN", "API_BASE_URL", "GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET", "CF_ACCOUNT_ID", "CF_ZONE_ID", "CF_API_TOKEN", "SERVER_SALT", "COOKIE_SECRET"} {
		t.Setenv(name, "x")
	}
	t.Setenv("DB_PATH", t.TempDir()) // a folder, so that a list accepted by mistake can't start the relay
	for list, want := range map[string]int{
		"":                  0,
		"alice@example.com": 1,
		" Alice@Example.COM , bob.b+pc@mail.example.co.uk,\n alice@example.com, ": 2,
	} {
		t.Setenv("ALLOWED_EMAILS", list)
		cfg, err := loadConfig()
		if err != nil || len(cfg.AllowedEmails) != want || (cfg.AllowedEmails == nil) != (list == "") {
			t.Errorf("%q: %v, %v", list, cfg.AllowedEmails, err)
		}
	}
	for _, list := range []string{
		" ", ",", " , \n", "alice", "alice@", "@example.com", "*@example.com", "*", "alice@example", "alice@@example.com",
		"alice@example..com", "alice@example.com bob@example.com", "alice@example.com;bob@example.com",
		`"alice@example.com"`, "Alice <alice@example.com>", "“alice@example.com”", "bob@example.com,alice",
	} {
		t.Setenv("ALLOWED_EMAILS", list)
		if err := runMain(nil); err == nil || !strings.Contains(err.Error(), "ALLOWED_EMAILS") || strings.Contains(err.Error(), "alice") {
			t.Errorf("%q: %v", list, err)
		}
	}
}

func TestAllowedEmailsSignIn(t *testing.T) {
	env := newTestEnv(t, 3, 190)
	allow(t, env, "bob@example.com, ALICE@Example.com ")
	env.google.ident.Email = " Alice@EXAMPLE.com"
	login(t, env, "machine-list-001")

	env = newTestEnv(t, 3, 190)
	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)
	allow(t, env, "bob@example.com")
	browser, id, resp, page := openSignIn(t, env)
	if resp.StatusCode != 403 || !strings.Contains(page, refused) || strings.Contains(page, "alice") {
		t.Errorf("refused account: %d %s", resp.StatusCode, page)
	}
	if code := decide(t, env, browser, id, "approve"); code != 400 {
		t.Errorf("approving after a refusal: %d", code)
	}
	checkNothingStored(t, env)
	if strings.Contains(logs.String(), "alice") {
		t.Errorf("logs: %s", logs.String())
	}

	// No list allows everyone. A list without entries can't come from the setting, but must not allow everyone.
	allow(t, env, "")
	if _, _, resp, _ := openSignIn(t, env); resp.StatusCode != 200 {
		t.Errorf("without a list: %d", resp.StatusCode)
	}
	env.srv.allowedEmails = map[string]bool{}
	if _, _, resp, _ := openSignIn(t, env); resp.StatusCode != 403 {
		t.Errorf("with an empty list: %d", resp.StatusCode)
	}
}

func TestEmailRemovedBeforeApproval(t *testing.T) {
	env := newTestEnv(t, 3, 190)
	allow(t, env, "alice@example.com")
	browser, id, resp, _ := openSignIn(t, env)
	if resp.StatusCode != 200 {
		t.Fatalf("callback: %d", resp.StatusCode)
	}
	allow(t, env, "bob@example.com")
	if code := decide(t, env, browser, id, "approve"); code != 403 {
		t.Errorf("approve: %d", code)
	}
	checkNothingStored(t, env)
}

// geminipc waits for the browser. After a refusal it must stop, but it only hears that the sign-in was denied, as after Cancel:
// someone who gets another person to open their link must not learn whether that person's address is on the list, or banned.
func TestRefusalEndsSignIn(t *testing.T) {
	poll := func(t *testing.T, env *testEnv, id, verifier string) (int, string) {
		t.Helper()
		raw, _ := json.Marshal(map[string]any{"login_id": id, "code_verifier": verifier, "origin_port": 3006})
		resp, err := http.Post(env.ts.URL+"/v1/auth/poll", "application/json", bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, strings.TrimSpace(string(body))
	}
	const cancelled = `{"error":"sign-in was denied in the browser","status":"denied"}`
	ban := func(t *testing.T, env *testEnv) {
		if _, err := env.store.UpsertUser(context.Background(), "sub-alice", "alice@example.com"); err != nil {
			t.Fatal(err)
		}
		if err := env.store.SetUserDisabled(context.Background(), "sub-alice", true); err != nil {
			t.Fatal(err)
		}
	}
	unlist := func(t *testing.T, env *testEnv) { allow(t, env, "bob@example.com") }
	for name, tc := range map[string]struct {
		before, after func(*testing.T, *testEnv) // the account reaches the page with Approve
		decision      string
		page, poll    int
	}{
		"not on the list":           {before: unlist, page: 403, poll: 403},
		"banned":                    {before: ban, page: 403, poll: 403},
		"taken off before approval": {after: unlist, decision: "approve", page: 403, poll: 403},
		"banned before approval":    {after: ban, decision: "approve", page: 403, poll: 403},
		"cancelled":                 {decision: "deny", page: 200, poll: 403},
		"still deciding":            {page: 200, poll: 202},
		"being deleted": {before: func(t *testing.T, env *testEnv) {
			ban(t, env)
			if err := errors.Join(env.store.SetUserDisabled(context.Background(), "sub-alice", false), env.store.MarkUserDeleting(context.Background(), "sub-alice")); err != nil {
				t.Fatal(err)
			}
		}, page: 409, poll: 403},
		"the check failed": {before: func(t *testing.T, env *testEnv) {
			if _, err := env.store.db.Exec(`DROP TABLE banned_accounts`); err != nil {
				t.Fatal(err)
			}
		}, page: 500, poll: 202}, // opening the link again may work
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t, 3, 190)
			if tc.before != nil {
				tc.before(t, env)
			}
			browser, id, resp, _ := openSignIn(t, env)
			verifier, challenge := pkcePair()
			if _, err := env.store.db.Exec(`UPDATE auth_sessions SET code_challenge = ?`, challenge); err != nil {
				t.Fatal(err)
			}
			got := resp.StatusCode
			if tc.after != nil {
				tc.after(t, env)
			}
			if tc.decision != "" {
				got = decide(t, env, browser, id, tc.decision)
			}
			if got != tc.page {
				t.Errorf("page: %d", got)
			}
			code, body := poll(t, env, id, verifier)
			if code != tc.poll || (code == 403) != (body == cancelled) {
				t.Errorf("poll: %d %s", code, body)
			}
			if code, body := poll(t, env, id, "x"); code != 403 || strings.Contains(body, "denied") {
				t.Errorf("without the verifier: %d %s", code, body)
			}
			if tc.poll == 403 && tc.decision != "deny" {
				if n := count(t, env, `SELECT COUNT(*) FROM auth_sessions WHERE google_sub != '' OR email != ''`); n != 0 {
					t.Error("the refused account is still in the session")
				}
				if resp, err := browser.Get(env.ts.URL + "/auth/start?id=" + id); err != nil || resp.StatusCode != 400 {
					t.Errorf("the link still works: %v %v", resp, err)
				}
			}
		})
	}
}

// The list is worth nothing if Google didn't verify the address, so this goes through the real check of Google's answer.
func TestUnverifiedAllowedEmail(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	env := newTestEnv(t, 3, 190)
	claims := map[string]any{"iss": "https://accounts.google.com", "aud": "client", "sub": "sub-alice", "email": "Alice@Example.com", "exp": time.Now().Add(time.Hour).Unix()}
	google := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b64 := base64.RawURLEncoding.EncodeToString
		if r.URL.Path == "/keys" {
			writeJSON(w, 200, map[string]any{"keys": []any{map[string]string{"kid": "k", "kty": "RSA", "n": b64(key.N.Bytes()), "e": b64(big.NewInt(int64(key.E)).Bytes())}}})
			return
		}
		var state string
		if err := env.store.db.QueryRowContext(context.Background(), `SELECT oauth_state FROM auth_sessions ORDER BY created_at DESC LIMIT 1`).Scan(&state); err != nil {
			t.Error(err)
		}
		claims["nonce"] = env.srv.nonce(state)
		payload, _ := json.Marshal(claims)
		unsigned := b64([]byte(`{"alg":"RS256","kid":"k"}`)) + "." + b64(payload)
		sum := sha256.Sum256([]byte(unsigned))
		sig, err := rsa.SignPKCS1v15(rand.Reader, key, 5 /* crypto.SHA256 */, sum[:])
		if err != nil {
			t.Error(err)
		}
		writeJSON(w, 200, map[string]string{"id_token": unsigned + "." + b64(sig)})
	}))
	defer google.Close()
	oidc := NewGoogleOIDC("client", "secret", "http://127.0.0.1/auth/google/callback")
	oidc.tokenURL, oidc.jwksURL = google.URL+"/token", google.URL+"/keys"
	env.srv.google = oidc
	allow(t, env, "alice@example.com")

	for _, verified := range []any{false, nil} { // nil: Google left the claim out
		delete(claims, "email_verified")
		if verified != nil {
			claims["email_verified"] = verified
		}
		if _, _, resp, page := openSignIn(t, env); resp.StatusCode != 400 || !strings.Contains(page, "Could not verify your Google account") {
			t.Errorf("email_verified %v: %d", verified, resp.StatusCode)
		}
		checkNothingStored(t, env)
	}
	claims["email_verified"] = true
	if _, _, resp, _ := openSignIn(t, env); resp.StatusCode != 200 {
		t.Errorf("verified address: %d", resp.StatusCode)
	}
}

// Only the browser that opened the link may end a sign-in, and nothing changes one that was already approved.
func TestRefusalEndsNothingElse(t *testing.T) {
	env := newTestEnv(t, 3, 190)
	browser, id, _, _ := openSignIn(t, env)
	sess, err := env.store.GetAuthSession(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	status := func() string {
		t.Helper()
		sess, err := env.store.GetAuthSession(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		return sess.Status + " " + sess.Email
	}
	callback := func(browser *http.Client) int {
		t.Helper()
		resp, err := browser.Get(env.ts.URL + "/auth/google/callback?code=c&state=" + sess.OAuthState)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	allow(t, env, "bob@example.com")
	stranger, _, _, _ := openSignIn(t, env) // has a cookie, but for another sign-in
	for name, browser := range map[string]*http.Client{"no cookie": http.DefaultClient, "another sign-in's cookie": stranger} {
		if code := callback(browser); code != 400 || status() != "google_verified alice@example.com" {
			t.Errorf("%s: %d, %s", name, code, status())
		}
	}
	for _, decided := range []string{"approved", "consumed"} {
		if _, err := env.store.db.Exec(`UPDATE auth_sessions SET status = ? WHERE login_id = ?`, decided, id); err != nil {
			t.Fatal(err)
		}
		if code := callback(browser); code != 403 || status() != decided+" alice@example.com" {
			t.Errorf("%s: %d, %s", decided, code, status())
		}
	}
}
