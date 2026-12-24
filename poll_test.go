package main

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// approvedSignIn makes a sign-in that was just approved in the browser, and returns what geminipc sends to ask for it.
func approvedSignIn(t *testing.T, env *testEnv, machine string) string {
	t.Helper()
	ctx := context.Background()
	if _, err := env.store.UpsertUser(ctx, "sub-alice", "alice@example.com"); err != nil {
		t.Fatal(err)
	}
	verifier, challenge := pkcePair()
	id := randomHex(16)
	if err := env.store.CreateAuthSession(ctx, AuthSession{
		LoginID: id, MachineID: machine, CodeChallenge: challenge, OAuthState: id, Status: "approved",
		GoogleSub: "sub-alice", Email: "alice@example.com", ExpiresAt: time.Now().Add(authSessionTTL), CreatedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"login_id": id, "code_verifier": verifier, "origin_port": 3006})
	return string(raw)
}

func poll(env *testEnv, ctx context.Context, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	env.srv.Handler().ServeHTTP(w, httptest.NewRequest("POST", "/v1/auth/poll", strings.NewReader(body)).WithContext(ctx))
	return w
}

func TestSignInSurvivesSlowSetup(t *testing.T) {
	// geminipc stops waiting after 20 seconds and asks again.
	for _, step := range []string{"CreateTunnel", "CreateDNSRecord", "GetTunnelToken"} {
		env := newTestEnv(t, 3, 190)
		body := approvedSignIn(t, env, "machine-slow-0001")
		ctx, hangUp := context.WithCancel(context.Background())
		trap(env, map[string]func() error{step: func() error { hangUp(); return ctx.Err() }})
		poll(env, ctx, body)
		trap(env, nil)
		if w := poll(env, context.Background(), body); w.Code != 200 {
			t.Errorf("%s: %d %s", step, w.Code, w.Body)
		}
		checkWorks(t, env, step)
		if w := poll(env, context.Background(), body); w.Code != 410 {
			t.Errorf("%s: a finished sign-in was used again: %d", step, w.Code)
		}
	}
}

// TestSlowSetupAnswersInTime has something in between that doesn't tell the relay when geminipc hangs up.
func TestSlowSetupAnswersInTime(t *testing.T) {
	env := newTestEnv(t, 3, 190)
	env.srv.setupWait = 50 * time.Millisecond
	body := approvedSignIn(t, env, "machine-wait-0001")
	trap(env, map[string]func() error{"CreateTunnel": func() error {
		time.Sleep(100 * time.Millisecond)
		return context.DeadlineExceeded
	}})
	if w := poll(env, context.Background(), body); w.Code != 502 {
		t.Errorf("slow: %d %s", w.Code, w.Body)
	}
	trap(env, nil)
	env.srv.setupWait = time.Minute
	if w := poll(env, context.Background(), body); w.Code != 200 {
		t.Errorf("again: %d %s", w.Code, w.Body)
	}
	checkWorks(t, env, "slow")
}

func TestSignInWhenFull(t *testing.T) {
	env := newTestEnv(t, 3, 1)
	login(t, env, "machine-first-001")
	// Installed versions ask again for 10 minutes after any 5xx, and show the message of any other error.
	w := poll(env, context.Background(), approvedSignIn(t, env, "machine-late-0001"))
	if w.Code != 409 || !strings.Contains(w.Body.String(), "full") {
		t.Errorf("sign-in: %d %s", w.Code, w.Body)
	}
	// A computer that is signed in and lost its record gets 503, because 401 and 403 would end geminipc.
	env.google.ident = GoogleIdentity{Sub: "sub-bob", Email: "bob@example.com"}
	env.prov.cfg.MaxActiveDNSRecords = 2
	_, token := login(t, env, "bob-machine-0001")
	makeIdle(t, env)
	if _, err := env.prov.ReapIdle(context.Background()); err != nil {
		t.Fatal(err)
	}
	env.prov.cfg.MaxActiveDNSRecords = 1
	login(t, env, "bob-machine-0002")
	if code := post(t, env, "/v1/tunnels/connect", token); code != 503 {
		t.Errorf("connect: %d", code)
	}
}

func TestSignInRetriesAfterDatabaseError(t *testing.T) {
	env := newTestEnv(t, 3, 190)
	body := approvedSignIn(t, env, "machine-dberr-001")
	exec := func(query string) {
		if _, err := env.store.db.Exec(query); err != nil {
			t.Fatal(err)
		}
	}
	for name, sql := range map[string][2]string{
		"read":       {`ALTER TABLE auth_sessions RENAME TO away`, `ALTER TABLE away RENAME TO auth_sessions`},
		"consume":    {`CREATE TRIGGER x BEFORE UPDATE ON auth_sessions BEGIN SELECT RAISE(ABORT, 'x'); END`, `DROP TRIGGER x`},
		"save token": {`CREATE TRIGGER x BEFORE UPDATE OF token_hash ON machines BEGIN SELECT RAISE(ABORT, 'x'); END`, `DROP TRIGGER x`},
	} {
		exec(sql[0])
		if w := poll(env, context.Background(), body); w.Code != 500 {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
		exec(sql[1])
	}
	if w := poll(env, context.Background(), body); w.Code != 200 {
		t.Errorf("afterwards: %d %s", w.Code, w.Body)
	}
}

func TestSignInRetriesAfterAnotherChange(t *testing.T) {
	env := newTestEnv(t, 3, 190)
	body := approvedSignIn(t, env, "machine-claim-001")
	trap(env, map[string]func() error{"CreateTunnel": func() error {
		_, err := env.store.db.Exec(`UPDATE machines SET generation = generation + 1`)
		return err
	}})
	if w := poll(env, context.Background(), body); w.Code != 503 {
		t.Errorf("a retry was needed: %d %s", w.Code, w.Body)
	}
	if w := poll(env, context.Background(), body); w.Code != 200 {
		t.Errorf("retry: %d %s", w.Code, w.Body)
	}
}
