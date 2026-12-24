package main

import (
	"bytes"
	"context"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func captureLog(t *testing.T) *bytes.Buffer {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return &logs
}

func TestHealthz(t *testing.T) {
	env := newTestEnv(t, 3, 190)
	logs := captureLog(t)
	get := func() (int, string) {
		t.Helper()
		begin := time.Now()
		resp, err := http.Get(env.ts.URL + "/healthz")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if d := time.Since(begin); d > 900*time.Millisecond {
			t.Errorf("took %s, and a Kubernetes probe waits one second", d)
		}
		return resp.StatusCode, strings.TrimSpace(string(body))
	}
	if code, body := get(); code != 200 || body != `{"status":"ok"}` {
		t.Fatalf("%d %s", code, body)
	}

	// Something holds the only connection, so the database doesn't answer.
	tx, err := env.store.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if code, body := get(); code != 200 || !strings.Contains(body, "failing") {
			t.Errorf("a short problem: %d %s", code, body)
		}
	}
	env.srv.health.failingSince = time.Now().Add(-dbFailureGrace - time.Second)
	if code, body := get(); code != 503 || !strings.Contains(body, "failing") {
		t.Errorf("a long problem: %d %s", code, body)
	}
	tx.Rollback()
	if code, body := get(); code != 200 || body != `{"status":"ok"}` {
		t.Errorf("afterwards: %d %s", code, body)
	}
	if n := strings.Count(logs.String(), "database"); n != 2 {
		t.Errorf("want one line when it fails and one when it works again: %s", logs)
	}

	env.store.db.Close()
	if code, _ := get(); code != 200 {
		t.Errorf("a new problem right after: %d", code)
	}
}

// 401 and 403 end a running geminipc, with all commands of Gemini, and tell the user to sign in again.
func TestDatabaseErrorKeepsComputersConnected(t *testing.T) {
	env := newTestEnv(t, 3, 190)
	_, token := login(t, env, "machine-keep-0001")
	logs := captureLog(t)
	for _, table := range []string{"machines", "users"} {
		if _, err := env.store.db.Exec(`ALTER TABLE ` + table + ` RENAME TO away`); err != nil {
			t.Fatal(err)
		}
		for _, path := range []string{"/v1/tunnels/connect", "/v1/tunnels/unlink", "/v1/account/delete"} {
			if code := post(t, env, path, token); code != 500 {
				t.Errorf("%s without %s: %d", path, table, code)
			}
		}
		if _, err := env.store.db.Exec(`ALTER TABLE away RENAME TO ` + table); err != nil {
			t.Fatal(err)
		}
	}
	if !strings.Contains(logs.String(), "no such table") {
		t.Errorf("not logged: %s", logs)
	}
	if code := post(t, env, "/v1/tunnels/connect", token); code != 200 {
		t.Errorf("afterwards: %d", code)
	}
	if code := post(t, env, "/v1/tunnels/connect", "wrong"); code != 401 {
		t.Errorf("wrong token: %d", code)
	}
}

func TestFullIsLoggedAndCounted(t *testing.T) {
	env := newTestEnv(t, 3, 1)
	login(t, env, "machine-full-0001")
	logs := captureLog(t)
	if w := poll(env, context.Background(), approvedSignIn(t, env, "machine-full-0002")); w.Code != 409 {
		t.Fatalf("%d", w.Code)
	}
	if !strings.Contains(logs.String(), "1 of 1 DNS records") {
		t.Errorf("log: %s", logs)
	}
	var out bytes.Buffer
	if err := listMachines(context.Background(), env.store, 1, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "alice@example.com") || !strings.Contains(out.String(), "1 of 1 DNS records") {
		t.Errorf("list: %s", &out)
	}
}
