package main

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestConnectLimit(t *testing.T) {
	env := newTestEnv(t, 3, 190)
	_, busy := login(t, env, "machine-busy-0001")
	_, other := login(t, env, "machine-other-001")
	for i := range 30 {
		if code := post(t, env, "/v1/tunnels/connect", busy); code != 200 {
			t.Fatalf("request %d: %d", i+1, code)
		}
	}
	before := env.cf.getCalls
	for range 100 {
		if code := post(t, env, "/v1/tunnels/connect", busy); code != 429 {
			t.Fatalf("over the limit: %d", code)
		}
	}
	if env.cf.getCalls != before {
		t.Error("refused requests still used up Cloudflare's limit")
	}
	if code := post(t, env, "/v1/tunnels/connect", other); code != 200 {
		t.Errorf("another computer of the same account: %d", code)
	}
	if code := post(t, env, "/v1/tunnels/unlink", busy); code != 200 {
		t.Errorf("logout: %d", code)
	}
}

// TestBadConnectionStaysUnderLimit plays geminipc's own waiting times: they double from 1 second to a minute,
// and start again after a connection that held for a minute.
func TestBadConnectionStaysUnderLimit(t *testing.T) {
	for failures := range 10 { // failed tries before each connection that holds for a minute
		var asked []time.Duration
		var now time.Duration
		for now < 5*time.Hour {
			delay := time.Second
			for range failures + 1 {
				now += delay
				asked = append(asked, now)
				delay = min(delay*2, time.Minute)
			}
			now += time.Minute
		}
		most, first := 0, 0
		for i := range asked {
			for asked[i]-asked[first] >= 5*time.Minute {
				first++
			}
			most = max(most, i-first+1)
		}
		if most > 20 {
			t.Errorf("%d failures: %d requests in 5 minutes", failures, most)
		}
		t.Logf("%d failures: %d requests in 5 minutes", failures, most)
	}
}

func from(env *testEnv, address, path, body string) int {
	r := httptest.NewRequest("POST", path, strings.NewReader(body))
	r.Header.Set("CF-Connecting-IP", address)
	w := httptest.NewRecorder()
	env.srv.Handler().ServeHTTP(w, r)
	return w.Code
}

const startBody = `{"machine_id":"machine-flood-01","code_challenge":"0123456789012345678901234567890123456789"}`

func TestSignInLimitByNetwork(t *testing.T) {
	started := func(env *testEnv, address func(i int) string, n int) (ok int) {
		for i := range n {
			if from(env, address(i), "/v1/auth/start", startBody) == 200 {
				ok++
			}
		}
		return ok
	}
	env := newTestEnv(t, 3, 190)
	// One home or server has a whole /64, and some have a /48.
	if n := started(env, func(i int) string { return fmt.Sprintf("2001:db8:1:1::%x", i+1) }, 100); n != 15 {
		t.Errorf("one /64: %d sign-ins", n)
	}
	if n := started(env, func(i int) string { return fmt.Sprintf("2001:db8:2:%x::1", i) }, 300); n != 60 {
		t.Errorf("one /48: %d sign-ins", n)
	}
	// Someone who only repeats refused requests doesn't use up the limit of a shared /48.
	started(env, func(int) string { return "2001:db8:4:1::1" }, 200)
	if n := started(env, func(int) string { return "2001:db8:4:2::1" }, 5); n != 5 {
		t.Errorf("neighbor in the same /48: %d sign-ins", n)
	}
	// Others are not affected, and IPv4 works as before, in either spelling.
	if n := started(env, func(i int) string { return fmt.Sprintf("2001:db8:3%02x::1", i) }, 100); n != 100 {
		t.Errorf("100 networks: %d sign-ins", n)
	}
	if n := started(env, func(i int) string { return []string{"192.0.2.7", "::ffff:192.0.2.7"}[i%2] }, 40); n != 15 {
		t.Errorf("one IPv4 address: %d sign-ins", n)
	}
	if n := started(env, func(i int) string { return fmt.Sprintf("198.51.100.%d", i) }, 100); n != 100 {
		t.Errorf("100 IPv4 addresses: %d sign-ins", n)
	}
}

func TestOpenSignInsAreCapped(t *testing.T) {
	env := newTestEnv(t, 3, 190)
	now := time.Now().UTC().Add(-time.Minute)
	tx, err := env.store.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	// A flood of sign-ins that nobody opens, from many networks. Two real people have already chosen their account.
	for i := range maxOpenSignIns + 500 {
		status, at := "pending", now.Add(time.Duration(i)*time.Millisecond)
		if i < 2 {
			status = []string{"google_verified", "approved"}[i]
		}
		if _, err := tx.Exec(`INSERT INTO auth_sessions (login_id, user_code, machine_id, machine_label, code_challenge, oauth_state, csrf_token, status, expires_at, created_at)
			VALUES (?, '', '', '', '', ?, '', ?, ?, ?)`, fmt.Sprint(i), fmt.Sprint(i), status, at.Add(authSessionTTL).Format(time.RFC3339Nano), at.Format(time.RFC3339Nano)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	begin := time.Now()
	for i := range 20 {
		if code := from(env, fmt.Sprintf("192.0.2.%d", i), "/v1/auth/start", startBody); code != 200 {
			t.Fatalf("a new sign-in was refused: %d", code)
		}
	}
	t.Logf("%s for each new sign-in when full", time.Since(begin)/20)
	if n := count(t, env, `SELECT COUNT(*) FROM auth_sessions WHERE status = 'pending'`); n != maxOpenSignIns {
		t.Errorf("%d open sign-ins", n)
	}
	if n := count(t, env, `SELECT COUNT(*) FROM auth_sessions WHERE machine_id = 'machine-flood-01'`); n != 20 {
		t.Errorf("%d of 20 new sign-ins are left", n)
	}
	if n := count(t, env, `SELECT COUNT(*) FROM auth_sessions WHERE status != 'pending'`); n != 2 {
		t.Error("a sign-in that someone is using was dropped")
	}
	login(t, env, "machine-real-0001")
}

func TestRateLimiterMemory(t *testing.T) {
	l := newRateLimiter(2, time.Hour)
	begin := time.Now()
	for i := range 5 * maxRateKeys {
		if !l.allow(fmt.Sprint(i)) {
			t.Fatal("a new address was refused")
		}
	}
	if len(l.entries) > maxRateKeys {
		t.Errorf("%d addresses in memory", len(l.entries))
	}
	if d := time.Since(begin); d > 5*time.Second {
		t.Errorf("took %s", d)
	}
	l = newRateLimiter(2, 50*time.Millisecond)
	if !l.allow("a") || !l.allow("a") || l.allow("a") {
		t.Error("the limit is not 2")
	}
	time.Sleep(60 * time.Millisecond)
	if !l.allow("a") {
		t.Error("the limit did not end")
	}
}

func TestClientNetwork(t *testing.T) {
	for header, want := range map[string]string{
		"192.0.2.7":            "192.0.2.7",
		" 192.0.2.7 ":          "192.0.2.7",
		"::ffff:192.0.2.7":     "192.0.2.7",
		"2001:DB8:1:2:3:4:5:6": "2001:db8:1:2::/64",
		"":                     "10.0.0.1",
		"not an address":       "10.0.0.1",
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = "10.0.0.1:1234"
		r.Header.Set("CF-Connecting-IP", header)
		if got := networkOf(clientIP(r), 64); got != want {
			t.Errorf("%q: %s, want %s", header, got, want)
		}
	}
}
