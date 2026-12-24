package main

import (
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
