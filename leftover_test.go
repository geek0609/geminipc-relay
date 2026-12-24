package main

import (
	"context"
	"testing"
	"time"
)

func age(t *testing.T, env *testEnv, d time.Duration) {
	t.Helper()
	if _, err := env.store.db.Exec(`UPDATE machines SET updated_at = ?`, time.Now().UTC().Add(-d).Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
}

func setUp(env *testEnv, machine string) error {
	ctx := context.Background()
	if _, err := env.store.UpsertUser(ctx, "sub-alice", "alice@example.com"); err != nil {
		return err
	}
	_, err := env.prov.EnsureProvisioned(ctx, "sub-alice", machine, "PC", 3006, false)
	return err
}

func TestLostAnswerLeavesNothing(t *testing.T) {
	ctx := context.Background()
	for _, step := range []string{"CreateTunnel", "CreateDNSRecord"} {
		env := newTestEnv(t, 3, 190)
		env.cf.dns["someone-else"] = CFDNSRecord{ID: "someone-else", Name: "www.example.org"}
		trap(env, map[string]func() error{step: func() error { return errCF }})
		if err := setUp(env, "machine-lost-0001"); err == nil {
			t.Fatal("setup did not fail")
		}
		trap(env, nil)
		// A setup that is still running, or that geminipc is about to repeat, is left alone.
		age(t, env, 5*time.Minute)
		if err := env.prov.CleanUp(ctx); err != nil || len(env.cf.tunnels) != 1 {
			t.Errorf("%s: cleaned up too early: %v", step, err)
		}
		age(t, env, 20*time.Minute)
		if err := env.prov.CleanUp(ctx); err != nil || len(env.cf.tunnels) != 0 || len(env.cf.dns) != 1 {
			t.Errorf("%s: %d tunnels and %d DNS records left, %v", step, len(env.cf.tunnels), len(env.cf.dns)-1, err)
		}
		if n := count(t, env, `SELECT COUNT(*) FROM machines WHERE status = 'released'`); n != 1 {
			t.Errorf("%s: the slot is still taken", step)
		}
		if err := setUp(env, "machine-lost-0001"); err != nil {
			t.Errorf("%s: setting up again: %v", step, err)
		}
	}
}

func TestLostAnswerOfConnectedComputer(t *testing.T) {
	// The tunnel was gone, and the answer to creating a new one was lost. The computer never came back.
	env := newTestEnv(t, 3, 190)
	login(t, env, "machine-gone-0001")
	clear(env.cf.tunnels)
	trap(env, map[string]func() error{"CreateTunnel": func() error { return errCF }})
	if err := setUp(env, "machine-gone-0001"); err == nil {
		t.Fatal("setup did not fail")
	}
	trap(env, nil)
	makeIdle(t, env)
	if n, err := env.prov.ReapIdle(context.Background()); n != 1 || err != nil || len(env.cf.tunnels)+len(env.cf.dns) != 0 {
		t.Errorf("reaped %d, %v: %d tunnels and %d DNS records left", n, err, len(env.cf.tunnels), len(env.cf.dns))
	}
}

// TestLogoutFailsAfterLostAnswer logs out a computer whose last setup created a tunnel without saving its ID.
func TestLogoutFailsAfterLostAnswer(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, 3, 190)
	_, token := login(t, env, "machine-noid-0001")
	makeIdle(t, env)
	if n, err := env.prov.ReapIdle(ctx); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	fail := func() error { return errCF }
	trap(env, map[string]func() error{"CreateTunnel": fail, "DeleteTunnel": fail})
	if code := post(t, env, "/v1/tunnels/connect", token); code != 502 {
		t.Errorf("connect: %d", code)
	}
	if code := post(t, env, "/v1/tunnels/unlink", token); code != 500 {
		t.Errorf("logout: %d", code)
	}
	trap(env, nil)
	age(t, env, 20*time.Minute)
	if err := env.prov.CleanUp(ctx); err != nil || len(env.cf.tunnels) != 0 {
		t.Errorf("%d tunnels left, %v", len(env.cf.tunnels), err)
	}
	// A finished cleanup is not repeated.
	calls := env.cf.deleteCalls
	age(t, env, 20*time.Minute)
	if list, err := env.store.ListLeftoverMachines(ctx, time.Now(), time.Now()); err != nil || len(list) != 0 || env.cf.deleteCalls != calls {
		t.Errorf("still in the list: %v, %v", list, err)
	}
}

// TestCleanupDuringSetup removes a machine at the moment when its setup has just created something.
func TestCleanupDuringSetup(t *testing.T) {
	ctx := context.Background()
	for _, step := range []string{"CreateTunnel", "CreateDNSRecord"} {
		for _, by := range []string{"cleanup", "logout"} {
			for _, failing := range []bool{false, true} {
				env := newTestEnv(t, 3, 190)
				// Cloudflare's lists are behind and don't show the new object yet
				trap(env, map[string]func() error{step: func() error {
					env.cf.mu.Lock()
					tunnels, dns := env.cf.tunnels, env.cf.dns
					env.cf.tunnels, env.cf.dns = map[string]*CFTunnel{}, map[string]CFDNSRecord{}
					env.cf.mu.Unlock()
					age(t, env, time.Hour)
					other := NewProvisioner(env.store, env.cf, env.prov.cfg)
					err := other.CleanUp(ctx)
					if by == "logout" {
						err = other.Unlink(ctx, "sub-alice", "machine-both-0001", true)
					}
					env.cf.mu.Lock()
					env.cf.tunnels, env.cf.dns = tunnels, dns
					env.cf.mu.Unlock()
					if failing {
						env.cf.pauseErr = PauseError{RetryAfter: time.Second}
					}
					return err
				}})
				if err := setUp(env, "machine-both-0001"); err == nil {
					t.Errorf("%s, %s: the setup finished after its machine was removed", step, by)
				}
				trap(env, nil)
				if failing { // the setup couldn't remove it either, so the next cleanup has to
					env.cf.pauseErr = nil
					age(t, env, time.Hour)
					if err := env.prov.CleanUp(ctx); err != nil {
						t.Error(err)
					}
				}
				if len(env.cf.tunnels)+len(env.cf.dns) != 0 {
					t.Errorf("%s, %s, failing=%v: %d tunnels and %d DNS records left", step, by, failing, len(env.cf.tunnels), len(env.cf.dns))
				}
			}
		}
	}
}
