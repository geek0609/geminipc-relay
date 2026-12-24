package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// trapCF runs a function when a Cloudflare call is made. A delete calls it before the work, so that an error stops it.
// A create calls it after the work, so that an error means the answer was lost.
type trapCF struct {
	*fakeCF
	on map[string]func() error
}

func trap(env *testEnv, on map[string]func() error) {
	env.prov.cf = &trapCF{fakeCF: env.cf, on: on}
}

func (c *trapCF) hit(call string) error {
	if f := c.on[call]; f != nil {
		return f()
	}
	return nil
}

func (c *trapCF) DeleteTunnel(ctx context.Context, id string) error {
	if err := c.hit("DeleteTunnel"); err != nil {
		return err
	}
	return c.fakeCF.DeleteTunnel(ctx, id)
}

func (c *trapCF) DeleteDNSRecord(ctx context.Context, id string) error {
	if err := c.hit("DeleteDNSRecord"); err != nil {
		return err
	}
	return c.fakeCF.DeleteDNSRecord(ctx, id)
}

func (c *trapCF) CreateTunnel(ctx context.Context, name string) (*CFTunnel, error) {
	tun, err := c.fakeCF.CreateTunnel(ctx, name)
	if herr := c.hit("CreateTunnel"); herr != nil {
		return nil, herr
	}
	return tun, err
}

func (c *trapCF) CreateDNSRecord(ctx context.Context, rec CFDNSRecord) (string, error) {
	id, err := c.fakeCF.CreateDNSRecord(ctx, rec)
	if herr := c.hit("CreateDNSRecord"); herr != nil {
		return "", herr
	}
	return id, err
}

func (c *trapCF) GetTunnelToken(ctx context.Context, id string) (string, error) {
	if err := c.hit("GetTunnelToken"); err != nil {
		return "", err
	}
	return c.fakeCF.GetTunnelToken(ctx, id)
}

var errCF = errors.New("cloudflare: 500")

// makeIdle turns every machine into one that the idle cleanup removes.
func makeIdle(t *testing.T, env *testEnv) {
	t.Helper()
	const old = "2020-01-01T00:00:00Z"
	if _, err := env.store.db.Exec(`UPDATE machines SET last_connected_at = ?`, old); err != nil {
		t.Fatal(err)
	}
	for _, tun := range env.cf.tunnels {
		tun.Status, tun.ConnsInactiveAt = "down", old
	}
}

// checkWorks fails unless Cloudflare has one record, and it points to the one tunnel that the machine uses.
func checkWorks(t *testing.T, env *testEnv, when string) {
	t.Helper()
	if len(env.cf.tunnels) != 1 || len(env.cf.dns) != 1 {
		t.Errorf("%s: %d tunnels and %d DNS records, want one of each", when, len(env.cf.tunnels), len(env.cf.dns))
		return
	}
	for id, rec := range env.cf.dns {
		tunnel, _, _ := strings.Cut(rec.Content, ".")
		if env.cf.tunnels[tunnel] == nil || count(t, env, `SELECT COUNT(*) FROM machines WHERE tunnel_id = ? AND dns_record_id = ? AND status = 'active'`, tunnel, id) != 1 {
			t.Errorf("%s: the address points to %s, which the machine doesn't use", when, rec.Content)
		}
	}
}

func TestTunnelGoesBeforeItsAddress(t *testing.T) {
	ctx := context.Background()

	// The computer connected again just before the idle cleanup deleted its tunnel, so its address has to stay.
	env := newTestEnv(t, 3, 190)
	login(t, env, "machine-order-001")
	makeIdle(t, env)
	for id := range env.cf.tunnels {
		env.cf.inUse[id] = true
	}
	if n, err := env.prov.ReapIdle(ctx); n != 0 || err != nil {
		t.Errorf("reaped %d, %v", n, err)
	}
	checkWorks(t, env, "tunnel in use")

	// The same with a failure at Cloudflare, also when an account is deleted.
	trap(env, map[string]func() error{"DeleteTunnel": func() error { return errCF }})
	if n, _ := env.prov.ReapIdle(ctx); n != 0 {
		t.Errorf("reaped %d", n)
	}
	checkWorks(t, env, "tunnel not deleted")
	m := Machine{Hostname: env.prov.DeriveHostname("sub-alice", "machine-order-001")}
	m.TunnelName = deriveTunnelName(m.Hostname)
	if err := env.prov.removeByName(ctx, m); !errors.Is(err, errCF) {
		t.Errorf("remove by name: %v", err)
	}
	checkWorks(t, env, "tunnel not deleted by name")
}

func TestComputerReturnsDuringCleanup(t *testing.T) {
	ctx := context.Background()
	for _, step := range []string{"DeleteTunnel", "DeleteDNSRecord"} {
		env := newTestEnv(t, 3, 190)
		host, token := login(t, env, "machine-return-01")
		makeIdle(t, env)
		returned := make(chan int, 1)
		var once bool
		trap(env, map[string]func() error{step: func() error {
			if once {
				return nil
			}
			once = true
			if step == "DeleteTunnel" { // the tunnel goes, and the computer is back before its record is deleted
				for id := range env.cf.tunnels {
					_ = env.cf.DeleteTunnel(ctx, id)
				}
				returned <- post(t, env, "/v1/tunnels/connect", token)
				return ErrNotFound
			}
			// the record is about to be deleted when the computer asks. It has to wait for that.
			go func() { returned <- post(t, env, "/v1/tunnels/connect", token) }()
			for range 200 { // until its new tunnel exists, and a little longer
				env.cf.mu.Lock()
				n := len(env.cf.tunnels)
				env.cf.mu.Unlock()
				if n > 0 {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			time.Sleep(100 * time.Millisecond)
			return nil
		}})
		if _, err := env.prov.ReapIdle(ctx); err != nil {
			t.Error(err)
		}
		if code := <-returned; code != 200 {
			t.Errorf("%s: connect: %d", step, code)
		}
		checkWorks(t, env, step)
		if n := count(t, env, `SELECT COUNT(*) FROM machines WHERE hostname = ?`, host); n != 1 {
			t.Errorf("%s: the address changed", step)
		}
	}
}

func TestCleanupContinuesAfterRecordFailed(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, 3, 190)
	host, token := login(t, env, "machine-half-0001")
	makeIdle(t, env)
	trap(env, map[string]func() error{"DeleteDNSRecord": func() error { return errCF }})
	if n, _ := env.prov.ReapIdle(ctx); n != 0 || len(env.cf.tunnels) != 0 || len(env.cf.dns) != 1 {
		t.Fatalf("reaped %d, %d tunnels, %d DNS records", n, len(env.cf.tunnels), len(env.cf.dns))
	}
	// A computer that returns in between gets a new tunnel at the same address.
	if code := post(t, env, "/v1/tunnels/connect", token); code != 200 {
		t.Fatalf("connect: %d", code)
	}
	checkWorks(t, env, "returned")

	makeIdle(t, env)
	env.prov.ReapIdle(ctx)
	// Cloudflare may refuse to delete a tunnel a second time instead of saying that it is gone.
	trap(env, map[string]func() error{"DeleteTunnel": func() error { return errCF }})
	if n, err := env.prov.ReapIdle(ctx); n != 1 || err != nil || len(env.cf.dns) != 0 {
		t.Errorf("second try: reaped %d, %v, %d DNS records for %s", n, err, len(env.cf.dns), host)
	}
}
