package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"
)

const (
	defaultOriginPort = 3006
	// Only permit geminipc's MCP, OAuth discovery/handshake, and signed file-link paths through the tunnel.
	allowedIngressPathRegex = `^/(\.well-known/|oauth/|mcp/?$|link/)`
)

type ProvisionConfig struct {
	BaseDomain          string
	ServerSalt          string
	MaxMachinesPerUser  int
	MaxActiveDNSRecords int
	IdleReapDays        int
}

type Provisioner struct {
	store *Store
	cf    CFClient
	cfg   ProvisionConfig
}

func NewProvisioner(store *Store, cf CFClient, cfg ProvisionConfig) *Provisioner {
	if cfg.MaxMachinesPerUser <= 0 {
		cfg.MaxMachinesPerUser = 3
	}
	if cfg.MaxActiveDNSRecords <= 0 {
		cfg.MaxActiveDNSRecords = 190
	}
	if cfg.IdleReapDays <= 0 {
		cfg.IdleReapDays = 30
	}
	cfg.BaseDomain = strings.ToLower(strings.Trim(strings.TrimSpace(cfg.BaseDomain), "."))
	return &Provisioner{store: store, cf: cf, cfg: cfg}
}

// DeriveHostname produces a deterministic, single-level subdomain covered by Cloudflare Universal SSL
// (*.relay.example.org) without exposing email/PII in public DNS or CT logs.
func (p *Provisioner) DeriveHostname(userSub, machineID string) string {
	mac := hmac.New(sha256.New, []byte(p.cfg.ServerSalt))
	mac.Write([]byte("host:" + userSub + ":" + machineID))
	digest := hex.EncodeToString(mac.Sum(nil))[:12]
	return fmt.Sprintf("pc-%s.%s", digest, p.cfg.BaseDomain)
}

func deriveTunnelName(hostname string) string {
	label, _, _ := strings.Cut(hostname, ".")
	return "geminipc-" + label
}

func ingressRules(hostname string, originPort int) []IngressRule {
	return []IngressRule{
		{
			Hostname: hostname,
			Path:     allowedIngressPathRegex,
			Service:  fmt.Sprintf("http://127.0.0.1:%d", originPort),
		},
		{Service: "http_status:404"},
	}
}

type ProvisionResult struct {
	Hostname    string
	TunnelID    string
	TunnelToken string
	Reused      bool
}

func (p *Provisioner) EnsureProvisioned(ctx context.Context, userSub, machineID, machineLabel string, originPort int, reuseReady bool) (ProvisionResult, error) {
	if originPort == 0 {
		originPort = defaultOriginPort
	}
	if originPort < 1 || originPort > 65535 {
		return ProvisionResult{}, errors.New("origin port must be between 1 and 65535")
	}

	// Fast path (mirrors T3 Code's reuseReadyTunnel): verify existing tunnel and fetch token in 2 CF calls.
	if reuseReady {
		if existing, err := p.store.GetMachine(ctx, userSub, machineID); err == nil {
			if existing.Status == "active" && existing.TunnelID != "" && existing.DNSRecordID != "" &&
				existing.TunnelReleasedAt == "" && existing.OriginPort == originPort {
				if _, err := p.cf.GetTunnel(ctx, existing.TunnelID); err == nil {
					if tok, err := p.cf.GetTunnelToken(ctx, existing.TunnelID); err == nil {
						_ = p.store.TouchMachineConnected(ctx, userSub, machineID)
						return ProvisionResult{
							Hostname:    existing.Hostname,
							TunnelID:    existing.TunnelID,
							TunnelToken: tok,
							Reused:      true,
						}, nil
					} else if !errors.Is(err, ErrNotFound) {
						return ProvisionResult{}, err
					}
				} else if !errors.Is(err, ErrNotFound) {
					return ProvisionResult{}, err
				}
			}
		}
	}

	hostname := p.DeriveHostname(userSub, machineID)
	tunnelName := deriveTunnelName(hostname)

	m, err := p.store.ReserveMachine(
		ctx, userSub, machineID, machineLabel, hostname, tunnelName,
		originPort, p.cfg.MaxMachinesPerUser, p.cfg.MaxActiveDNSRecords,
	)
	if err != nil {
		return ProvisionResult{}, err
	}
	gen := m.Generation

	// 1. Ensure remotely-managed Cloudflare Tunnel exists.
	var tun *CFTunnel
	if m.TunnelID != "" {
		t, err := p.cf.GetTunnel(ctx, m.TunnelID)
		if err == nil {
			tun = t
		} else if !errors.Is(err, ErrNotFound) {
			return ProvisionResult{}, err
		}
	}
	if tun == nil {
		t, err := p.cf.FindTunnelByName(ctx, m.TunnelName)
		if err == nil {
			tun = t
		} else if errors.Is(err, ErrNotFound) {
			tun, err = p.cf.CreateTunnel(ctx, m.TunnelName)
			if err != nil {
				return ProvisionResult{}, err
			}
		} else {
			return ProvisionResult{}, err
		}
	}
	gen, err = p.store.RecordTunnel(ctx, userSub, machineID, tun.ID, gen)
	if err != nil {
		return ProvisionResult{}, err
	}

	// 2. Push loopback-only, path-restricted ingress rules to Cloudflare.
	if err := p.cf.PutTunnelConfig(ctx, tun.ID, ingressRules(m.Hostname, originPort)); err != nil {
		return ProvisionResult{}, err
	}

	// 3. Ensure single proxied CNAME points to <tunnel_id>.cfargotunnel.com.
	dnsID, err := p.ensureDNS(ctx, m.Hostname, m.DNSRecordID, tun.ID+".cfargotunnel.com")
	if err != nil {
		return ProvisionResult{}, err
	}
	gen, err = p.store.RecordDNS(ctx, userSub, machineID, dnsID, gen)
	if err != nil {
		return ProvisionResult{}, err
	}

	// 4. Fetch connector token and mark allocation active.
	token, err := p.cf.GetTunnelToken(ctx, tun.ID)
	if err != nil {
		return ProvisionResult{}, err
	}
	if err := p.store.MarkMachineReady(ctx, userSub, machineID, originPort, gen); err != nil {
		return ProvisionResult{}, err
	}
	return ProvisionResult{
		Hostname:    m.Hostname,
		TunnelID:    tun.ID,
		TunnelToken: token,
		Reused:      false,
	}, nil
}

func (p *Provisioner) ensureDNS(ctx context.Context, hostname, preferredID, target string) (string, error) {
	desired := CFDNSRecord{
		Type:    "CNAME",
		Name:    hostname,
		Content: target,
		TTL:     1,
		Proxied: true,
	}
	if preferredID != "" {
		err := p.cf.UpdateDNSRecord(ctx, preferredID, desired)
		if err == nil {
			return preferredID, nil
		}
		if !errors.Is(err, ErrNotFound) {
			return "", err
		}
	}
	existing, err := p.cf.ListDNSRecords(ctx, hostname)
	if err != nil {
		return "", err
	}
	if len(existing) > 0 {
		keep := existing[0]
		for _, r := range existing {
			if r.ID == preferredID {
				keep = r
				break
			}
		}
		for _, r := range existing {
			if r.ID != keep.ID {
				_ = p.cf.DeleteDNSRecord(ctx, r.ID)
			}
		}
		if err := p.cf.UpdateDNSRecord(ctx, keep.ID, desired); err != nil {
			return "", err
		}
		return keep.ID, nil
	}
	return p.cf.CreateDNSRecord(ctx, desired)
}

// Unlink revokes credentials immediately in DB, then removes the DNS record and tunnel from Cloudflare.
func (p *Provisioner) Unlink(ctx context.Context, userSub, machineID string, forceDisconnect bool) error {
	m, err := p.store.ClaimRevoke(ctx, userSub, machineID)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	return p.teardownResources(ctx, m, forceDisconnect, false)
}

func (p *Provisioner) teardownResources(ctx context.Context, m Machine, forceDisconnect, markReleased bool) error {
	if m.DNSRecordID != "" {
		if err := p.cf.DeleteDNSRecord(ctx, m.DNSRecordID); err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
	}
	if m.TunnelID != "" {
		err := p.cf.DeleteTunnel(ctx, m.TunnelID)
		if errors.Is(err, ErrTunnelInUse) && forceDisconnect {
			if derr := p.cf.DisconnectTunnel(ctx, m.TunnelID); derr != nil {
				return derr
			}
			err = p.cf.DeleteTunnel(ctx, m.TunnelID)
		}
		if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
	}
	err := p.store.ClearMachineResources(ctx, m.UserSub, m.MachineID, m.Generation, markReleased)
	if errors.Is(err, ErrClaimLost) {
		return nil
	}
	return err
}

// ReapIdle frees Cloudflare tunnels and DNS records for machines inactive longer than IdleReapDays,
// while preserving each machine's hostname reservation in SQLite for seamless self-healing on return.
func (p *Provisioner) ReapIdle(ctx context.Context) (int, error) {
	cutoff := time.Now().UTC().AddDate(0, 0, -p.cfg.IdleReapDays)
	candidates, err := p.store.ListIdleMachines(ctx, cutoff)
	if err != nil {
		return 0, err
	}
	reaped := 0
	for _, m := range candidates {
		tun, err := p.cf.GetTunnel(ctx, m.TunnelID)
		if err != nil && !errors.Is(err, ErrNotFound) {
			var pe PauseError
			if errors.As(err, &pe) {
				return reaped, err
			}
			log.Printf("reap: check tunnel %s (%s): %v", m.TunnelID, m.Hostname, err)
			continue
		}
		if tun != nil {
			// Skip if currently connected or degraded/recently active.
			if tun.Status != "down" && tun.Status != "inactive" {
				continue
			}
			ts := tun.ConnsInactiveAt
			if tun.Status == "inactive" || ts == "" {
				ts = tun.CreatedAt
			}
			if t, err := time.Parse(time.RFC3339Nano, ts); err == nil && t.After(cutoff) {
				continue
			}
		}

		nextGen, err := p.store.ClaimRelease(ctx, m.UserSub, m.MachineID, m.Generation)
		if errors.Is(err, ErrClaimLost) {
			continue
		}
		if err != nil {
			log.Printf("reap: claim %s: %v", m.Hostname, err)
			continue
		}
		m.Generation = nextGen

		// Never force-disconnect during idle reap: if the user reconnected mid-sweep, keep it alive.
		if err := p.teardownResources(ctx, m, false, true); err != nil {
			if errors.Is(err, ErrTunnelInUse) {
				continue
			}
			var pe PauseError
			if errors.As(err, &pe) {
				return reaped, err
			}
			log.Printf("reap: teardown %s: %v", m.Hostname, err)
			continue
		}
		log.Printf("reap: released idle tunnel & DNS for %s", m.Hostname)
		reaped++
	}
	return reaped, nil
}

// BanTarget disables a user (by email or hostname) and immediately tears down all their tunnels and DNS records.
func (p *Provisioner) BanTarget(ctx context.Context, target string) (string, int, error) {
	var user User
	var err error
	if strings.Contains(target, "@") {
		user, err = p.store.GetUserByEmail(ctx, target)
	} else {
		m, merr := p.store.GetMachineByHostname(ctx, strings.ToLower(strings.TrimSpace(target)))
		if merr != nil {
			return "", 0, merr
		}
		user, err = p.store.GetUser(ctx, m.UserSub)
	}
	if err != nil {
		return "", 0, err
	}
	if err := p.store.SetUserDisabled(ctx, user.GoogleSub, true); err != nil {
		return "", 0, err
	}
	machines, err := p.store.ListMachinesByUser(ctx, user.GoogleSub)
	if err != nil {
		return user.Email, 0, err
	}
	removed := 0
	for _, m := range machines {
		if err := p.Unlink(ctx, m.UserSub, m.MachineID, true); err != nil {
			return user.Email, removed, err
		}
		removed++
	}
	return user.Email, removed, nil
}
