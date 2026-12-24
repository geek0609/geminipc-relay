package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/fnv"
	"log"
	"strings"
	"time"
)

const (
	defaultOriginPort   = 3006
	defaultIdleReapDays = 3
	// The privacy policy states this period.
	inactiveMonths = 12
	// A setup saves its progress several times and takes well under 3 minutes, even if Cloudflare answers slowly.
	// geminipc repeats a failed one for up to 10 minutes.
	unfinishedAfter = 15 * time.Minute
	// Only permit geminipc's MCP, OAuth discovery/handshake, and signed file-link paths through the tunnel.
	// geminipc has the same rule (publicPaths in its server.go), so change both together.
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

	// dnsLocks holds one lock for each group of hostnames. See lockDNS.
	dnsLocks [64]chan struct{}
}

func NewProvisioner(store *Store, cf CFClient, cfg ProvisionConfig) *Provisioner {
	if cfg.MaxMachinesPerUser <= 0 {
		cfg.MaxMachinesPerUser = 3
	}
	if cfg.MaxActiveDNSRecords <= 0 {
		cfg.MaxActiveDNSRecords = 190
	}
	if cfg.IdleReapDays <= 0 {
		cfg.IdleReapDays = defaultIdleReapDays
	}
	cfg.BaseDomain = strings.ToLower(strings.Trim(strings.TrimSpace(cfg.BaseDomain), "."))
	p := &Provisioner{store: store, cf: cf, cfg: cfg}
	for i := range p.dnsLocks {
		p.dnsLocks[i] = make(chan struct{}, 1)
	}
	return p
}

// lockDNS keeps a cleanup from deleting a DNS record while a setup points it to a new tunnel.
// The generation alone can't do that, because it may change after it was checked and before Cloudflare deletes the record.
func (p *Provisioner) lockDNS(ctx context.Context, hostname string) (unlock func(), err error) {
	h := fnv.New32a()
	h.Write([]byte(hostname))
	lock := p.dnsLocks[h.Sum32()%uint32(len(p.dnsLocks))]
	select {
	case lock <- struct{}{}:
		return func() { <-lock }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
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
						logDBError("save last connection", p.store.TouchMachineConnected(ctx, userSub, machineID))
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
	if errors.Is(err, ErrZoneCapacityReached) {
		n, cerr := p.store.CountDNSRecords(ctx)
		logDBError("count DNS records", cerr)
		log.Printf("full: %d of %d DNS records are in use, so host=%s was refused", n, p.cfg.MaxActiveDNSRecords, hostname)
	}
	if err != nil {
		return ProvisionResult{}, err
	}
	res, err := p.setUp(ctx, m, originPort)
	if err != nil {
		p.discardIfRemoved(ctx, m)
	}
	return res, err
}

// setUp creates or repairs the tunnel and DNS record of a machine that was just reserved.
func (p *Provisioner) setUp(ctx context.Context, m Machine, originPort int) (ProvisionResult, error) {
	userSub, machineID, gen := m.UserSub, m.MachineID, m.Generation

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
	gen, err := p.store.RecordTunnel(ctx, userSub, machineID, tun.ID, gen)
	if err != nil {
		return ProvisionResult{}, err
	}

	// 2. Push loopback-only, path-restricted ingress rules to Cloudflare.
	if err := p.cf.PutTunnelConfig(ctx, tun.ID, ingressRules(m.Hostname, originPort)); err != nil {
		return ProvisionResult{}, err
	}

	// 3. Ensure single proxied CNAME points to <tunnel_id>.cfargotunnel.com.
	gen, err = p.pointDNS(ctx, m, tun.ID, gen)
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

func (p *Provisioner) pointDNS(ctx context.Context, m Machine, tunnelID string, gen int64) (int64, error) {
	unlock, err := p.lockDNS(ctx, m.Hostname)
	if err != nil {
		return 0, err
	}
	defer unlock()
	m.Generation = gen
	if err := p.checkClaim(ctx, m); err != nil {
		return 0, err
	}
	dnsID, err := p.ensureDNS(ctx, m.Hostname, m.DNSRecordID, tunnelID+".cfargotunnel.com")
	if err != nil {
		return 0, err
	}
	return p.store.RecordDNS(ctx, m.UserSub, m.MachineID, dnsID, gen)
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

// Unlink revokes credentials immediately in DB, then removes the tunnel and DNS record from Cloudflare.
func (p *Provisioner) Unlink(ctx context.Context, userSub, machineID string, forceDisconnect bool) error {
	m, err := p.store.ClaimRevoke(ctx, userSub, machineID)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := p.teardownResources(ctx, m, forceDisconnect, false); !errors.Is(err, ErrClaimLost) {
		return err
	}
	return nil
}

func (p *Provisioner) deleteTunnel(ctx context.Context, tunnelID string, forceDisconnect bool) error {
	err := p.cf.DeleteTunnel(ctx, tunnelID)
	if errors.Is(err, ErrTunnelInUse) && forceDisconnect {
		if derr := p.cf.DisconnectTunnel(ctx, tunnelID); derr != nil {
			return derr
		}
		err = p.cf.DeleteTunnel(ctx, tunnelID)
	}
	var pe PauseError
	if err == nil || errors.Is(err, ErrNotFound) {
		return nil
	}
	if !errors.Is(err, ErrTunnelInUse) && !errors.As(err, &pe) {
		// A cleanup that failed after this step deletes the tunnel again, and Cloudflare may refuse that in its own way.
		if _, gerr := p.cf.GetTunnel(ctx, tunnelID); errors.Is(gerr, ErrNotFound) {
			return nil
		}
	}
	return err
}

// teardownResources removes what a machine has at Cloudflare and saves that it is gone.
// It returns ErrClaimLost if the computer came back meanwhile. Its setup then takes over the DNS record.
func (p *Provisioner) teardownResources(ctx context.Context, m Machine, forceDisconnect, markReleased bool) error {
	if err := p.removeResources(ctx, m, forceDisconnect); err != nil {
		return err
	}
	return p.store.ClearMachineResources(ctx, m.UserSub, m.MachineID, m.Generation, markReleased)
}

// removeResources deletes a machine's tunnel and DNS record. It also looks for them by name, because the ID isn't
// saved when Cloudflare's answer to creating them was lost.
// The tunnel goes first: if that fails, the computer may still be connected, and without its DNS record it would be
// unreachable without noticing.
func (p *Provisioner) removeResources(ctx context.Context, m Machine, forceDisconnect bool) error {
	if m.TunnelID != "" {
		if err := p.deleteTunnel(ctx, m.TunnelID, forceDisconnect); err != nil {
			return err
		}
	}
	tun, err := p.cf.FindTunnelByName(ctx, m.TunnelName)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	if err == nil && tun.ID != m.TunnelID {
		// Checked after the search, so that it can't be the new tunnel of a computer that just came back.
		if err := p.checkClaim(ctx, m); err != nil {
			return err
		}
		if err := p.deleteTunnel(ctx, tun.ID, forceDisconnect); err != nil {
			return err
		}
	}

	unlock, err := p.lockDNS(ctx, m.Hostname)
	if err != nil {
		return err
	}
	defer unlock()
	if err := p.checkClaim(ctx, m); err != nil {
		return err
	}
	if m.DNSRecordID != "" {
		if err := p.cf.DeleteDNSRecord(ctx, m.DNSRecordID); err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
	}
	records, err := p.cf.ListDNSRecords(ctx, m.Hostname)
	if err != nil {
		return err
	}
	for _, r := range records {
		if r.ID == m.DNSRecordID || !strings.EqualFold(r.Name, m.Hostname) {
			continue
		}
		if err := p.cf.DeleteDNSRecord(ctx, r.ID); err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
	}
	return nil
}

// checkClaim returns ErrClaimLost if another request took over the machine. A deleted machine can't be taken over.
func (p *Provisioner) checkClaim(ctx context.Context, m Machine) error {
	now, err := p.store.GetMachine(ctx, m.UserSub, m.MachineID)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err == nil && now.Generation != m.Generation {
		return ErrClaimLost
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
			if errors.Is(err, ErrTunnelInUse) || errors.Is(err, ErrClaimLost) {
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

// BanID identifies a banned account after its data was deleted, without revealing which Google account it was.
func (p *Provisioner) BanID(userSub string) string {
	mac := hmac.New(sha256.New, []byte(p.cfg.ServerSalt))
	mac.Write([]byte("ban:" + userSub))
	return "ban-" + hex.EncodeToString(mac.Sum(nil))[:32]
}

// CheckAccount says whether a Google account may sign in. An unknown account may.
func (p *Provisioner) CheckAccount(ctx context.Context, userSub string) error {
	banned, err := p.store.IsBanned(ctx, p.BanID(userSub))
	if err != nil {
		return err
	}
	u, err := p.store.GetUser(ctx, userSub)
	switch {
	case banned || u.DisabledAt != "":
		return ErrUserDisabled
	case u.DeletingAt != "":
		return ErrAccountDeleting
	case errors.Is(err, ErrNotFound):
		return nil
	}
	return err
}

// discardIfRemoved deletes what a failed setup created if its machine was logged out, cleaned up or deleted meanwhile.
// That cleanup may have been too early to see it. Any other failed setup is repeated by geminipc or removed by CleanUp.
func (p *Provisioner) discardIfRemoved(ctx context.Context, m Machine) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	now, err := p.store.GetMachine(ctx, m.UserSub, m.MachineID)
	switch {
	case errors.Is(err, ErrNotFound):
		err = p.removeResources(ctx, m, true)
	case err == nil && (now.Status == "revoked" || now.Status == "released"):
		released := now.Status == "released"
		if now, err = p.store.ClaimLeftover(ctx, now); err != nil {
			break
		}
		if err = p.teardownResources(ctx, now, true, released); err != nil && !errors.Is(err, ErrClaimLost) {
			// No ID is saved, so only this status makes CleanUp try again.
			if serr := p.store.MarkUnfinished(context.WithoutCancel(ctx), now); serr != nil {
				log.Printf("mark %s for cleanup: %v", now.Hostname, serr)
			}
		}
	}
	if err != nil && !errors.Is(err, ErrClaimLost) {
		log.Printf("could not remove what a setup created for a removed machine, host=%s: %v", m.Hostname, err)
	}
}

// FinishDeletion removes the tunnels and DNS records of an account marked with MarkUserDeleting, then its data.
// It can be repeated until it succeeds.
func (p *Provisioner) FinishDeletion(ctx context.Context, userSub string) error {
	machines, err := p.store.ListMachinesByUser(ctx, userSub)
	if err != nil {
		return err
	}
	for _, m := range machines {
		if err := p.Unlink(ctx, m.UserSub, m.MachineID, true); err != nil {
			return err
		}
	}
	return p.store.EraseUser(ctx, userSub, p.BanID(userSub))
}

// CleanUp finishes deletions, setups and logouts that failed halfway, and forgets accounts that were not used for a year.
func (p *Provisioner) CleanUp(ctx context.Context) error {
	var pe PauseError
	deleting, err := p.store.ListDeletingUsers(ctx)
	if err != nil {
		return err
	}
	for _, sub := range deleting {
		if err := p.FinishDeletion(ctx, sub); errors.As(err, &pe) {
			return err
		} else if err != nil && !errors.Is(err, ErrNotFound) {
			log.Printf("cleanup: an account deletion is not finished yet: %v", err)
		}
	}
	now := time.Now()
	leftovers, err := p.store.ListLeftoverMachines(ctx, now.Add(-10*time.Minute), now.Add(-unfinishedAfter))
	if err != nil {
		return err
	}
	for _, m := range leftovers {
		m, err := p.store.ClaimLeftover(ctx, m)
		if errors.Is(err, ErrClaimLost) {
			continue
		}
		if err != nil {
			return err
		}
		revoked := m.Status == "revoked"
		if err := p.teardownResources(ctx, m, revoked, !revoked); errors.As(err, &pe) {
			return err
		} else if err != nil && !errors.Is(err, ErrClaimLost) {
			log.Printf("cleanup: teardown %s: %v", m.Hostname, err)
		}
	}
	n, err := p.store.DeleteInactive(ctx, now.AddDate(0, -inactiveMonths, 0))
	if n > 0 {
		log.Printf("cleanup: deleted %d inactive accounts", n)
	}
	return err
}

// FindUser finds an account by its email or by the hostname of one of its machines.
func (p *Provisioner) FindUser(ctx context.Context, target string) (User, error) {
	target = strings.TrimSpace(target)
	if strings.Contains(target, "@") {
		return p.store.GetUserByEmail(ctx, target)
	}
	m, err := p.store.GetMachineByHostname(ctx, strings.ToLower(target))
	if err != nil {
		return User{}, err
	}
	return p.store.GetUser(ctx, m.UserSub)
}

// BanTarget disables a user (by email or hostname) and immediately tears down all their tunnels and DNS records.
func (p *Provisioner) BanTarget(ctx context.Context, target string) (string, int, error) {
	user, err := p.FindUser(ctx, target)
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
