package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

var (
	ErrTunnelInUse = errors.New("tunnel has active connections")
)

type PauseError struct {
	RetryAfter time.Duration
}

func (e PauseError) Error() string {
	return fmt.Sprintf("Cloudflare API temporarily rate-limited; retry after %s", e.RetryAfter.Round(time.Second))
}

type CFTunnel struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Status          string `json:"status"`
	CreatedAt       string `json:"created_at"`
	ConnsInactiveAt string `json:"conns_inactive_at"`
	DeletedAt       string `json:"deleted_at"`
}

type IngressRule struct {
	Hostname string `json:"hostname,omitempty"`
	Path     string `json:"path,omitempty"`
	Service  string `json:"service"`
}

type CFDNSRecord struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	Proxied bool   `json:"proxied"`
	TTL     int    `json:"ttl"`
}

type CFClient interface {
	FindTunnelByName(ctx context.Context, name string) (*CFTunnel, error)
	GetTunnel(ctx context.Context, tunnelID string) (*CFTunnel, error)
	CreateTunnel(ctx context.Context, name string) (*CFTunnel, error)
	PutTunnelConfig(ctx context.Context, tunnelID string, ingress []IngressRule) error
	GetTunnelToken(ctx context.Context, tunnelID string) (string, error)
	DeleteTunnel(ctx context.Context, tunnelID string) error
	DisconnectTunnel(ctx context.Context, tunnelID string) error

	ListDNSRecords(ctx context.Context, hostname string) ([]CFDNSRecord, error)
	CreateDNSRecord(ctx context.Context, rec CFDNSRecord) (string, error)
	UpdateDNSRecord(ctx context.Context, id string, rec CFDNSRecord) error
	DeleteDNSRecord(ctx context.Context, id string) error
}

type CloudflareHTTPClient struct {
	accountID string
	zoneID    string
	apiToken  string
	baseURL   string
	http      *http.Client

	pausedUntilUnixNano atomic.Int64
}

func NewCloudflareHTTPClient(accountID, zoneID, apiToken string) *CloudflareHTTPClient {
	return &CloudflareHTTPClient{
		accountID: accountID,
		zoneID:    zoneID,
		apiToken:  apiToken,
		baseURL:   "https://api.cloudflare.com/client/v4",
		http:      &http.Client{Timeout: 15 * time.Second},
	}
}

type cfEnvelope struct {
	Success bool            `json:"success"`
	Result  json.RawMessage `json:"result"`
	Errors  []struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"errors"`
}

func (c *CloudflareHTTPClient) checkPause() error {
	until := c.pausedUntilUnixNano.Load()
	now := time.Now().UnixNano()
	if until > now {
		return PauseError{RetryAfter: time.Duration(until - now)}
	}
	return nil
}

func (c *CloudflareHTTPClient) recordRateLimit(retryAfterHeader string) PauseError {
	pause := 30 * time.Second
	if retryAfterHeader != "" {
		if secs, err := strconv.Atoi(strings.TrimSpace(retryAfterHeader)); err == nil && secs > 0 {
			pause = time.Duration(secs) * time.Second
		} else if t, err := http.ParseTime(retryAfterHeader); err == nil {
			if d := time.Until(t); d > 0 {
				pause = d
			}
		}
	}
	if pause < 5*time.Second {
		pause = 5 * time.Second
	}
	if pause > 2*time.Minute {
		pause = 2 * time.Minute
	}
	until := time.Now().Add(pause).UnixNano()
	for {
		cur := c.pausedUntilUnixNano.Load()
		if cur >= until || c.pausedUntilUnixNano.CompareAndSwap(cur, until) {
			break
		}
	}
	return PauseError{RetryAfter: pause}
}

func (c *CloudflareHTTPClient) do(ctx context.Context, method, path string, body any, out any) error {
	if err := c.checkPause(); err != nil {
		return err
	}
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.apiToken)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusTooManyRequests {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return c.recordRateLimit(resp.Header.Get("Retry-After"))
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	var env cfEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		if resp.StatusCode == http.StatusNotFound {
			return ErrNotFound
		}
		return fmt.Errorf("cloudflare %s %s: status %d: %w", method, path, resp.StatusCode, err)
	}
	if !env.Success || resp.StatusCode >= 400 {
		msg := ""
		for _, e := range env.Errors {
			if msg != "" {
				msg += "; "
			}
			msg += fmt.Sprintf("%d: %s", e.Code, e.Message)
			if e.Code == 1003 || e.Code == 81044 || strings.Contains(strings.ToLower(e.Message), "not found") {
				if resp.StatusCode == http.StatusNotFound || e.Code == 81044 {
					return ErrNotFound
				}
			}
			if strings.Contains(strings.ToLower(e.Message), "has active connections") {
				return ErrTunnelInUse
			}
		}
		if resp.StatusCode == http.StatusNotFound {
			return ErrNotFound
		}
		return fmt.Errorf("cloudflare %s %s (status %d): %s", method, path, resp.StatusCode, msg)
	}
	if out != nil && len(env.Result) > 0 {
		return json.Unmarshal(env.Result, out)
	}
	return nil
}

func (c *CloudflareHTTPClient) FindTunnelByName(ctx context.Context, name string) (*CFTunnel, error) {
	var list []CFTunnel
	q := url.Values{"name": {name}, "is_deleted": {"false"}}
	if err := c.do(ctx, "GET", fmt.Sprintf("/accounts/%s/cfd_tunnel?%s", c.accountID, q.Encode()), nil, &list); err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].Name == name && list[i].DeletedAt == "" {
			return &list[i], nil
		}
	}
	return nil, ErrNotFound
}

func (c *CloudflareHTTPClient) GetTunnel(ctx context.Context, tunnelID string) (*CFTunnel, error) {
	var t CFTunnel
	if err := c.do(ctx, "GET", fmt.Sprintf("/accounts/%s/cfd_tunnel/%s", c.accountID, tunnelID), nil, &t); err != nil {
		return nil, err
	}
	if t.DeletedAt != "" {
		return nil, ErrNotFound
	}
	return &t, nil
}

func (c *CloudflareHTTPClient) CreateTunnel(ctx context.Context, name string) (*CFTunnel, error) {
	var t CFTunnel
	payload := map[string]any{
		"name":       name,
		"config_src": "cloudflare",
	}
	if err := c.do(ctx, "POST", fmt.Sprintf("/accounts/%s/cfd_tunnel", c.accountID), payload, &t); err != nil {
		return nil, err
	}
	return &t, nil
}

func (c *CloudflareHTTPClient) PutTunnelConfig(ctx context.Context, tunnelID string, ingress []IngressRule) error {
	payload := map[string]any{
		"config": map[string]any{
			"ingress": ingress,
		},
	}
	return c.do(ctx, "PUT", fmt.Sprintf("/accounts/%s/cfd_tunnel/%s/configurations", c.accountID, tunnelID), payload, nil)
}

func (c *CloudflareHTTPClient) GetTunnelToken(ctx context.Context, tunnelID string) (string, error) {
	var token string
	if err := c.do(ctx, "GET", fmt.Sprintf("/accounts/%s/cfd_tunnel/%s/token", c.accountID, tunnelID), nil, &token); err != nil {
		return "", err
	}
	if token == "" {
		return "", errors.New("cloudflare returned empty tunnel token")
	}
	return token, nil
}

func (c *CloudflareHTTPClient) DisconnectTunnel(ctx context.Context, tunnelID string) error {
	err := c.do(ctx, "DELETE", fmt.Sprintf("/accounts/%s/cfd_tunnel/%s/connections", c.accountID, tunnelID), nil, nil)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	return err
}

func (c *CloudflareHTTPClient) DeleteTunnel(ctx context.Context, tunnelID string) error {
	err := c.do(ctx, "DELETE", fmt.Sprintf("/accounts/%s/cfd_tunnel/%s", c.accountID, tunnelID), nil, nil)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	return err
}

func (c *CloudflareHTTPClient) ListDNSRecords(ctx context.Context, hostname string) ([]CFDNSRecord, error) {
	var list []CFDNSRecord
	q := url.Values{"name": {hostname}}
	if err := c.do(ctx, "GET", fmt.Sprintf("/zones/%s/dns_records?%s", c.zoneID, q.Encode()), nil, &list); err != nil {
		return nil, err
	}
	// Callers delete what this returns, so don't rely on Cloudflare's filter alone.
	return slices.DeleteFunc(list, func(r CFDNSRecord) bool { return !strings.EqualFold(r.Name, hostname) }), nil
}

func (c *CloudflareHTTPClient) CreateDNSRecord(ctx context.Context, rec CFDNSRecord) (string, error) {
	var created CFDNSRecord
	payload := map[string]any{
		"type":    rec.Type,
		"name":    rec.Name,
		"content": rec.Content,
		"ttl":     rec.TTL,
		"proxied": rec.Proxied,
	}
	if err := c.do(ctx, "POST", fmt.Sprintf("/zones/%s/dns_records", c.zoneID), payload, &created); err != nil {
		return "", err
	}
	return created.ID, nil
}

func (c *CloudflareHTTPClient) UpdateDNSRecord(ctx context.Context, id string, rec CFDNSRecord) error {
	payload := map[string]any{
		"type":    rec.Type,
		"name":    rec.Name,
		"content": rec.Content,
		"ttl":     rec.TTL,
		"proxied": rec.Proxied,
	}
	return c.do(ctx, "PUT", fmt.Sprintf("/zones/%s/dns_records/%s", c.zoneID, id), payload, nil)
}

func (c *CloudflareHTTPClient) DeleteDNSRecord(ctx context.Context, id string) error {
	err := c.do(ctx, "DELETE", fmt.Sprintf("/zones/%s/dns_records/%s", c.zoneID, id), nil, nil)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	return err
}
