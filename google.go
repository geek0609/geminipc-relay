package main

import (
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

type GoogleIdentity struct {
	Sub   string
	Email string
}

type GoogleAuth interface {
	AuthURL(state, nonce string) string
	ExchangeAndVerify(ctx context.Context, code, nonce string) (GoogleIdentity, error)
}

type GoogleOIDC struct {
	clientID     string
	clientSecret string
	redirectURI  string
	authEndpoint string
	tokenURL     string
	jwksURL      string
	http         *http.Client

	mu        sync.RWMutex
	keys      map[string]*rsa.PublicKey
	keysUntil time.Time
}

func NewGoogleOIDC(clientID, clientSecret, redirectURI string) *GoogleOIDC {
	return &GoogleOIDC{
		clientID:     clientID,
		clientSecret: clientSecret,
		redirectURI:  redirectURI,
		authEndpoint: "https://accounts.google.com/o/oauth2/v2/auth",
		tokenURL:     "https://oauth2.googleapis.com/token",
		jwksURL:      "https://www.googleapis.com/oauth2/v3/certs",
		http:         &http.Client{Timeout: 15 * time.Second},
	}
}

func (g *GoogleOIDC) AuthURL(state, nonce string) string {
	q := url.Values{
		"client_id":     {g.clientID},
		"redirect_uri":  {g.redirectURI},
		"response_type": {"code"},
		"scope":         {"openid email"},
		"state":         {state},
		"nonce":         {nonce},
		"prompt":        {"select_account"},
	}
	return g.authEndpoint + "?" + q.Encode()
}

func (g *GoogleOIDC) ExchangeAndVerify(ctx context.Context, code, nonce string) (GoogleIdentity, error) {
	form := url.Values{
		"code":          {code},
		"client_id":     {g.clientID},
		"client_secret": {g.clientSecret},
		"redirect_uri":  {g.redirectURI},
		"grant_type":    {"authorization_code"},
	}
	req, err := http.NewRequestWithContext(ctx, "POST", g.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return GoogleIdentity{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := g.http.Do(req)
	if err != nil {
		return GoogleIdentity{}, fmt.Errorf("google token exchange failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return GoogleIdentity{}, err
	}
	if resp.StatusCode != 200 {
		return GoogleIdentity{}, fmt.Errorf("google token endpoint returned %d", resp.StatusCode)
	}
	var tok struct {
		IDToken string `json:"id_token"`
	}
	if err := json.Unmarshal(body, &tok); err != nil || tok.IDToken == "" {
		return GoogleIdentity{}, errors.New("google response missing id_token")
	}
	return g.verifyIDToken(ctx, tok.IDToken, nonce)
}

func (g *GoogleOIDC) verifyIDToken(ctx context.Context, rawJWT, nonce string) (GoogleIdentity, error) {
	parts := strings.Split(rawJWT, ".")
	if len(parts) != 3 {
		return GoogleIdentity{}, errors.New("invalid id_token format")
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return GoogleIdentity{}, errors.New("invalid id_token header")
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil || hdr.Alg != "RS256" || hdr.Kid == "" {
		return GoogleIdentity{}, errors.New("unsupported id_token algorithm or missing kid")
	}

	pub, err := g.publicKey(ctx, hdr.Kid)
	if err != nil {
		return GoogleIdentity{}, err
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return GoogleIdentity{}, errors.New("invalid id_token signature encoding")
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
		return GoogleIdentity{}, errors.New("id_token signature verification failed")
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return GoogleIdentity{}, errors.New("invalid id_token payload")
	}
	var claims struct {
		Iss           string `json:"iss"`
		Aud           string `json:"aud"`
		Sub           string `json:"sub"`
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
		Exp           int64  `json:"exp"`
		Nonce         string `json:"nonce"`
	}
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return GoogleIdentity{}, errors.New("invalid id_token claims")
	}
	if claims.Iss != "https://accounts.google.com" && claims.Iss != "accounts.google.com" {
		return GoogleIdentity{}, errors.New("unexpected id_token issuer")
	}
	if claims.Aud != g.clientID {
		return GoogleIdentity{}, errors.New("unexpected id_token audience")
	}
	if time.Now().Unix() > claims.Exp+60 {
		return GoogleIdentity{}, errors.New("id_token expired")
	}
	if nonce == "" || !hmac.Equal([]byte(claims.Nonce), []byte(nonce)) {
		return GoogleIdentity{}, errors.New("id_token belongs to another sign-in")
	}
	if claims.Sub == "" || claims.Email == "" {
		return GoogleIdentity{}, errors.New("id_token missing subject or email")
	}
	if !claims.EmailVerified {
		return GoogleIdentity{}, errors.New("Google account email is not verified")
	}
	return GoogleIdentity{
		Sub:   claims.Sub,
		Email: strings.ToLower(strings.TrimSpace(claims.Email)),
	}, nil
}

func (g *GoogleOIDC) publicKey(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	g.mu.RLock()
	if time.Now().Before(g.keysUntil) {
		if k, ok := g.keys[kid]; ok {
			g.mu.RUnlock()
			return k, nil
		}
	}
	g.mu.RUnlock()

	if err := g.refreshKeys(ctx); err != nil {
		return nil, err
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	if k, ok := g.keys[kid]; ok {
		return k, nil
	}
	return nil, fmt.Errorf("google JWKS key %q not found", kid)
}

func (g *GoogleOIDC) refreshKeys(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, "GET", g.jwksURL, nil)
	if err != nil {
		return err
	}
	resp, err := g.http.Do(req)
	if err != nil {
		return fmt.Errorf("fetch google JWKS: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("google JWKS returned %d", resp.StatusCode)
	}
	var jwks struct {
		Keys []struct {
			Kid string `json:"kid"`
			Kty string `json:"kty"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&jwks); err != nil {
		return err
	}
	parsed := make(map[string]*rsa.PublicKey, len(jwks.Keys))
	for _, k := range jwks.Keys {
		if k.Kty != "RSA" || k.Kid == "" || k.N == "" || k.E == "" {
			continue
		}
		nb, err1 := base64.RawURLEncoding.DecodeString(k.N)
		eb, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if err1 != nil || err2 != nil {
			continue
		}
		eVal := 0
		for _, b := range eb {
			eVal = eVal<<8 | int(b)
		}
		if eVal < 3 {
			continue
		}
		parsed[k.Kid] = &rsa.PublicKey{
			N: new(big.Int).SetBytes(nb),
			E: eVal,
		}
	}
	ttl := 10 * time.Minute
	if cc := resp.Header.Get("Cache-Control"); cc != "" {
		for _, part := range strings.Split(cc, ",") {
			if rest, ok := strings.CutPrefix(strings.TrimSpace(part), "max-age="); ok {
				if secs, err := strconv.Atoi(rest); err == nil && secs > 60 {
					ttl = min(time.Duration(secs)*time.Second, 6*time.Hour)
				}
			}
		}
	}
	g.mu.Lock()
	g.keys = parsed
	g.keysUntil = time.Now().Add(ttl)
	g.mu.Unlock()
	return nil
}
