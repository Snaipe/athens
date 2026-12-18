// Copyright Franklin "Snaipe" Mathieu.
//
// Use of this source code is governed by the MIT license that can be
// found in the LICENSE file.

package athens_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"snai.pe/athens"
	jwtminter "snai.pe/athens/jwt"
	"snai.pe/athens/opaque"
)

// memStore is the smallest Store, DeviceCodeStore and opaque.Store that
// can carry a flow end to end.
type memStore struct {
	mu          sync.Mutex
	codes       map[string]*athens.AuthCode
	pending     map[string]*athens.PendingAuth
	records     map[string]*athens.TokenRecord
	users       map[string]*athens.User
	devices     map[string]*athens.DeviceAuth
	opaque      map[string]opaqueEntry
	revokedErr  error // when set, IsRevoked fails
	registerErr error // when set, RegisterToken fails
}

type opaqueEntry struct {
	claims    map[string]any
	expiresAt time.Time
}

func newMemStore() *memStore {
	return &memStore{
		codes:   map[string]*athens.AuthCode{},
		pending: map[string]*athens.PendingAuth{},
		records: map[string]*athens.TokenRecord{},
		users:   map[string]*athens.User{},
		devices: map[string]*athens.DeviceAuth{},
		opaque:  map[string]opaqueEntry{},
	}
}

func (s *memStore) SaveCode(_ context.Context, c *athens.AuthCode) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.codes[c.Code] = c
	return nil
}

func (s *memStore) RedeemCode(_ context.Context, code string) (*athens.AuthCode, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.codes[code]
	if !ok {
		return nil, errors.New("unknown code")
	}
	delete(s.codes, code)
	return c, nil
}

func (s *memStore) RegisterToken(_ context.Context, r *athens.TokenRecord) error {
	if s.registerErr != nil {
		return s.registerErr
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records[r.TokenID] = r
	return nil
}

func (s *memStore) RevokeToken(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.records[id]; ok {
		r.Revoked = true
	}
	return nil
}

func (s *memStore) IsRevoked(_ context.Context, id string) (bool, error) {
	if s.revokedErr != nil {
		return false, s.revokedErr
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.records[id]
	return ok && r.Revoked, nil
}

func (s *memStore) SavePendingAuth(_ context.Context, p *athens.PendingAuth) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pending[p.State] = p
	return nil
}

func (s *memStore) GetPendingAuth(_ context.Context, state string) (*athens.PendingAuth, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.pending[state]
	if !ok {
		return nil, errors.New("unknown state")
	}
	delete(s.pending, state)
	return p, nil
}

func (s *memStore) GetOrCreateUser(_ context.Context, connection, upstream string, claims map[string]any) (*athens.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	subject := connection + ":" + upstream
	u, ok := s.users[subject]
	if !ok {
		u = &athens.User{Subject: subject, Claims: claims, Connections: map[string]string{connection: upstream}}
		s.users[subject] = u
	}
	return u, nil
}

func (s *memStore) GetUser(_ context.Context, subject string) (*athens.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.users[subject]
	if !ok {
		return nil, errors.New("unknown user")
	}
	return u, nil
}

func (s *memStore) SaveDeviceAuth(_ context.Context, a *athens.DeviceAuth) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, other := range s.devices {
		if other.UserCode == a.UserCode && other.DeviceCode != a.DeviceCode {
			return errors.New("user code in use")
		}
	}
	s.devices[a.DeviceCode] = a
	return nil
}

func (s *memStore) GetDeviceAuth(_ context.Context, code string) (*athens.DeviceAuth, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.devices[code]
	if !ok {
		return nil, errors.New("unknown device code")
	}
	return a, nil
}

func (s *memStore) GetDeviceAuthByUserCode(_ context.Context, userCode string) (*athens.DeviceAuth, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.devices {
		if a.UserCode == userCode {
			return a, nil
		}
	}
	return nil, errors.New("unknown user code")
}

func (s *memStore) ApproveDeviceAuth(ctx context.Context, userCode, subject string) error {
	a, err := s.GetDeviceAuthByUserCode(ctx, userCode)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a.Approved, a.Subject = true, subject
	return nil
}

func (s *memStore) DeleteDeviceAuth(_ context.Context, code string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.devices, code)
	return nil
}

func (s *memStore) SaveToken(_ context.Context, token string, claims map[string]any, expiresAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.opaque[token] = opaqueEntry{claims, expiresAt}
	return nil
}

func (s *memStore) GetToken(_ context.Context, token string) (map[string]any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.opaque[token]
	if !ok {
		return nil, athens.UnknownToken(nil)
	}
	if !e.expiresAt.IsZero() && time.Now().After(e.expiresAt) {
		return nil, athens.UnknownToken(errors.New("expired"))
	}
	return e.claims, nil
}

func (s *memStore) DeleteToken(_ context.Context, token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.opaque[token]; !ok {
		return athens.UnknownToken(nil)
	}
	delete(s.opaque, token)
	return nil
}

type staticClients map[string]*athens.Client

func (c staticClients) GetClient(_ context.Context, id string) (*athens.Client, error) {
	if client, ok := c[id]; ok {
		return client, nil
	}
	return nil, errors.New("unknown client")
}

func (c staticClients) ValidateSecret(_ context.Context, client *athens.Client, secret string) error {
	if client.Secret == "" || subtle.ConstantTimeCompare([]byte(client.Secret), []byte(secret)) != 1 {
		return errors.New("bad secret")
	}
	return nil
}

type singleKey struct{ key *ecdsa.PrivateKey }

func (k singleKey) CurrentKey(context.Context) (string, crypto.Signer, error) {
	return "k1", k.key, nil
}

func (k singleKey) PublicKeys(context.Context) ([]athens.PublicKey, error) {
	return []athens.PublicKey{{KID: "k1", Algorithm: "ES256", Key: k.key.Public()}}, nil
}

// loopConnector sends the browser straight back to the callback.
type loopConnector struct{}

func (loopConnector) AuthURL(callbackURL, state string) (string, error) {
	return callbackURL + "?" + url.Values{"state": {state}, "code": {"upstream-code"}}.Encode(), nil
}

func (loopConnector) Exchange(context.Context, string, string) (string, map[string]any, error) {
	return "alice", map[string]any{"email": "alice@example.com", "email_verified": true, "name": "Alice", "iss": "evil"}, nil
}

type fixture struct {
	t      *testing.T
	srv    *athens.Server
	store  *memStore
	ts     *httptest.Server
	client *http.Client // never follows redirects
}

func newFixture(t *testing.T, mutate func(*athens.Server)) *fixture {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := newMemStore()
	srv := &athens.Server{
		Connectors: []athens.ConnectorConfig{{ID: "loop", Name: "Loop", Connector: loopConnector{}}},
		Clients: staticClients{
			"web": {
				ID: "web", Secret: "s3cret",
				RedirectURIs: []string{"https://app.example/cb"},
				GrantTypes:   []string{athens.GrantAuthorizationCode, athens.GrantRefreshToken, athens.GrantClientCredentials},
			},
			"spa": {
				ID: "spa", TokenEndpointAuth: "none",
				RedirectURIs: []string{"https://spa.example/cb"},
				GrantTypes:   []string{athens.GrantAuthorizationCode, athens.GrantRefreshToken, athens.GrantDeviceCode},
				Scope:        []string{"openid", "email", "offline_access"},
			},
		},
		Keys:                  singleKey{key},
		Store:                 store,
		DeviceVerificationURI: "https://app.example/verify",
	}
	if mutate != nil {
		mutate(srv)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	srv.OpenIDConfig.Issuer = ts.URL
	jwt := jwtminter.New(jwtminter.Config{Issuer: ts.URL, TTL: time.Minute})
	if srv.AccessTokens == nil {
		srv.AccessTokens = jwt
	}
	if srv.IDTokens == nil {
		srv.IDTokens = jwt
	}
	if srv.RefreshTokens == nil {
		srv.RefreshTokens = opaque.New(opaque.Config{Store: store, TTL: time.Minute})
	}
	return &fixture{
		t: t, srv: srv, store: store, ts: ts,
		client: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}
}

func (f *fixture) get(path string, q url.Values) *http.Response {
	f.t.Helper()
	resp, err := f.client.Get(f.ts.URL + path + "?" + q.Encode())
	if err != nil {
		f.t.Fatal(err)
	}
	return resp
}

func (f *fixture) postForm(path string, form url.Values, mutate ...func(*http.Request)) (*http.Response, map[string]any) {
	f.t.Helper()
	req, _ := http.NewRequest(http.MethodPost, f.ts.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, m := range mutate {
		m(req)
	}
	resp, err := f.client.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	var out map[string]any
	if len(body) > 0 {
		if err := json.Unmarshal(body, &out); err != nil {
			f.t.Fatalf("%s: non-JSON body %q", path, body)
		}
	}
	return resp, out
}

// location follows one redirect and returns where it points.
func location(t *testing.T, resp *http.Response) *url.URL {
	t.Helper()
	if resp.StatusCode != http.StatusFound {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected 302, got %d: %s", resp.StatusCode, body)
	}
	u, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func pkce() (verifier, challenge string) {
	verifier = strings.Repeat("v", 43)
	h := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(h[:])
}

// login runs the browser half of the code flow and returns the code.
func (f *fixture) login(clientID, redirectURI, scope string, extra url.Values) string {
	f.t.Helper()
	q := url.Values{
		"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {redirectURI},
		"scope": {scope}, "connection": {"loop"}, "state": {"xyz"},
	}
	for k, v := range extra {
		q[k] = v
	}
	upstream := location(f.t, f.get("/authorize", q))
	resp, err := f.client.Get(upstream.String())
	if err != nil {
		f.t.Fatal(err)
	}
	back := location(f.t, resp)
	if got := back.Query().Get("error"); got != "" {
		f.t.Fatalf("callback failed: %s %s", got, back.Query().Get("error_description"))
	}
	if back.Query().Get("state") != "xyz" {
		f.t.Fatalf("state not echoed: %s", back)
	}
	return back.Query().Get("code")
}

func basicAuth(id, secret string) func(*http.Request) {
	return func(r *http.Request) { r.SetBasicAuth(id, secret) }
}

func expectError(t *testing.T, resp *http.Response, body map[string]any, status int, code athens.ErrorCode) {
	t.Helper()
	if resp.StatusCode != status || body["error"] != string(code) {
		t.Fatalf("expected %d %s, got %d %v", status, code, resp.StatusCode, body)
	}
}

func TestAuthorizationCodeFlow(t *testing.T) {
	f := newFixture(t, nil)
	verifier, challenge := pkce()
	code := f.login("web", "https://app.example/cb", "openid email offline_access", url.Values{
		"code_challenge": {challenge}, "code_challenge_method": {"S256"}, "nonce": {"n1"},
	})

	resp, tokens := f.postForm("/oauth/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {"https://app.example/cb"}, "code_verifier": {verifier},
	}, basicAuth("web", "s3cret"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("token: %d %v", resp.StatusCode, tokens)
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Error("token response must be no-store")
	}
	for _, k := range []string{"access_token", "id_token", "refresh_token"} {
		if tokens[k] == "" || tokens[k] == nil {
			t.Errorf("missing %s in %v", k, tokens)
		}
	}
	if tokens["scope"] != "openid email offline_access" {
		t.Errorf("scope: %v", tokens["scope"])
	}

	// A code is single-use.
	resp, body := f.postForm("/oauth/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {"https://app.example/cb"}, "code_verifier": {verifier},
	}, basicAuth("web", "s3cret"))
	expectError(t, resp, body, 400, athens.InvalidGrant)

	// Only the access token opens userinfo; upstream iss never leaks in.
	access, _ := tokens["access_token"].(string)
	req, _ := http.NewRequest(http.MethodGet, f.ts.URL+"/userinfo", nil)
	req.Header.Set("Authorization", "bearer "+access)
	resp, err := f.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var info map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&info)
	if resp.StatusCode != 200 || info["email"] != "alice@example.com" || info["sub"] != "loop:alice" || info["iss"] != nil {
		t.Fatalf("userinfo: %d %v", resp.StatusCode, info)
	}
	for name, tok := range map[string]string{"id token": tokens["id_token"].(string), "refresh token": tokens["refresh_token"].(string)} {
		req, _ := http.NewRequest(http.MethodGet, f.ts.URL+"/userinfo", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := f.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(resp.Header.Get("WWW-Authenticate"), `error="invalid_token"`) {
			t.Errorf("%s accepted as access token: %d %q", name, resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
		}
	}
}

func TestPKCE(t *testing.T) {
	f := newFixture(t, nil)
	q := url.Values{
		"response_type": {"code"}, "client_id": {"spa"}, "redirect_uri": {"https://spa.example/cb"},
		"scope": {"openid"}, "connection": {"loop"}, "state": {"s"},
	}
	// A public client must send a challenge.
	back := location(t, f.get("/authorize", q))
	if back.Query().Get("error") != "invalid_request" || back.Query().Get("state") != "s" {
		t.Fatalf("public client without PKCE accepted: %s", back)
	}

	// A deployment may relax the rule for a peer that cannot comply.
	f.srv.Policy = relaxedPolicy{}
	if back := location(t, f.get("/authorize", q)); back.Query().Get("error") != "" {
		t.Fatalf("relaxed policy still refused: %s", back)
	}
	f.srv.Policy = nil

	// With one, the verifier is checked at the token endpoint.
	verifier, challenge := pkce()
	code := f.login("spa", "https://spa.example/cb", "openid", url.Values{"code_challenge": {challenge}, "code_challenge_method": {"S256"}})
	resp, body := f.postForm("/oauth/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "client_id": {"spa"},
		"redirect_uri": {"https://spa.example/cb"}, "code_verifier": {strings.Repeat("w", 43)},
	})
	expectError(t, resp, body, 400, athens.InvalidGrant)

	code = f.login("spa", "https://spa.example/cb", "openid", url.Values{"code_challenge": {challenge}, "code_challenge_method": {"S256"}})
	resp, body = f.postForm("/oauth/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "client_id": {"spa"},
		"redirect_uri": {"https://spa.example/cb"}, "code_verifier": {verifier},
	})
	if resp.StatusCode != 200 {
		t.Fatalf("token: %d %v", resp.StatusCode, body)
	}
}

func TestAuthorizeErrors(t *testing.T) {
	f := newFixture(t, nil)
	base := func() url.Values {
		return url.Values{
			"response_type": {"code"}, "client_id": {"web"}, "redirect_uri": {"https://app.example/cb"},
			"scope": {"openid"}, "connection": {"loop"}, "state": {"s"},
		}
	}
	cases := []struct {
		name   string
		mutate func(url.Values)
		code   athens.ErrorCode
	}{
		{"unsupported response type", func(q url.Values) { q.Set("response_type", "token") }, athens.UnsupportedResponseType},
		{"unknown connection", func(q url.Values) { q.Set("connection", "nope") }, athens.InvalidRequest},
		{"bad challenge method", func(q url.Values) { q.Set("code_challenge", "x"); q.Set("code_challenge_method", "S1") }, athens.InvalidRequest},
		{"scope outside client policy", func(q url.Values) {
			q.Set("client_id", "spa")
			q.Set("redirect_uri", "https://spa.example/cb")
			q.Set("scope", "admin")
		}, athens.InvalidScope},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			q := base()
			c.mutate(q)
			back := location(t, f.get("/authorize", q))
			if got := athens.ErrorCode(back.Query().Get("error")); got != c.code {
				t.Fatalf("got %q (%s), want %s", got, back.Query().Get("error_description"), c.code)
			}
		})
	}

	t.Run("fragment response mode carries the error", func(t *testing.T) {
		q := base()
		q.Set("response_mode", "fragment")
		q.Set("connection", "nope")
		back := location(t, f.get("/authorize", q))
		frag, _ := url.ParseQuery(back.Fragment)
		if frag.Get("error") != "invalid_request" || frag.Get("state") != "s" || back.RawQuery != "" {
			t.Fatalf("fragment mode: %s", back)
		}
	})

	t.Run("bad redirect URI is not redirected", func(t *testing.T) {
		q := base()
		q.Set("redirect_uri", "https://evil.example/")
		resp := f.get("/authorize", q)
		if resp.StatusCode != 400 {
			t.Fatalf("got %d", resp.StatusCode)
		}
	})
}

func TestRefreshTokenGrant(t *testing.T) {
	f := newFixture(t, nil)
	verifier, challenge := pkce()
	code := f.login("web", "https://app.example/cb", "openid email offline_access", url.Values{"code_challenge": {challenge}, "code_challenge_method": {"S256"}})
	_, tokens := f.postForm("/oauth/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {"https://app.example/cb"}, "code_verifier": {verifier},
	}, basicAuth("web", "s3cret"))
	refresh := tokens["refresh_token"].(string)
	access := tokens["access_token"].(string)

	refreshWith := func(token, scope string) (*http.Response, map[string]any) {
		form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token}}
		if scope != "" {
			form.Set("scope", scope)
		}
		return f.postForm("/oauth/token", form, basicAuth("web", "s3cret"))
	}

	resp, body := refreshWith(access, "")
	expectError(t, resp, body, 400, athens.InvalidGrant) // an access token is not a refresh token

	resp, body = refreshWith(refresh, "openid email offline_access admin")
	expectError(t, resp, body, 400, athens.InvalidScope) // no escalation

	resp, body = refreshWith(refresh, "email")
	if resp.StatusCode != 200 || body["scope"] != "email" || body["refresh_token"] == nil {
		t.Fatalf("narrowed refresh: %d %v", resp.StatusCode, body)
	}
	// Rotating the refresh token leaves the access token issued with it alive.
	resp, body = f.postForm("/oauth/introspect", url.Values{"token": {access}}, basicAuth("web", "s3cret"))
	if resp.StatusCode != 200 || body["active"] != true {
		t.Fatalf("access token revoked by refresh rotation: %v", body)
	}

	resp, body = refreshWith(refresh, "")
	expectError(t, resp, body, 400, athens.InvalidGrant) // rotated: the old one is gone

	// A revoked refresh token is refused by the revocation record alone:
	// with a JWT refresh minter nothing can delete the token at the source.
	f.srv.RefreshTokens = jwtminter.New(jwtminter.Config{Issuer: f.ts.URL, TTL: time.Minute})
	f.srv.Validator = nil
	code = f.login("web", "https://app.example/cb", "openid offline_access", url.Values{"code_challenge": {challenge}, "code_challenge_method": {"S256"}})
	_, tokens = f.postForm("/oauth/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {"https://app.example/cb"}, "code_verifier": {verifier},
	}, basicAuth("web", "s3cret"))
	refresh = tokens["refresh_token"].(string)
	access = tokens["access_token"].(string)
	if hdr := decodeJWTHeader(t, access); hdr["kid"] != "k1" {
		t.Errorf("access token kid = %v, want k1", hdr["kid"])
	}
	if claims := decodeJWT(t, access); claims["client_id"] != "web" || claims["jti"] == decodeJWT(t, refresh)["jti"] {
		t.Errorf("access token claims %v must name the client and not share the refresh token's jti", claims)
	}
	resp, _ = f.postForm("/oauth/revoke", url.Values{"token": {refresh}}, basicAuth("web", "s3cret"))
	if resp.StatusCode != 200 {
		t.Fatalf("revoke: %d", resp.StatusCode)
	}
	resp, body = refreshWith(refresh, "")
	expectError(t, resp, body, 400, athens.InvalidGrant)

	// The store failing to answer refuses the refresh rather than allowing it.
	f.store.revokedErr = errors.New("database down")
	resp, body = refreshWith(refresh, "")
	expectError(t, resp, body, 500, athens.ServerError)
	f.store.revokedErr = nil
}

func decodeJWTHeader(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %q", token)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	var hdr map[string]any
	if err := json.Unmarshal(raw, &hdr); err != nil {
		t.Fatal(err)
	}
	return hdr
}

func TestRevocationNeverFailsOpen(t *testing.T) {
	f := newFixture(t, nil)
	_, tokens := f.postForm("/oauth/token", url.Values{"grant_type": {"client_credentials"}, "scope": {"api"}}, basicAuth("web", "s3cret"))
	access := tokens["access_token"].(string)
	f.store.revokedErr = errors.New("database down")

	resp, body := f.postForm("/oauth/introspect", url.Values{"token": {access}}, basicAuth("web", "s3cret"))
	expectError(t, resp, body, 500, athens.ServerError)
	if body["error_description"] != nil {
		t.Errorf("internal error text leaked: %v", body)
	}
	req, _ := http.NewRequest(http.MethodGet, f.ts.URL+"/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+access)
	uresp, err := f.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if uresp.StatusCode != 500 {
		t.Errorf("userinfo with a failing revocation store answered %d", uresp.StatusCode)
	}

	// A client credentials token at userinfo names its client and no user.
	f.store.revokedErr = nil
	uresp, _ = f.client.Do(req)
	var info map[string]any
	_ = json.NewDecoder(uresp.Body).Decode(&info)
	if uresp.StatusCode != 200 || info["sub"] != "web" {
		t.Errorf("client token at userinfo: %d %v", uresp.StatusCode, info)
	}
}

func TestClientPolicy(t *testing.T) {
	f := newFixture(t, nil)
	// spa may not use client_credentials (and is public anyway).
	resp, body := f.postForm("/oauth/token", url.Values{"grant_type": {"client_credentials"}, "client_id": {"spa"}})
	expectError(t, resp, body, 400, athens.UnauthorizedClient)

	// web may; the response carries no ID or refresh token.
	resp, body = f.postForm("/oauth/token", url.Values{"grant_type": {"client_credentials"}, "scope": {"openid offline_access"}}, basicAuth("web", "s3cret"))
	if resp.StatusCode != 200 || body["id_token"] != nil || body["refresh_token"] != nil {
		t.Fatalf("client credentials: %d %v", resp.StatusCode, body)
	}

	// Wrong secret, challenged with the scheme that was used.
	resp, body = f.postForm("/oauth/token", url.Values{"grant_type": {"client_credentials"}}, basicAuth("web", "nope"))
	expectError(t, resp, body, 401, athens.InvalidClient)
	if !strings.HasPrefix(resp.Header.Get("WWW-Authenticate"), "Basic") {
		t.Errorf("no Basic challenge: %q", resp.Header.Get("WWW-Authenticate"))
	}

	// A client cannot revoke another client's token.
	_, tokens := f.postForm("/oauth/token", url.Values{"grant_type": {"client_credentials"}}, basicAuth("web", "s3cret"))
	f.srv.Clients.(staticClients)["other"] = &athens.Client{ID: "other", Secret: "o", GrantTypes: []string{athens.GrantClientCredentials}}
	resp, body = f.postForm("/oauth/revoke", url.Values{"token": {tokens["access_token"].(string)}}, basicAuth("other", "o"))
	expectError(t, resp, body, 400, athens.UnauthorizedClient)
	resp, body = f.postForm("/oauth/revoke", url.Values{}, basicAuth("web", "s3cret"))
	expectError(t, resp, body, 400, athens.InvalidRequest)
}

type customPolicy struct{ audience string }

func (p customPolicy) Authorize(_ context.Context, req *athens.GrantRequest) error {
	if req.GrantType == athens.GrantTokenExchange && req.Audience != p.audience {
		return &athens.Error{Code: athens.InvalidRequest, Description: "bad audience"}
	}
	return nil
}

// relaxedPolicy is what a deployment writes to talk to a public client
// that cannot do PKCE.
type relaxedPolicy struct{}

func (relaxedPolicy) Authorize(context.Context, *athens.GrantRequest) error { return nil }

type staticSubjectValidator map[string]map[string]any

func (v staticSubjectValidator) ValidateSubjectToken(_ context.Context, token string) (map[string]any, error) {
	claims, ok := v[token]
	if !ok {
		return nil, errors.New("unknown subject token")
	}
	return claims, nil
}

func TestTokenExchange(t *testing.T) {
	f := newFixture(t, func(s *athens.Server) {
		s.ExchangeValidator = staticSubjectValidator{"foreign": {"sub": "bob", "aud": "sso", "scope": "read write"}}
		s.ExchangeClaims = []string{"build_id"}
	})
	f.srv.Clients.(staticClients)["web"].GrantTypes = append(f.srv.Clients.(staticClients)["web"].GrantTypes, athens.GrantTokenExchange)

	exchange := func(extra url.Values) (*http.Response, map[string]any) {
		form := url.Values{
			"grant_type":         {athens.GrantTokenExchange},
			"subject_token":      {"foreign"},
			"subject_token_type": {athens.TokenTypeAccessToken},
		}
		for k, v := range extra {
			form[k] = v
		}
		return f.postForm("/oauth/token", form, basicAuth("web", "s3cret"))
	}

	// Form parameters cannot override reserved claims; listed ones pass.
	resp, body := exchange(url.Values{"sub": {"admin"}, "exp": {"9999999999"}, "iss": {"evil"}, "build_id": {"42"}, "scope": {"read"}})
	if resp.StatusCode != 200 {
		t.Fatalf("exchange: %d %v", resp.StatusCode, body)
	}
	claims := decodeJWT(t, body["access_token"].(string))
	if claims["sub"] != "bob" || claims["iss"] != f.ts.URL || claims["build_id"] != "42" || claims["aud"] != "web" || claims["token_use"] != "access" {
		t.Fatalf("claims: %v", claims)
	}
	if exp, _ := claims["exp"].(float64); exp > float64(time.Now().Add(2*time.Minute).Unix()) {
		t.Fatalf("client chose its own expiry: %v", claims["exp"])
	}
	if body["issued_token_type"] != jwtminter.TokenTypeURI {
		t.Errorf("issued_token_type: %v", body["issued_token_type"])
	}

	resp, body = exchange(url.Values{"scope": {"read admin"}})
	expectError(t, resp, body, 400, athens.InvalidScope)

	resp, body = exchange(url.Values{"audience": {"other-service"}})
	expectError(t, resp, body, 400, athens.InvalidRequest) // DefaultPolicy: own ID only

	resp, body = exchange(url.Values{"subject_token": {"bogus"}})
	expectError(t, resp, body, 400, athens.InvalidGrant)

	// DefaultPolicy accepts only access tokens as subjects; a policy may relax it.
	resp, body = exchange(url.Values{"subject_token_type": {athens.TokenTypeIDToken}})
	expectError(t, resp, body, 400, athens.InvalidRequest)
	resp, body = exchange(url.Values{"subject_token_type": {""}})
	expectError(t, resp, body, 400, athens.InvalidRequest)

	// An application policy may allow another audience.
	f.srv.Policy = customPolicy{audience: "other-service"}
	resp, body = exchange(url.Values{"audience": {"other-service"}})
	if resp.StatusCode != 200 || decodeJWT(t, body["access_token"].(string))["aud"] != "other-service" {
		t.Fatalf("custom audience: %d %v", resp.StatusCode, body)
	}
}

func decodeJWT(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %q", token)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

func TestDeviceFlow(t *testing.T) {
	f := newFixture(t, nil)
	resp, body := f.postForm("/oauth/device", url.Values{"client_id": {"spa"}, "scope": {"openid email"}})
	if resp.StatusCode != 200 || body["verification_uri"] != "https://app.example/verify" {
		t.Fatalf("device authorize: %d %v", resp.StatusCode, body)
	}
	deviceCode := body["device_code"].(string)
	userCode := body["user_code"].(string)

	poll := func() (*http.Response, map[string]any) {
		return f.postForm("/oauth/token", url.Values{"grant_type": {athens.GrantDeviceCode}, "device_code": {deviceCode}, "client_id": {"spa"}})
	}
	resp, body = poll()
	expectError(t, resp, body, 400, athens.AuthorizationPending)
	resp, body = poll()
	expectError(t, resp, body, 400, athens.SlowDown) // polled again within the interval

	user, _ := f.store.GetOrCreateUser(context.Background(), "loop", "alice", map[string]any{"email": "alice@example.com"})
	if err := f.store.ApproveDeviceAuth(context.Background(), userCode, user.Subject); err != nil {
		t.Fatal(err)
	}
	f.store.devices[deviceCode].LastPolledAt = time.Time{} // pretend the interval elapsed

	resp, body = poll()
	if resp.StatusCode != 200 || body["id_token"] == nil {
		t.Fatalf("device token: %d %v", resp.StatusCode, body)
	}
	resp, body = poll()
	expectError(t, resp, body, 400, athens.InvalidGrant) // consumed
}

func TestDiscoveryAndJWKS(t *testing.T) {
	f := newFixture(t, nil)
	resp := f.get("/.well-known/openid-configuration", nil)
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("discovery content type %q", ct)
	}
	var cfg map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&cfg)
	if cfg["issuer"] != f.ts.URL || cfg["device_authorization_endpoint"] != f.ts.URL+"/oauth/device" || cfg["registration_endpoint"] != nil {
		t.Errorf("discovery: %v", cfg)
	}
	if cfg["code_challenge_methods_supported"] == nil || cfg["revocation_endpoint"] != f.ts.URL+"/oauth/revoke" || cfg["introspection_endpoint"] != f.ts.URL+"/oauth/introspect" {
		t.Errorf("discovery lacks PKCE or endpoint advertisement: %v", cfg)
	}

	req, _ := http.NewRequest(http.MethodGet, f.ts.URL+"/oauth/jwks", nil)
	req.Header.Set("Accept", "application/jwk-set+json")
	resp, err := f.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/jwk-set+json" || resp.Header.Get("Vary") != "Accept" {
		t.Errorf("jwks: %d %s", resp.StatusCode, resp.Header)
	}
	var set athens.JWKSet
	_ = json.NewDecoder(resp.Body).Decode(&set)
	if len(set.Keys) != 1 || set.Keys[0].KID != "k1" || set.Keys[0].CRV != "P-256" {
		t.Errorf("jwks: %+v", set)
	}

	req.Header.Set("Accept", "text/plain")
	resp, _ = f.client.Do(req)
	if resp.StatusCode != http.StatusNotAcceptable {
		t.Errorf("expected 406, got %d", resp.StatusCode)
	}
}

func TestUnregisteredTokenIsNeverIssued(t *testing.T) {
	f := newFixture(t, nil)
	f.store.registerErr = errors.New("database down")
	resp, body := f.postForm("/oauth/token", url.Values{"grant_type": {"client_credentials"}}, basicAuth("web", "s3cret"))
	expectError(t, resp, body, 500, athens.ServerError)
	if body["access_token"] != nil {
		t.Fatal("token issued without a record")
	}
}

func ExampleServer() {
	// A Server is a plain struct: fill in the fields and serve it.
	var store athens.Store // your implementation
	var keys athens.KeyManager
	jwt := jwtminter.New(jwtminter.Config{Issuer: "https://sso.example"})
	srv := &athens.Server{
		Clients:      staticClients{},
		AccessTokens: jwt,
		IDTokens:     jwt,
		Keys:         keys,
		Store:        store,
		OpenIDConfig: athens.OpenIDConfiguration{Issuer: "https://sso.example"},
	}
	fmt.Println(srv.Handler() != nil)
	// Output: true
}

// A format the server no longer mints must stay accepted while its tokens
// are in flight: validation is independent of minting.
func TestValidatorIndependentOfMinters(t *testing.T) {
	store := newMemStore()
	legacy := opaque.New(opaque.Config{Store: store, TTL: time.Minute})
	f := newFixture(t, func(s *athens.Server) {
		s.Store = store
		s.AccessTokens = legacy
	})
	_, tokens := f.postForm("/oauth/token", url.Values{"grant_type": {"client_credentials"}}, basicAuth("web", "s3cret"))
	legacyToken := tokens["access_token"].(string)

	// Switch minting to JWTs; keep validating both.
	jwt := jwtminter.New(jwtminter.Config{Issuer: f.ts.URL, TTL: time.Minute})
	f.srv.AccessTokens = jwt
	f.srv.Validator = athens.MultiValidator{jwt, legacy}
	_, tokens = f.postForm("/oauth/token", url.Values{"grant_type": {"client_credentials"}}, basicAuth("web", "s3cret"))
	newToken := tokens["access_token"].(string)

	for name, tok := range map[string]string{"legacy": legacyToken, "new": newToken} {
		resp, body := f.postForm("/oauth/introspect", url.Values{"token": {tok}}, basicAuth("web", "s3cret"))
		if resp.StatusCode != 200 || body["active"] != true {
			t.Errorf("%s token inactive: %d %v", name, resp.StatusCode, body)
		}
	}

	// Revocation reaches the legacy format's store through the chain.
	resp, _ := f.postForm("/oauth/revoke", url.Values{"token": {legacyToken}}, basicAuth("web", "s3cret"))
	if resp.StatusCode != 200 {
		t.Fatalf("revoke: %d", resp.StatusCode)
	}
	if _, err := store.GetToken(context.Background(), legacyToken); err == nil {
		t.Error("legacy token still in the opaque store after revocation")
	}
}

// RoutingMinter holds maps and is not comparable; using it as the access
// minter must not panic when the server builds its validator chain.
func TestRoutingMinterAsAccessTokens(t *testing.T) {
	var jwt *jwtminter.Minter
	f := newFixture(t, func(s *athens.Server) {
		s.AccessTokens = athens.RoutingMinter{URIs: map[string]athens.TokenMinter{}}
	})
	jwt = jwtminter.New(jwtminter.Config{Issuer: f.ts.URL, TTL: time.Minute})
	f.srv.AccessTokens = athens.RoutingMinter{
		URIs:    map[string]athens.TokenMinter{"urn:example:jwt": jwt},
		Default: jwt,
	}
	f.srv.IDTokens = jwt
	_, tokens := f.postForm("/oauth/token", url.Values{"grant_type": {"client_credentials"}}, basicAuth("web", "s3cret"))
	access, _ := tokens["access_token"].(string)
	if access == "" {
		t.Fatalf("no token: %v", tokens)
	}
	resp, body := f.postForm("/oauth/introspect", url.Values{"token": {access}}, basicAuth("web", "s3cret"))
	if resp.StatusCode != 200 || body["active"] != true {
		t.Fatalf("introspect through RoutingMinter: %d %v", resp.StatusCode, body)
	}
}

type formatOnlyGuard struct{ calls int }

func (g *formatOnlyGuard) CanExchange(context.Context, string, []string, []string) error {
	g.calls++
	return nil
}

// A guard adds format checks; it never replaces the scope-subset rule.
func TestExchangeGuardDoesNotReplaceScopeCheck(t *testing.T) {
	guard := &formatOnlyGuard{}
	f := newFixture(t, func(s *athens.Server) {
		s.ExchangeValidator = staticSubjectValidator{"foreign": {"sub": "bob", "aud": "sso", "scope": "read"}}
		s.ExchangeGuard = guard
	})
	f.srv.Clients.(staticClients)["web"].GrantTypes = append(f.srv.Clients.(staticClients)["web"].GrantTypes, athens.GrantTokenExchange)
	resp, body := f.postForm("/oauth/token", url.Values{
		"grant_type": {athens.GrantTokenExchange}, "subject_token": {"foreign"}, "subject_token_type": {athens.TokenTypeAccessToken}, "scope": {"read admin"},
	}, basicAuth("web", "s3cret"))
	expectError(t, resp, body, 400, athens.InvalidScope)
	resp, body = f.postForm("/oauth/token", url.Values{
		"grant_type": {athens.GrantTokenExchange}, "subject_token": {"foreign"}, "subject_token_type": {athens.TokenTypeAccessToken}, "scope": {"read"},
	}, basicAuth("web", "s3cret"))
	if resp.StatusCode != 200 || guard.calls != 1 {
		t.Fatalf("exchange with guard: %d %v, guard called %d times", resp.StatusCode, body, guard.calls)
	}
}

// Narrowing the scope on refresh narrows the access token only; the new
// refresh token keeps the original grant so the client is never stranded.
func TestRefreshNarrowingKeepsRefreshToken(t *testing.T) {
	f := newFixture(t, nil)
	verifier, challenge := pkce()
	code := f.login("web", "https://app.example/cb", "openid email offline_access", url.Values{"code_challenge": {challenge}, "code_challenge_method": {"S256"}})
	_, tokens := f.postForm("/oauth/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {"https://app.example/cb"}, "code_verifier": {verifier},
	}, basicAuth("web", "s3cret"))
	refresh := tokens["refresh_token"].(string)

	resp, body := f.postForm("/oauth/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "scope": {"email"}}, basicAuth("web", "s3cret"))
	if resp.StatusCode != 200 || body["scope"] != "email" {
		t.Fatalf("narrowed refresh: %d %v", resp.StatusCode, body)
	}
	next, _ := body["refresh_token"].(string)
	if next == "" {
		t.Fatal("narrowing dropped the refresh token")
	}
	resp, body = f.postForm("/oauth/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {next}}, basicAuth("web", "s3cret"))
	if resp.StatusCode != 200 || body["scope"] != "openid email offline_access" || body["id_token"] == nil {
		t.Fatalf("original grant lost after narrowing: %d %v", resp.StatusCode, body)
	}
}

type failingRevoker struct{ err error }

func (failingRevoker) Validate(context.Context, map[string]crypto.PublicKey, string) (map[string]any, error) {
	return nil, errors.New("not mine")
}
func (r failingRevoker) Revoke(context.Context, string) error { return r.err }

func TestMultiValidatorRevoke(t *testing.T) {
	ctx := context.Background()
	store := newMemStore()
	op := opaque.New(opaque.Config{Store: store, TTL: time.Minute})
	token, _, err := op.Mint(ctx, "k1", nil, "", map[string]any{"sub": "x"})
	if err != nil {
		t.Fatal(err)
	}

	// The member that knows the token revokes it; members that do not are
	// skipped, and a failure elsewhere is not hidden by "unknown".
	chain := athens.MultiValidator{failingRevoker{err: fmt.Errorf("wrapped: %w", athens.UnknownToken(nil))}, op}
	if err := chain.Revoke(ctx, token); err != nil {
		t.Fatalf("revoke through chain: %v", err)
	}
	if err := chain.Revoke(ctx, token); !athens.IsUnknownToken(err) {
		t.Fatalf("second revoke should report unknown, got %v", err)
	}
	broken := athens.MultiValidator{failingRevoker{err: errors.New("database down")}, op}
	if err := broken.Revoke(ctx, "whatever"); err == nil || athens.IsUnknownToken(err) {
		t.Fatalf("store failure reported as unknown: %v", err)
	}
}

// With several published keys, a JWT is verified with the key its kid
// names, and one minted under a kid the server no longer publishes fails.
func TestValidatorSelectsKeyByKID(t *testing.T) {
	ctx := context.Background()
	k1, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	k2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	m := jwtminter.New(jwtminter.Config{Issuer: "iss", TTL: time.Minute})
	token, _, err := m.Mint(ctx, "two", k2, "", map[string]any{"sub": "x"})
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]crypto.PublicKey{"one": k1.Public(), "two": k2.Public()}
	if _, err := m.Validate(ctx, keys, token); err != nil {
		t.Fatalf("kid selection: %v", err)
	}
	if _, err := m.Validate(ctx, map[string]crypto.PublicKey{"one": k1.Public()}, token); err == nil {
		t.Fatal("verified with a key the kid does not name")
	}
	// A token without kid is tried against every key.
	bare, _, _ := m.Mint(ctx, "", k1, "", map[string]any{"sub": "x"})
	if _, err := m.Validate(ctx, keys, bare); err != nil {
		t.Fatalf("no-kid fallback: %v", err)
	}
}

type refusingValidator struct{}

func (refusingValidator) Validate(context.Context, map[string]crypto.PublicKey, string) (map[string]any, error) {
	return nil, errors.New("signature does not verify")
}

func TestMultiValidatorUnknownVersusRefused(t *testing.T) {
	ctx := context.Background()
	store := newMemStore()
	op := opaque.New(opaque.Config{Store: store, TTL: time.Minute})
	jwt := jwtminter.New(jwtminter.Config{Issuer: "iss", TTL: time.Minute})

	// Neither member issued it: unknown.
	chain := athens.MultiValidator{jwt, op}
	_, err := chain.Validate(ctx, nil, "not-a-token")
	if !athens.IsUnknownToken(err) {
		t.Fatalf("want unknown, got %v", err)
	}
	// One member recognised the format and refused it: not unknown.
	chain = athens.MultiValidator{refusingValidator{}, op}
	_, err = chain.Validate(ctx, nil, "not-a-token")
	if err == nil || athens.IsUnknownToken(err) {
		t.Fatalf("a refusal must not read as unknown: %v", err)
	}
}

type fixedTTLMinter struct{ ttl time.Duration }

func (m fixedTTLMinter) Mint(context.Context, string, crypto.Signer, string, map[string]any) (string, time.Duration, error) {
	return "tok", m.ttl, nil
}

// NoExpiry is the one way for a minter to say "never"; the response then
// has no expires_in at all. Any other lifetime is reported in whole
// seconds, rounded up.
func TestMinterLifetime(t *testing.T) {
	f := newFixture(t, nil)
	form := url.Values{"grant_type": {"client_credentials"}}

	issue := func(ttl time.Duration) map[string]any {
		t.Helper()
		f.srv.AccessTokens = fixedTTLMinter{ttl: ttl}
		resp, body := f.postForm("/oauth/token", form, basicAuth("web", "s3cret"))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("token request with ttl %v: %d %v", ttl, resp.StatusCode, body)
		}
		return body
	}

	body := issue(athens.NoExpiry)
	if _, ok := body["expires_in"]; ok {
		t.Errorf("never-expiring token has expires_in: %v", body)
	}

	body = issue(500 * time.Millisecond)
	if body["expires_in"] != float64(1) {
		t.Errorf("half a second should be reported as one second, got %v", body["expires_in"])
	}

	body = issue(90 * time.Second)
	if body["expires_in"] != float64(90) {
		t.Errorf("expires_in = %v, want 90", body["expires_in"])
	}
}
