// Copyright Franklin "Snaipe" Mathieu.
//
// Use of this source code is governed by the MIT license that can be
// found in the LICENSE file.

package athens_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"snai.pe/athens"
)

// registrar is staticClients with open registration behind an initial
// access token.
type registrar struct {
	staticClients
	initialToken string
}

func (r registrar) RegisterClient(_ context.Context, req *athens.RegistrationRequest) (*athens.Client, error) {
	meta := req.Metadata
	if r.initialToken != "" && req.InitialAccessToken != r.initialToken {
		return nil, &athens.Error{Status: http.StatusUnauthorized, Code: athens.InvalidToken, Description: "initial access token required"}
	}
	c := &athens.Client{ID: "c" + meta.ClientName, Secret: "s", RegistrationToken: "reg-" + meta.ClientName, RedirectURIs: meta.RedirectURIs, TokenEndpointAuth: meta.TokenEndpointAuthMethod}
	r.staticClients[c.ID] = c
	return c, nil
}

func (r registrar) UpdateClient(_ context.Context, id string, meta *athens.ClientMetadata) (*athens.Client, error) {
	c, ok := r.staticClients[id]
	if !ok {
		return nil, errors.New("unknown client")
	}
	c.RedirectURIs = meta.RedirectURIs
	return c, nil
}

func (r registrar) DeleteClient(_ context.Context, id string) error {
	delete(r.staticClients, id)
	return nil
}

func TestDynamicRegistration(t *testing.T) {
	reg := registrar{staticClients: staticClients{}, initialToken: "letmein"}
	f := newFixture(t, func(s *athens.Server) { s.Clients = reg })

	do := func(method, path, bearer string, body any) (*http.Response, map[string]any) {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req, _ := http.NewRequest(method, f.ts.URL+path, &buf)
		req.Header.Set("Content-Type", "application/json")
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		resp, err := f.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp, out
	}

	// The registrar decides who may register.
	resp, body := do(http.MethodPost, "/oauth/register", "", map[string]any{"redirect_uris": []string{"https://a.example/cb"}, "client_name": "one"})
	expectError(t, resp, body, 401, athens.InvalidToken)

	// Redirect URIs are validated by the framework.
	for _, bad := range []string{"/relative", "https://a.example/cb#frag", "not a url"} {
		resp, body = do(http.MethodPost, "/oauth/register", "letmein", map[string]any{"redirect_uris": []string{bad}, "client_name": "one"})
		expectError(t, resp, body, 400, athens.InvalidRedirectURI)
	}
	resp, body = do(http.MethodPost, "/oauth/register", "letmein", map[string]any{"redirect_uris": []string{}})
	expectError(t, resp, body, 400, athens.InvalidRedirectURI)

	resp, body = do(http.MethodPost, "/oauth/register", "letmein", map[string]any{"redirect_uris": []string{"https://a.example/cb", "myapp://cb"}, "client_name": "one"})
	if resp.StatusCode != http.StatusCreated || body["client_id"] != "cone" || body["registration_access_token"] != "reg-one" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("register: %d %v", resp.StatusCode, body)
	}
	if !strings.HasSuffix(body["registration_client_uri"].(string), "/oauth/register/cone") {
		t.Errorf("registration_client_uri: %v", body["registration_client_uri"])
	}

	// Management needs the registration access token, compared exactly.
	resp, body = do(http.MethodGet, "/oauth/register/cone", "reg-on", nil)
	expectError(t, resp, body, 401, athens.InvalidClient)
	resp, body = do(http.MethodGet, "/oauth/register/cone", "reg-one", nil)
	if resp.StatusCode != 200 || body["client_id"] != "cone" {
		t.Fatalf("read: %d %v", resp.StatusCode, body)
	}
	resp, body = do(http.MethodPut, "/oauth/register/cone", "reg-one", map[string]any{"client_id": "other", "redirect_uris": []string{"https://b.example/cb"}})
	expectError(t, resp, body, 400, athens.InvalidRequest)
	resp, body = do(http.MethodPut, "/oauth/register/cone", "reg-one", map[string]any{"client_id": "cone", "redirect_uris": []string{"https://b.example/cb"}})
	if resp.StatusCode != 200 || body["redirect_uris"].([]any)[0] != "https://b.example/cb" {
		t.Fatalf("update: %d %v", resp.StatusCode, body)
	}
	resp, _ = do(http.MethodDelete, "/oauth/register/cone", "reg-one", nil)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("delete: %d", resp.StatusCode)
	}
	if _, err := reg.GetClient(context.Background(), "cone"); err == nil {
		t.Error("client still registered after delete")
	}

	// Oversized bodies are refused before the registrar sees them.
	huge := map[string]any{"redirect_uris": []string{"https://a.example/cb"}, "client_name": strings.Repeat("x", 70<<10)}
	resp, body = do(http.MethodPost, "/oauth/register", "letmein", huge)
	expectError(t, resp, body, 400, athens.InvalidRequest)
}
