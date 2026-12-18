// Copyright Franklin "Snaipe" Mathieu.
//
// Use of this source code is governed by the MIT license that can be
// found in the LICENSE file.

package main

import (
	"crypto/rand"
	"embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"

	"snai.pe/athens"
)

//go:embed templates/*.html
var templateFS embed.FS

// page renders one of the templates inside the shared layout.
func page(name string) *template.Template {
	return template.Must(template.ParseFS(templateFS, "templates/layout.html", "templates/"+name))
}

var (
	indexPage    = page("index.html")
	errorPage    = page("error.html")
	tokensPage   = page("tokens.html")
	devicePage   = page("device.html")
	verifyPage   = page("verify.html")
	approvedPage = page("approved.html")
	waitingPage  = page("waiting.html")
	resultPage   = page("result.html")
)

func render(resp http.ResponseWriter, t *template.Template, data any) {
	resp.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := t.Execute(resp, data); err != nil {
		log.Printf("rendering page: %v", err)
	}
}

// postForm posts to an Athens endpoint and decodes the JSON reply. On
// failure, the reply is an OAuth error object.
func postForm(endpoint string, form url.Values) (map[string]any, error) {
	resp, err := http.PostForm(endpoint, form)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var result map[string]any
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&result); err != nil {
		return nil, fmt.Errorf("decoding response from %s: %w", endpoint, err)
	}
	return result, nil
}

const stateCookie = "athens_example_state"

func randomState() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func pretty(v any) string {
	b, _ := json.MarshalIndent(v, "", "  ") // a map[string]any always marshals
	return string(b)
}

// startTestClient runs the browser-facing demo: login buttons, the token
// display, the device flow pages and the token exchange link.
func startTestClient(addr, issuer string, connectors []string, store *MemoryStore) {
	const (
		clientID     = "example"
		clientSecret = "example-secret"
		callbackURL  = clientURL + "/callback"
	)

	mux := http.NewServeMux()

	mux.HandleFunc("GET /{$}", func(resp http.ResponseWriter, req *http.Request) {
		// state ties the callback to this browser (RFC 6749 §10.12). We
		// keep a random value in a cookie, and check it when the code
		// arrives.
		state, err := randomState()
		if err != nil {
			http.Error(resp, err.Error(), http.StatusInternalServerError)
			return
		}
		http.SetCookie(resp, &http.Cookie{Name: stateCookie, Value: state, Path: "/callback", HttpOnly: true, SameSite: http.SameSiteLaxMode})

		type login struct{ Name, URL string }
		var logins []login
		for _, name := range connectors {
			params := url.Values{
				"response_type": {"code"},
				"client_id":     {clientID},
				"redirect_uri":  {callbackURL},
				"scope":         {"openid profile email offline_access"},
				"connection":    {name},
				"state":         {state},
			}
			logins = append(logins, login{Name: name, URL: issuer + "/authorize?" + params.Encode()})
		}
		render(resp, indexPage, map[string]any{"Title": "Athens SSO Example", "Logins": logins})
	})

	mux.HandleFunc("GET /callback", func(resp http.ResponseWriter, req *http.Request) {
		q := req.URL.Query()
		if c, err := req.Cookie(stateCookie); err != nil || c.Value == "" || c.Value != q.Get("state") {
			render(resp, errorPage, map[string]any{"Title": "Error", "Code": "state mismatch", "Description": "the callback does not belong to this login attempt", "Retry": "/"})
			return
		}
		if code := q.Get("error"); code != "" {
			render(resp, errorPage, map[string]any{"Title": "Error", "Code": code, "Description": q.Get("error_description"), "Retry": "/"})
			return
		}
		tokens, err := postForm(issuer+"/oauth/token", url.Values{
			"grant_type":    {athens.GrantAuthorizationCode},
			"code":          {q.Get("code")},
			"redirect_uri":  {callbackURL},
			"client_id":     {clientID},
			"client_secret": {clientSecret},
		})
		if err != nil {
			http.Error(resp, err.Error(), http.StatusBadGateway)
			return
		}
		accessToken, _ := tokens["access_token"].(string)
		render(resp, tokensPage, map[string]any{
			"Title":       "Authenticated",
			"State":       q.Get("state"),
			"Tokens":      pretty(tokens),
			"AccessToken": accessToken,
		})
	})

	mux.HandleFunc("GET /device", func(resp http.ResponseWriter, req *http.Request) {
		// Initiate device flow
		device, err := postForm(issuer+"/oauth/device", url.Values{
			"client_id":     {clientID},
			"client_secret": {clientSecret},
			"scope":         {"openid email"},
		})
		if err != nil {
			http.Error(resp, err.Error(), http.StatusBadGateway)
			return
		}
		userCode, _ := device["user_code"].(string)
		deviceCode, _ := device["device_code"].(string)
		if userCode == "" || deviceCode == "" {
			render(resp, errorPage, map[string]any{"Title": "Error", "Code": device["error"], "Description": device["error_description"], "Retry": "/"})
			return
		}
		render(resp, devicePage, map[string]any{
			"Title":     "Device Flow",
			"UserCode":  userCode,
			"VerifyURL": "/verify?" + url.Values{"user_code": {userCode}}.Encode(),
			"PollURL":   "/device/poll?" + url.Values{"device_code": {deviceCode}}.Encode(),
		})
	})

	mux.HandleFunc("GET /verify", func(resp http.ResponseWriter, req *http.Request) {
		render(resp, verifyPage, map[string]any{"Title": "Verify Device", "UserCode": req.URL.Query().Get("user_code")})
	})

	mux.HandleFunc("POST /verify", func(resp http.ResponseWriter, req *http.Request) {
		if err := req.ParseForm(); err != nil {
			http.Error(resp, err.Error(), http.StatusBadRequest)
			return
		}
		userCode := req.Form.Get("user_code")
		// In real life, the verification page sits behind the SSO login.
		// The demo just approves as a fixed user.
		user, err := store.GetOrCreateUser(req.Context(), "device", "device-user", map[string]any{"name": "Device User"})
		if err == nil {
			err = store.ApproveDeviceAuth(req.Context(), userCode, user.Subject)
		}
		if err != nil {
			render(resp, errorPage, map[string]any{"Title": "Error", "Code": "approval failed", "Description": err.Error(), "Retry": "/verify"})
			return
		}
		render(resp, approvedPage, map[string]any{"Title": "Approved"})
	})

	mux.HandleFunc("GET /device/poll", func(resp http.ResponseWriter, req *http.Request) {
		deviceCode := req.URL.Query().Get("device_code")
		result, err := postForm(issuer+"/oauth/token", url.Values{
			"grant_type":    {athens.GrantDeviceCode},
			"device_code":   {deviceCode},
			"client_id":     {clientID},
			"client_secret": {clientSecret},
		})
		if err != nil {
			http.Error(resp, err.Error(), http.StatusBadGateway)
			return
		}
		if status, ok := result["error"]; ok {
			render(resp, waitingPage, map[string]any{
				"Title":   "Waiting...",
				"Status":  status,
				"PollURL": "/device/poll?" + url.Values{"device_code": {deviceCode}}.Encode(),
			})
			return
		}
		render(resp, resultPage, map[string]any{"Title": "Device Authenticated!", "Tokens": pretty(result)})
	})

	// This is a POST so that the token travels in the body rather than in
	// a URL that ends up in logs and browser history.
	mux.HandleFunc("POST /exchange", func(resp http.ResponseWriter, req *http.Request) {
		if err := req.ParseForm(); err != nil {
			http.Error(resp, err.Error(), http.StatusBadRequest)
			return
		}
		accessToken := req.Form.Get("access_token")
		if accessToken == "" {
			http.Error(resp, "missing access_token", http.StatusBadRequest)
			return
		}
		// Exchange the SSO token at the service (RFC 8693).
		tokenURL := serviceURL + "/oauth/token"
		result, err := postForm(tokenURL, url.Values{
			"grant_type":         {athens.GrantTokenExchange},
			"subject_token":      {accessToken},
			"subject_token_type": {athens.TokenTypeAccessToken},
			"scope":              {"openid profile email"},
			"client_id":          {"service-client"},
			"client_secret":      {"service-secret"},
		})
		if err != nil {
			http.Error(resp, err.Error(), http.StatusBadGateway)
			return
		}
		render(resp, resultPage, map[string]any{
			"Title":  "Token Exchange (Federation)",
			"Note":   "Exchanged SSO token at " + tokenURL,
			"Tokens": pretty(result),
		})
	})

	l, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("test client on %s", addr)
	httpServer := &http.Server{Handler: mux, ReadHeaderTimeout: athens.DefaultReadHeaderTimeout}
	log.Fatal(httpServer.Serve(l))
}
