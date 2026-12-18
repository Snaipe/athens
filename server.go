// Copyright Franklin "Snaipe" Mathieu.
//
// Use of this source code is governed by the MIT license that can be
// found in the LICENSE file.

package athens

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"time"

	"snai.pe/go-htutil"
)

// Lifetimes of the short-lived state of the authorization flow. The
// pending session has to survive a round trip through the upstream
// provider, which may involve a human. The code is redeemed by software
// right after the callback, and RFC 6749 §4.1.2 recommends at most 10
// minutes for it.
const (
	pendingAuthLifetime = 10 * time.Minute
	authCodeLifetime    = 5 * time.Minute
)

// DefaultReadHeaderTimeout is what Serve sets on Server.HTTPServer if the
// caller left it zero. This is because a zero value means no limit, and
// one slow client per connection could then hold it open forever.
const DefaultReadHeaderTimeout = 10 * time.Second

// Server is an OAuth 2.0 and OpenID Connect authorization server. Fill in
// its fields and call Handler or Serve. The fields marked optional may be
// left empty; the others are required.
//
// The handler serves its endpoints at absolute paths (/authorize,
// /oauth/token, ...) relative to the mux it is mounted on.
// OpenIDConfig.Issuer must be the public URL at which those paths are
// reachable. If Issuer has a path, mount the handler behind
// http.StripPrefix.
type Server struct {
	// HTTPServer is the server that Serve runs. Set its timeouts; Serve
	// only fills in ReadHeaderTimeout (with DefaultReadHeaderTimeout) if
	// it is zero.
	HTTPServer http.Server
	// OpenIDConfig is the discovery document. Issuer is required; we derive
	// the endpoint URLs left empty from it.
	OpenIDConfig OpenIDConfiguration
	// Logger gets one line per request, and the cause of every server
	// error. Optional; defaults to slog.Default.
	Logger *slog.Logger

	// Connectors are the upstream identity providers users log in with.
	Connectors []ConnectorConfig
	// Clients looks up registered clients. If it also implements
	// ClientRegistrar, we serve the RFC 7591/7592 registration endpoints.
	Clients ClientStore
	// Policy decides what each client may do. Optional; defaults to
	// DefaultPolicy.
	Policy Policy

	// AccessTokens mints access tokens. Use RoutingMinter to issue
	// different formats to different audiences.
	AccessTokens TokenMinter
	// IDTokens mints ID tokens when the "openid" scope is granted. It must
	// produce JWTs. Optional; nil disables ID tokens.
	IDTokens TokenMinter
	// RefreshTokens mints refresh tokens when the "offline_access" scope
	// is granted. Optional; nil disables refresh tokens.
	RefreshTokens TokenMinter
	// Validator validates our own tokens, whatever their role or format,
	// for the refresh grant, userinfo, introspection and revocation. One
	// validator serves all roles, because the role is read from the
	// token_use claim. Optional; defaults to the minters above that
	// implement TokenValidator, tried in order.
	//
	// Set this when you need to accept more formats than you mint, e.g.
	// when tokens of a format you stopped minting are still in flight.
	// MultiValidator chains validators. If the validator implements
	// TokenRevoker, revocation at the source goes through it.
	Validator TokenValidator

	// ExchangeValidator validates the subject tokens of the token exchange
	// grant (RFC 8693). Optional; nil disables the grant.
	ExchangeValidator SubjectTokenValidator
	// ExchangeGuard adds token-format checks to the exchange. Optional.
	ExchangeGuard ExchangeGuard
	// ExchangeClaims names the form parameters of a token exchange request
	// that we copy into the issued token's claims, for minters that route
	// on them or embed them. Reserved claim names are never copied.
	ExchangeClaims []string

	// UserInfo overrides the userinfo endpoint. Optional; by default we
	// serve the user's stored claims, filtered by scope.
	UserInfo UserInfoProvider
	// Keys supplies the signing keys and the JWKS.
	Keys KeyManager
	// Store persists codes, sessions, token status and users.
	Store Store
	// DeviceVerificationURI is the application's page where a user enters
	// a device user code (RFC 8628 §3.2). Optional; the device flow is
	// only served if it is set and Store implements DeviceCodeStore.
	DeviceVerificationURI string
}

func (s *Server) logger() *slog.Logger {
	if s.Logger != nil {
		return s.Logger
	}
	return slog.Default()
}

func (s *Server) policy() Policy {
	if s.Policy != nil {
		return s.Policy
	}
	return DefaultPolicy{}
}

func (s *Server) deviceStore() (DeviceCodeStore, bool) {
	dcs, ok := s.Store.(DeviceCodeStore)
	return dcs, ok && s.DeviceVerificationURI != ""
}

// callbackURL is where upstream providers redirect to. We derive it from
// the issuer rather than from the Host header, because a proxy rewrites
// that header and a client controls it.
func (s *Server) callbackURL() string {
	return s.OpenIDConfig.Issuer + "/callback"
}

func generateToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generating random token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func generateUserCode() (string, error) {
	// Consonants only, so no code spells a word (RFC 8628 §6.1).
	const charset = "BCDFGHJKLMNPQRSTVWXZ"
	code := make([]byte, 8)
	for i := range code {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(charset))))
		if err != nil {
			return "", fmt.Errorf("generating user code: %w", err)
		}
		code[i] = charset[n.Int64()]
	}
	return string(code[:4]) + "-" + string(code[4:]), nil
}

type handlerFunc func(http.ResponseWriter, *http.Request) error

type ctypeKey struct{}

// contentType returns the media type negotiated for the response, or
// JSON if there was no negotiation.
func contentType(req *http.Request) string {
	if t, ok := req.Context().Value(ctypeKey{}).(string); ok && t != "" {
		return t
	}
	return "application/json"
}

func writeJSON(resp http.ResponseWriter, req *http.Request, status int, v any) error {
	resp.Header().Set("Content-Type", contentType(req))
	resp.WriteHeader(status)
	return json.NewEncoder(resp).Encode(v)
}

// writeSensitiveJSON is writeJSON for responses carrying tokens or user
// data. No cache may keep those (RFC 6749 §5.1, RFC 6750 §5.3).
func writeSensitiveJSON(resp http.ResponseWriter, req *http.Request, status int, v any) error {
	resp.Header().Set("Cache-Control", "no-store")
	resp.Header().Set("Pragma", "no-cache")
	return writeJSON(resp, req, status, v)
}

type statusSniffer struct {
	http.ResponseWriter
	Status int
}

func (s *statusSniffer) WriteHeader(code int) {
	s.Status = code
	s.ResponseWriter.WriteHeader(code)
}

// handleErr turns a handler's error into the response. Clients get the
// OAuth error body or a redirect; the cause of a server error only goes
// to the log.
func (s *Server) handleErr(resp http.ResponseWriter, req *http.Request, err error) {
	var oerr *Error
	var rerr *redirectError
	switch {
	case err == nil:
		return
	case errors.As(err, &rerr):
		resp.Header().Set("Location", rerr.location())
		resp.Header().Set("Cache-Control", "no-store")
		resp.WriteHeader(http.StatusFound)
	case errors.As(err, &oerr):
		status := oerr.status()
		if status == http.StatusUnauthorized {
			switch {
			case oerr.Code != InvalidClient:
				resp.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer error=%q`, oerr.Code))
			case req.Header.Get("Authorization") != "":
				// RFC 6749 §5.2: a client that authenticated through the
				// Authorization header is told which scheme to use.
				resp.Header().Set("WWW-Authenticate", `Basic realm="oauth"`)
			}
		}
		body := *oerr
		if status >= 500 {
			// Never echo a store's or connector's error text to the client.
			body.Description = ""
		}
		_ = writeSensitiveJSON(resp, req, status, &body) // response committed; nothing left to do with a write error
	default:
		_ = writeSensitiveJSON(resp, req, http.StatusInternalServerError, &Error{Code: ServerError})
	}
}

func (s *Server) logRequest(req *http.Request, status int, duration time.Duration, err error) {
	level := slog.LevelInfo
	attrs := []any{
		"method", req.Method,
		"endpoint", req.URL.EscapedPath(),
		"status", status,
		"duration", duration,
	}
	if err != nil {
		attrs = append(attrs, "error", err)
		if status >= 500 {
			level = slog.LevelError
		}
	}
	s.logger().Log(req.Context(), level, "request", attrs...)
}

// wrap turns a handlerFunc into an http.HandlerFunc that logs the request
// once and maps errors to responses. offers are the media types the
// endpoint can produce. Endpoints that only redirect pass none, and don't
// negotiate.
func (s *Server) wrap(next handlerFunc, offers ...string) http.HandlerFunc {
	return func(resp http.ResponseWriter, req *http.Request) {
		rw := statusSniffer{ResponseWriter: resp, Status: http.StatusOK}
		start := time.Now()

		var err error
		if len(offers) > 0 {
			ctype, _ := htutil.NegotiateContent(req.Header, "Accept", offers...)
			if ctype == "" {
				err = &Error{Status: http.StatusNotAcceptable, Code: InvalidRequest, Description: "no acceptable media type"}
			} else {
				req = req.WithContext(context.WithValue(req.Context(), ctypeKey{}, ctype))
				resp.Header().Add("Vary", "Accept")
			}
		}
		if err == nil {
			err = next(&rw, req)
		}
		s.handleErr(&rw, req, err)
		s.logRequest(req, rw.Status, time.Since(start), err)
	}
}

// Handler returns an http.Handler with all OAuth/OIDC routes registered.
// Use this to mount Athens on an existing mux or listener.
func (s *Server) Handler() http.Handler {
	const (
		jsonType   = "application/json"
		jwkSetType = "application/jwk-set+json"
	)
	api := func(next handlerFunc) http.HandlerFunc { return s.wrap(next, jsonType) }
	page := func(next handlerFunc) http.HandlerFunc { return s.wrap(next) }

	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", api(s.getConfig))
	mux.HandleFunc("GET /connectors", api(s.getConnectors))
	mux.HandleFunc("GET /authorize", page(s.handleAuthorize))
	mux.HandleFunc("POST /authorize", page(s.handleAuthorize))
	mux.HandleFunc("GET /callback", page(s.getCallback))
	mux.HandleFunc("POST /oauth/token", api(s.postToken))
	mux.HandleFunc("GET /oauth/jwks", s.wrap(s.getJWKS, jwkSetType, jsonType))
	mux.HandleFunc("GET /userinfo", api(s.getUserInfo))
	mux.HandleFunc("POST /oauth/revoke", api(s.postRevoke))
	mux.HandleFunc("POST /oauth/introspect", api(s.postIntrospect))
	if _, ok := s.deviceStore(); ok {
		mux.HandleFunc("POST /oauth/device", api(s.postDeviceAuthorize))
	}
	if _, ok := s.Clients.(ClientRegistrar); ok {
		mux.HandleFunc("POST /oauth/register", api(s.postRegister))
		mux.HandleFunc("GET /oauth/register/{client_id}", api(s.getClient))
		mux.HandleFunc("PUT /oauth/register/{client_id}", api(s.putClient))
		mux.HandleFunc("DELETE /oauth/register/{client_id}", api(s.deleteClient))
	}
	return mux
}

// Serve runs HTTPServer on l with Handler as its handler. If
// ReadHeaderTimeout is zero, we set it to DefaultReadHeaderTimeout. The
// other timeouts are left for the caller to choose.
func (s *Server) Serve(l net.Listener) error {
	s.HTTPServer.Handler = s.Handler()
	if s.HTTPServer.ReadHeaderTimeout == 0 {
		s.HTTPServer.ReadHeaderTimeout = DefaultReadHeaderTimeout
	}
	return s.HTTPServer.Serve(l)
}

func (s *Server) connector(id string) (Connector, bool) {
	if id == "" && len(s.Connectors) == 1 {
		return s.Connectors[0].Connector, true
	}
	for i := range s.Connectors {
		if s.Connectors[i].ID == id {
			return s.Connectors[i].Connector, true
		}
	}
	return nil, false
}

func (s *Server) authorize(ctx context.Context, req *GrantRequest) error {
	err := s.policy().Authorize(ctx, req)
	if err == nil {
		return nil
	}
	var oerr *Error
	if errors.As(err, &oerr) {
		return err
	}
	return &Error{Code: UnauthorizedClient, Description: err.Error()}
}

// validator returns Validator if set, and otherwise a chain of the
// minters that can validate, each once.
func (s *Server) validator() TokenValidator {
	if s.Validator != nil {
		return s.Validator
	}
	var chain MultiValidator
	for _, minter := range []TokenMinter{s.AccessTokens, s.IDTokens, s.RefreshTokens} {
		v, ok := minter.(TokenValidator)
		if !ok {
			continue
		}
		// We can't use a map to dedupe here: a minter may hold maps or
		// slices (RoutingMinter does), and hashing it would panic. What
		// repeats in practice is the same pointer anyway.
		if slices.ContainsFunc(chain, func(seen TokenValidator) bool { return sameValidator(seen, v) }) {
			continue
		}
		chain = append(chain, v)
	}
	return chain
}

func sameValidator(a, b TokenValidator) bool {
	ra, rb := reflect.ValueOf(a), reflect.ValueOf(b)
	if ra.Kind() == reflect.Pointer && rb.Kind() == reflect.Pointer {
		return ra.Pointer() == rb.Pointer()
	}
	return ra.Type() == rb.Type() && ra.Type().Comparable() && a == b
}

// validateAny validates one of our own tokens, whatever its role. The
// caller decides which roles it accepts from tokenInfo.Use.
func (s *Server) validateAny(ctx context.Context, token string) (tokenInfo, map[string]any, error) {
	pubs, err := s.Keys.PublicKeys(ctx)
	if err != nil {
		return tokenInfo{}, nil, fmt.Errorf("loading public keys: %w", err)
	}
	keys := make(map[string]crypto.PublicKey, len(pubs))
	for _, pub := range pubs {
		keys[pub.KID] = pub.Key
	}
	claims, err := s.validator().Validate(ctx, keys, token)
	if err != nil {
		return tokenInfo{}, nil, err
	}
	return extractTokenInfo(claims), claims, nil
}

// validate validates one of our own tokens and checks that it was minted
// for the given use, so that an ID token can't pass as an access token,
// nor an access token as a refresh token.
//
// Note that this does not check revocation; see checkRevoked.
func (s *Server) validate(ctx context.Context, use string, token string) (tokenInfo, map[string]any, error) {
	info, claims, err := s.validateAny(ctx, token)
	if err != nil {
		return tokenInfo{}, nil, err
	}
	if info.Use != use {
		return tokenInfo{}, nil, fmt.Errorf("token is a %s token, not a %s token", info.Use, use)
	}
	return info, claims, nil
}

// checkRevoked refuses the token if it was revoked. It also refuses it
// if the store can't tell us; a revocation check must never fail open.
func (s *Server) checkRevoked(ctx context.Context, info tokenInfo) error {
	if info.TokenID == "" {
		return nil
	}
	revoked, err := s.Store.IsRevoked(ctx, info.TokenID)
	if err != nil {
		return serverError(fmt.Errorf("checking revocation of %s: %w", info.TokenID, err))
	}
	if revoked {
		return &Error{Code: InvalidGrant, Description: "token has been revoked"}
	}
	return nil
}

// authenticateClient identifies the client making a token, device,
// revocation or introspection request, using the authentication method
// the client registered with.
func (s *Server) authenticateClient(req *http.Request) (*Client, error) {
	basicID, basicSecret, viaBasic := req.BasicAuth()
	if viaBasic {
		// Both values are form-url-encoded before going through Basic
		// (RFC 6749 §2.3.1).
		if id, err := url.QueryUnescape(basicID); err == nil {
			basicID = id
		}
		if secret, err := url.QueryUnescape(basicSecret); err == nil {
			basicSecret = secret
		}
	}
	formID, formSecret := req.Form.Get("client_id"), req.Form.Get("client_secret")

	clientID := formID
	if viaBasic {
		clientID = basicID
	}
	if clientID == "" {
		return nil, &Error{Code: InvalidClient, Description: "missing client credentials"}
	}

	client, err := s.Clients.GetClient(req.Context(), clientID)
	if err != nil {
		return nil, &Error{Code: InvalidClient, Cause: err}
	}

	var secret string
	switch client.TokenEndpointAuth {
	case "none":
		return client, nil
	case "client_secret_basic":
		if !viaBasic {
			return nil, &Error{Code: InvalidClient, Description: "client must authenticate with HTTP Basic"}
		}
		secret = basicSecret
	case "client_secret_post":
		if viaBasic {
			return nil, &Error{Code: InvalidClient, Description: "client must authenticate in the request body"}
		}
		secret = formSecret
	default:
		secret = formSecret
		if viaBasic {
			secret = basicSecret
		}
	}
	if err := s.Clients.ValidateSecret(req.Context(), client, secret); err != nil {
		return nil, &Error{Code: InvalidClient, Description: "invalid client credentials", Cause: err}
	}
	return client, nil
}

func (s *Server) getConnectors(resp http.ResponseWriter, req *http.Request) error {
	type connectorInfo struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		Icon string `json:"icon,omitempty"`
	}
	out := make([]connectorInfo, len(s.Connectors))
	for i, c := range s.Connectors {
		out[i] = connectorInfo{ID: c.ID, Name: c.Name, Icon: c.Icon}
	}
	return writeJSON(resp, req, http.StatusOK, out)
}

func (s *Server) getConfig(resp http.ResponseWriter, req *http.Request) error {
	config := s.OpenIDConfig
	issuer := config.Issuer

	if config.AuthorizationEndpoint == "" {
		config.AuthorizationEndpoint = issuer + "/authorize"
	}
	if config.TokenEndpoint == "" {
		config.TokenEndpoint = issuer + "/oauth/token"
	}
	if config.JWKSURI == "" {
		config.JWKSURI = issuer + "/oauth/jwks"
	}
	if config.UserInfoEndpoint == "" {
		config.UserInfoEndpoint = issuer + "/userinfo"
	}
	if _, ok := s.Clients.(ClientRegistrar); ok && config.RegistrationEndpoint == "" {
		config.RegistrationEndpoint = issuer + "/oauth/register"
	}
	_, device := s.deviceStore()
	if device && config.DeviceAuthorizationEndpoint == "" {
		config.DeviceAuthorizationEndpoint = issuer + "/oauth/device"
	}
	if config.RevocationEndpoint == "" {
		config.RevocationEndpoint = issuer + "/oauth/revoke"
	}
	if config.IntrospectionEndpoint == "" {
		config.IntrospectionEndpoint = issuer + "/oauth/introspect"
	}
	if config.CodeChallengeMethodsSupported == nil {
		config.CodeChallengeMethodsSupported = []string{"S256", "plain"}
	}

	if config.GrantTypesSupported == nil {
		grants := []string{GrantAuthorizationCode, GrantClientCredentials}
		if s.RefreshTokens != nil {
			grants = append(grants, GrantRefreshToken)
		}
		if device {
			grants = append(grants, GrantDeviceCode)
		}
		if s.ExchangeValidator != nil {
			grants = append(grants, GrantTokenExchange)
		}
		config.GrantTypesSupported = grants
	}

	if config.IDTokenSigningAlgValuesSupported == nil {
		pubs, err := s.Keys.PublicKeys(req.Context())
		if err != nil {
			return serverError(fmt.Errorf("loading public keys: %w", err))
		}
		seen := map[string]bool{}
		for _, pub := range pubs {
			if pub.Algorithm != "" && !seen[pub.Algorithm] {
				config.IDTokenSigningAlgValuesSupported = append(config.IDTokenSigningAlgValuesSupported, pub.Algorithm)
				seen[pub.Algorithm] = true
			}
		}
	}
	if config.ScopesSupported == nil {
		config.ScopesSupported = []string{"openid", "profile", "email", "phone", "address"}
		if s.RefreshTokens != nil {
			config.ScopesSupported = append(config.ScopesSupported, "offline_access")
		}
	}
	if config.TokenEndpointAuthMethodsSupported == nil {
		config.TokenEndpointAuthMethodsSupported = []string{"client_secret_basic", "client_secret_post", "none"}
	}
	if config.ResponseTypesSupported == nil {
		config.ResponseTypesSupported = []string{"code"}
	}
	if config.SubjectTypesSupported == nil {
		config.SubjectTypesSupported = []string{"public"}
	}
	if config.ResponseModesSupported == nil {
		config.ResponseModesSupported = []string{string(ResponseQuery), string(ResponseFragment)}
	}

	return writeJSON(resp, req, http.StatusOK, &config)
}

func (s *Server) handleAuthorize(resp http.ResponseWriter, req *http.Request) error {
	if err := req.ParseForm(); err != nil {
		return &Error{Code: InvalidRequest, Description: "malformed request", Cause: err}
	}

	var (
		responseType        = req.Form.Get("response_type")
		responseMode        = ResponseMode(req.Form.Get("response_mode"))
		clientID            = req.Form.Get("client_id")
		redirectURI         = req.Form.Get("redirect_uri")
		scope               = splitScope(req.Form.Get("scope"))
		clientState         = req.Form.Get("state")
		nonce               = req.Form.Get("nonce")
		connection          = req.Form.Get("connection")
		codeChallenge       = req.Form.Get("code_challenge")
		codeChallengeMethod = req.Form.Get("code_challenge_method")
	)

	// Until we have validated the redirect URI, errors are answered
	// directly. After that, they are sent to the client (RFC 6749
	// §4.1.2.1).
	client, err := s.Clients.GetClient(req.Context(), clientID)
	if err != nil {
		return &Error{Code: InvalidRequest, Description: "unknown client", Cause: err}
	}
	redirect, err := url.Parse(redirectURI)
	if err != nil || !slices.Contains(client.RedirectURIs, redirectURI) {
		return &Error{Code: InvalidRequest, Description: "invalid redirect_uri"}
	}
	fail := func(code ErrorCode, desc string, cause error) error {
		return &redirectError{Code: code, Description: desc, RedirectURI: redirect, Mode: responseMode, ClientState: clientState, Cause: cause}
	}

	switch responseMode {
	case "", ResponseQuery, ResponseFragment:
	default:
		return fail(InvalidRequest, "unsupported response_mode", nil)
	}
	if responseType != "code" {
		return fail(UnsupportedResponseType, "only the code response type is supported", nil)
	}
	if codeChallenge != "" {
		switch codeChallengeMethod {
		case "":
			codeChallengeMethod = "plain" // RFC 7636 §4.3 default
		case "plain", "S256":
		default:
			return fail(InvalidRequest, "unsupported code_challenge_method", nil)
		}
	} else {
		codeChallengeMethod = ""
	}
	if err := s.authorize(req.Context(), &GrantRequest{Client: client, ResponseType: responseType, Scope: scope, CodeChallengeMethod: codeChallengeMethod}); err != nil {
		var oerr *Error
		if errors.As(err, &oerr) {
			return fail(oerr.Code, oerr.Description, oerr.Cause)
		}
		return fail(ServerError, "", err)
	}

	conn, ok := s.connector(connection)
	if !ok {
		return fail(InvalidRequest, "unknown connection", nil)
	}

	state, err := generateToken()
	if err != nil {
		return fail(ServerError, "", err)
	}

	pending := &PendingAuth{
		State:               state,
		Connection:          connection,
		ClientID:            clientID,
		RedirectURI:         redirectURI,
		ResponseType:        responseType,
		ResponseMode:        responseMode,
		Scope:               scope,
		ClientState:         clientState,
		Nonce:               nonce,
		PKCEChallenge:       codeChallenge,
		PKCEChallengeMethod: codeChallengeMethod,
		ExpiresAt:           time.Now().Add(pendingAuthLifetime),
	}
	if err := s.Store.SavePendingAuth(req.Context(), pending); err != nil {
		return fail(ServerError, "", fmt.Errorf("saving pending auth: %w", err))
	}

	authURL, err := conn.AuthURL(s.callbackURL(), state)
	if err != nil {
		return fail(ServerError, "", fmt.Errorf("connector %q: %w", connection, err))
	}

	resp.Header().Set("Location", authURL)
	resp.Header().Set("Cache-Control", "no-store")
	resp.WriteHeader(http.StatusFound)
	return nil
}

// upstreamErrorCodes are the error codes an upstream provider may
// legitimately hand back to us, and that we relay as-is. Anything else
// becomes access_denied.
var upstreamErrorCodes = map[ErrorCode]bool{
	InvalidRequest: true, UnauthorizedClient: true, AccessDenied: true,
	UnsupportedResponseType: true, InvalidScope: true, ServerError: true,
}

func (s *Server) getCallback(resp http.ResponseWriter, req *http.Request) error {
	state := req.URL.Query().Get("state")
	if state == "" {
		return &Error{Code: InvalidRequest, Description: "missing state"}
	}

	pending, err := s.Store.GetPendingAuth(req.Context(), state)
	if err != nil || time.Now().After(pending.ExpiresAt) {
		return &Error{Code: InvalidRequest, Description: "invalid or expired state", Cause: err}
	}

	redirect, err := url.Parse(pending.RedirectURI)
	if err != nil {
		// We validated this URI against the registration at /authorize, so
		// if it doesn't parse now, the store altered it.
		return serverError(fmt.Errorf("stored redirect URI %q: %w", pending.RedirectURI, err))
	}
	fail := func(code ErrorCode, desc string, cause error) error {
		return &redirectError{Code: code, Description: desc, RedirectURI: redirect, Mode: pending.ResponseMode, ClientState: pending.ClientState, Cause: cause}
	}

	if errCode := ErrorCode(req.URL.Query().Get("error")); errCode != "" {
		desc := req.URL.Query().Get("error_description")
		if !upstreamErrorCodes[errCode] {
			desc = string(errCode) + ": " + desc
			errCode = AccessDenied
		}
		return fail(errCode, desc, nil)
	}

	code := req.URL.Query().Get("code")
	if code == "" {
		return fail(ServerError, "missing code from provider", nil)
	}

	conn, ok := s.connector(pending.Connection)
	if !ok {
		return fail(ServerError, "", fmt.Errorf("connector %q no longer configured", pending.Connection))
	}

	upstreamSubject, upstreamClaims, err := conn.Exchange(req.Context(), s.callbackURL(), code)
	if err != nil {
		return fail(AccessDenied, "upstream authentication failed", err)
	}

	user, err := s.Store.GetOrCreateUser(req.Context(), pending.Connection, upstreamSubject, upstreamClaims)
	if err != nil {
		return fail(ServerError, "", fmt.Errorf("resolving user: %w", err))
	}

	authCode, err := generateToken()
	if err != nil {
		return fail(ServerError, "", err)
	}

	if err := s.Store.SaveCode(req.Context(), &AuthCode{
		Code:                authCode,
		ClientID:            pending.ClientID,
		Subject:             user.Subject,
		Scope:               pending.Scope,
		RedirectURI:         pending.RedirectURI,
		Nonce:               pending.Nonce,
		PKCEChallenge:       pending.PKCEChallenge,
		PKCEChallengeMethod: pending.PKCEChallengeMethod,
		ExpiresAt:           time.Now().Add(authCodeLifetime),
	}); err != nil {
		return fail(ServerError, "", fmt.Errorf("saving code: %w", err))
	}

	values := url.Values{}
	values.Set("code", authCode)
	if pending.ClientState != "" {
		values.Set("state", pending.ClientState)
	}
	resp.Header().Set("Location", redirectLocation(redirect, pending.ResponseMode, values))
	resp.Header().Set("Cache-Control", "no-store")
	resp.WriteHeader(http.StatusFound)
	return nil
}

func (s *Server) getUserInfo(resp http.ResponseWriter, req *http.Request) error {
	token := bearerToken(req)
	if token == "" {
		return &Error{Status: http.StatusUnauthorized, Code: InvalidRequest, Description: "missing bearer token"}
	}

	info, _, err := s.validate(req.Context(), TokenUseAccess, token)
	if err != nil {
		return &Error{Code: InvalidToken, Description: "invalid token", Cause: err}
	}
	if err := s.checkRevoked(req.Context(), info); err != nil {
		var oerr *Error
		if errors.As(err, &oerr) && oerr.Code == InvalidGrant {
			return &Error{Code: InvalidToken, Description: oerr.Description}
		}
		return err
	}
	if info.Subject == info.ClientID {
		// Client credentials tokens have no user; their subject is the
		// client (RFC 9068 §2.2), and that's all there is to say about them.
		return writeSensitiveJSON(resp, req, http.StatusOK, map[string]any{"sub": info.Subject})
	}

	if s.UserInfo != nil {
		claims, err := s.UserInfo.UserInfo(req.Context(), info.Subject, info.Scope)
		if err != nil {
			return serverError(fmt.Errorf("userinfo for %s: %w", info.Subject, err))
		}
		return writeSensitiveJSON(resp, req, http.StatusOK, claims)
	}

	user, err := s.Store.GetUser(req.Context(), info.Subject)
	if err != nil {
		return serverError(fmt.Errorf("loading user %s: %w", info.Subject, err))
	}
	claims := filterClaims(user.Claims, info.Scope)
	claims["sub"] = user.Subject
	return writeSensitiveJSON(resp, req, http.StatusOK, claims)
}

// postRevoke implements RFC 7009. Revoking a token we don't know, or that
// is already invalid, answers 200 like a successful revocation would. We
// do refuse tokens that belong to another client, though.
func (s *Server) postRevoke(resp http.ResponseWriter, req *http.Request) error {
	if err := req.ParseForm(); err != nil {
		return &Error{Code: InvalidRequest, Description: "malformed request body", Cause: err}
	}
	client, err := s.authenticateClient(req)
	if err != nil {
		return err
	}

	token := req.Form.Get("token")
	if token == "" {
		return &Error{Code: InvalidRequest, Description: "token required"}
	}

	info, _, err := s.validateAny(req.Context(), token)
	if err != nil || (info.Use != TokenUseAccess && info.Use != TokenUseRefresh) {
		resp.WriteHeader(http.StatusOK)
		return nil
	}
	// Tokens issued to another client are refused (RFC 7009 §2.1).
	if info.ClientID != client.ID {
		return &Error{Code: UnauthorizedClient, Description: "token was not issued to this client"}
	}

	if info.TokenID != "" {
		if err := s.Store.RevokeToken(req.Context(), info.TokenID); err != nil {
			return serverError(fmt.Errorf("revoking %s: %w", info.TokenID, err))
		}
	}
	if err := s.revokeAtSource(req.Context(), info.Use, token); err != nil {
		return serverError(err)
	}
	resp.WriteHeader(http.StatusOK)
	return nil
}

// revokeAtSource asks the validator (or, failing that, the minter for the
// token's role) to invalidate the token itself. Only some formats can do
// this, e.g. opaque tokens.
func (s *Server) revokeAtSource(ctx context.Context, use string, token string) error {
	revoker, ok := s.validator().(TokenRevoker)
	if !ok {
		var minter TokenMinter
		switch use {
		case TokenUseAccess:
			minter = s.AccessTokens
		case TokenUseID:
			minter = s.IDTokens
		case TokenUseRefresh:
			minter = s.RefreshTokens
		}
		if revoker, ok = minter.(TokenRevoker); !ok {
			return nil
		}
	}
	err := revoker.Revoke(ctx, token)
	if err != nil && !IsUnknownToken(err) {
		return fmt.Errorf("revoking %s token at source: %w", use, err)
	}
	// If the source doesn't know the token, there's nothing left to
	// invalidate: either the format has no state at the source, or the
	// record is already gone.
	return nil
}

type introspectionResponse struct {
	Active    bool   `json:"active"`
	Scope     string `json:"scope,omitempty"`
	ClientID  string `json:"client_id,omitempty"`
	Audience  string `json:"aud,omitempty"`
	Subject   string `json:"sub,omitempty"`
	TokenType string `json:"token_type,omitempty"`
	Issuer    string `json:"iss,omitempty"`
	ExpiresAt any    `json:"exp,omitempty"`
	IssuedAt  any    `json:"iat,omitempty"`
	TokenID   string `json:"jti,omitempty"`
}

func (s *Server) postIntrospect(resp http.ResponseWriter, req *http.Request) error {
	if err := req.ParseForm(); err != nil {
		return &Error{Code: InvalidRequest, Description: "malformed request body", Cause: err}
	}
	if _, err := s.authenticateClient(req); err != nil {
		return err
	}

	inactive := introspectionResponse{Active: false}
	token := req.Form.Get("token")
	if token == "" {
		return writeSensitiveJSON(resp, req, http.StatusOK, &inactive)
	}

	info, claims, err := s.validateAny(req.Context(), token)
	if err != nil || (info.Use != TokenUseAccess && info.Use != TokenUseRefresh) {
		return writeSensitiveJSON(resp, req, http.StatusOK, &inactive)
	}
	if err := s.checkRevoked(req.Context(), info); err != nil {
		var oerr *Error
		if errors.As(err, &oerr) && oerr.Code == InvalidGrant {
			return writeSensitiveJSON(resp, req, http.StatusOK, &inactive)
		}
		return err
	}

	iss, _ := claims["iss"].(string)
	return writeSensitiveJSON(resp, req, http.StatusOK, &introspectionResponse{
		Active:    true,
		Scope:     strings.Join(info.Scope, " "),
		Subject:   info.Subject,
		ClientID:  info.ClientID,
		Audience:  info.Audience,
		TokenType: "Bearer",
		Issuer:    iss,
		ExpiresAt: claims["exp"],
		IssuedAt:  claims["iat"],
		TokenID:   info.TokenID,
	})
}

// Device flow timings (RFC 8628 §3.2). The code has to live long enough
// for a person to type it on another device, and the interval keeps a
// fleet of devices from hammering the token endpoint.
const (
	deviceCodeLifetime = 10 * time.Minute
	devicePollInterval = 5 * time.Second
)

type deviceAuthResponse struct {
	DeviceCode      string `json:"device_code"`
	UserCode        string `json:"user_code"`
	VerificationURI string `json:"verification_uri"`
	ExpiresIn       int    `json:"expires_in"`
	Interval        int    `json:"interval"`
}

func (s *Server) postDeviceAuthorize(resp http.ResponseWriter, req *http.Request) error {
	dcs, ok := s.deviceStore()
	if !ok {
		return &Error{Code: UnsupportedGrantType}
	}
	if err := req.ParseForm(); err != nil {
		return &Error{Code: InvalidRequest, Description: "malformed request body", Cause: err}
	}
	client, err := s.authenticateClient(req)
	if err != nil {
		return err
	}
	scope := splitScope(req.Form.Get("scope"))
	if err := s.authorize(req.Context(), &GrantRequest{Client: client, GrantType: GrantDeviceCode, Scope: scope}); err != nil {
		return err
	}

	deviceCode, err := generateToken()
	if err != nil {
		return serverError(err)
	}
	userCode, err := generateUserCode()
	if err != nil {
		return serverError(err)
	}

	auth := &DeviceAuth{
		DeviceCode: deviceCode,
		UserCode:   userCode,
		ClientID:   client.ID,
		Scope:      scope,
		ExpiresAt:  time.Now().Add(deviceCodeLifetime),
		Interval:   int(devicePollInterval.Seconds()),
	}
	if err := dcs.SaveDeviceAuth(req.Context(), auth); err != nil {
		return serverError(fmt.Errorf("saving device auth: %w", err))
	}

	return writeSensitiveJSON(resp, req, http.StatusOK, &deviceAuthResponse{
		DeviceCode:      deviceCode,
		UserCode:        userCode,
		VerificationURI: s.DeviceVerificationURI,
		ExpiresIn:       int(deviceCodeLifetime.Seconds()),
		Interval:        auth.Interval,
	})
}

type registrationResponse struct {
	ClientID                string   `json:"client_id"`
	ClientSecret            string   `json:"client_secret,omitempty"`
	ClientIDIssuedAt        int64    `json:"client_id_issued_at,omitempty"`
	ClientSecretExpiresAt   int64    `json:"client_secret_expires_at"`
	RegistrationAccessToken string   `json:"registration_access_token,omitempty"`
	RegistrationClientURI   string   `json:"registration_client_uri,omitempty"`
	RedirectURIs            []string `json:"redirect_uris"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method,omitempty"`
	GrantTypes              []string `json:"grant_types,omitempty"`
	ResponseTypes           []string `json:"response_types,omitempty"`
	Scope                   string   `json:"scope,omitempty"`
	ClientName              string   `json:"client_name,omitempty"`
}

// registrationBodyLimit bounds the size of a registration document. Real
// ones are a few hundred bytes of URIs and names.
const registrationBodyLimit = 64 << 10

func (s *Server) clientRegistration(client *Client, issuedAt int64) *registrationResponse {
	return &registrationResponse{
		ClientID:                client.ID,
		ClientSecret:            client.Secret,
		ClientIDIssuedAt:        issuedAt,
		RegistrationAccessToken: client.RegistrationToken,
		RegistrationClientURI:   s.OpenIDConfig.Issuer + "/oauth/register/" + client.ID,
		RedirectURIs:            client.RedirectURIs,
		TokenEndpointAuthMethod: client.TokenEndpointAuth,
		GrantTypes:              client.GrantTypes,
		ResponseTypes:           client.ResponseTypes,
		Scope:                   strings.Join(client.Scope, " "),
	}
}

func decodeMetadata(resp http.ResponseWriter, req *http.Request) (*ClientMetadata, error) {
	var meta ClientMetadata
	body := http.MaxBytesReader(resp, req.Body, registrationBodyLimit)
	if err := json.NewDecoder(body).Decode(&meta); err != nil {
		return nil, &Error{Code: InvalidRequest, Description: "malformed request body", Cause: err}
	}
	if len(meta.RedirectURIs) == 0 {
		return nil, &Error{Code: InvalidRedirectURI, Description: "redirect_uris required"}
	}
	// Redirect URIs must be absolute and have no fragment (RFC 6749
	// §3.1.2). Custom schemes stay allowed, for native apps (RFC 8252).
	for _, raw := range meta.RedirectURIs {
		u, err := url.Parse(raw)
		if err != nil || !u.IsAbs() || u.Fragment != "" || u.RawFragment != "" {
			return nil, &Error{Code: InvalidRedirectURI, Description: fmt.Sprintf("redirect URI %q must be absolute and carry no fragment", raw)}
		}
	}
	return &meta, nil
}

func (s *Server) postRegister(resp http.ResponseWriter, req *http.Request) error {
	registrar := s.Clients.(ClientRegistrar) // routed only when it is one

	meta, err := decodeMetadata(resp, req)
	if err != nil {
		return err
	}
	client, err := registrar.RegisterClient(req.Context(), bearerToken(req), meta)
	if err != nil {
		var oerr *Error
		if errors.As(err, &oerr) {
			return err
		}
		return serverError(fmt.Errorf("registering client: %w", err))
	}
	reg := s.clientRegistration(client, time.Now().Unix())
	reg.ClientName = meta.ClientName
	return writeSensitiveJSON(resp, req, http.StatusCreated, reg)
}

func (s *Server) authenticateRegistrationToken(req *http.Request) (*Client, error) {
	token := bearerToken(req)
	if token == "" {
		return nil, &Error{Code: InvalidClient, Description: "missing registration access token"}
	}
	client, err := s.Clients.GetClient(req.Context(), req.PathValue("client_id"))
	if err != nil {
		return nil, &Error{Code: InvalidClient, Cause: err}
	}
	if client.RegistrationToken == "" || subtle.ConstantTimeCompare([]byte(client.RegistrationToken), []byte(token)) != 1 {
		return nil, &Error{Code: InvalidClient, Description: "invalid registration access token"}
	}
	return client, nil
}

func (s *Server) getClient(resp http.ResponseWriter, req *http.Request) error {
	client, err := s.authenticateRegistrationToken(req)
	if err != nil {
		return err
	}
	return writeSensitiveJSON(resp, req, http.StatusOK, s.clientRegistration(client, 0))
}

func (s *Server) putClient(resp http.ResponseWriter, req *http.Request) error {
	registrar := s.Clients.(ClientRegistrar)
	client, err := s.authenticateRegistrationToken(req)
	if err != nil {
		return err
	}
	meta, err := decodeMetadata(resp, req)
	if err != nil {
		return err
	}
	if meta.ClientID != "" && meta.ClientID != client.ID {
		// The body may name the client, in which case it must agree with
		// the path (RFC 7592 §2.2).
		return &Error{Code: InvalidRequest, Description: "client_id in body does not match the registration"}
	}
	updated, err := registrar.UpdateClient(req.Context(), client.ID, meta)
	if err != nil {
		var oerr *Error
		if errors.As(err, &oerr) {
			return err
		}
		return serverError(fmt.Errorf("updating client %s: %w", client.ID, err))
	}
	return writeSensitiveJSON(resp, req, http.StatusOK, s.clientRegistration(updated, 0))
}

func (s *Server) deleteClient(resp http.ResponseWriter, req *http.Request) error {
	registrar := s.Clients.(ClientRegistrar)
	client, err := s.authenticateRegistrationToken(req)
	if err != nil {
		return err
	}
	if err := registrar.DeleteClient(req.Context(), client.ID); err != nil {
		return serverError(fmt.Errorf("deleting client %s: %w", client.ID, err))
	}
	resp.WriteHeader(http.StatusNoContent)
	return nil
}

// bearerToken returns the token of an Authorization: Bearer header, or ""
// if there is none. Note that the scheme is case-insensitive (RFC 9110
// §11.1).
func bearerToken(req *http.Request) string {
	scheme, token, ok := strings.Cut(req.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimSpace(token)
}
