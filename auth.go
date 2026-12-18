// Copyright Franklin "Snaipe" Mathieu.
//
// Use of this source code is governed by the MIT license that can be
// found in the LICENSE file.

// Package athens is a framework for building OpenID Connect and OAuth 2.0
// authorization servers. We implement the protocol endpoints, and leave
// everything that depends on the deployment to the application: where
// users come from (Connector), what tokens look like (TokenMinter), which
// clients may do what (Policy), how keys rotate (KeyManager) and where
// state lives (Store).
//
// Server is a plain struct. Fill in its fields and call Handler or Serve.
package athens

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"slices"
	"time"
)

// ConnectorConfig associates a connector with display metadata for
// the login page.
type ConnectorConfig struct {
	// ID is what clients pass as the "connection" parameter of the
	// authorization request to pick this connector.
	ID string

	// Name is a human-readable label for the login page.
	Name string

	// Icon is an optional icon URL for the login page.
	Icon      string
	Connector Connector
}

// Connector authenticates users via an external identity provider.
// Implementations use only basic types so that connector sub-modules
// need not depend on Athens.
type Connector interface {
	// AuthURL returns the URL to redirect the user to for authentication.
	// callbackURL is Athens' callback endpoint; the upstream provider should
	// redirect back to it. state is an opaque token that must be forwarded
	// as the "state" parameter in the upstream authorization request.
	// The connector uses its own configured scopes for the upstream request;
	// the client's requested scopes are Athens' concern, not the connector's.
	AuthURL(callbackURL string, state string) (string, error)

	// Exchange trades an authorization code from the upstream provider for
	// a user identity. It returns the subject identifier and a claims map.
	// callbackURL must match the value used in AuthURL.
	Exchange(ctx context.Context, callbackURL string, code string) (string, map[string]any, error)
}

// Standard token type URIs from RFC 8693.
const (
	TokenTypeAccessToken  = "urn:ietf:params:oauth:token-type:access_token"
	TokenTypeRefreshToken = "urn:ietf:params:oauth:token-type:refresh_token"
	TokenTypeIDToken      = "urn:ietf:params:oauth:token-type:id_token"
	TokenTypeJWT          = "urn:ietf:params:oauth:token-type:jwt"
)

// Standard grant type identifiers.
const (
	GrantAuthorizationCode = "authorization_code"
	GrantRefreshToken      = "refresh_token"
	GrantClientCredentials = "client_credentials"
	GrantDeviceCode        = "urn:ietf:params:oauth:grant-type:device_code"
	GrantTokenExchange     = "urn:ietf:params:oauth:grant-type:token-exchange"
)

// NoExpiry is the ttl a TokenMinter returns for a token that doesn't
// expire by time. Minters that don't import Athens return the same value,
// time.Duration(1<<63 - 1), i.e. the largest duration there is.
const NoExpiry = time.Duration(1<<63 - 1)

// ClaimTokenUse is the claim we add to every token we mint to record what
// the token is for. This is what stops an ID token from being presented
// as an access token, or an access token as a refresh token.
//
// Minters must round-trip it like any other claim. Note that a minter that
// drops it doesn't break anything open; its tokens simply fail validation.
const ClaimTokenUse = "token_use"

// Values of the ClaimTokenUse claim.
const (
	TokenUseAccess  = "access"
	TokenUseID      = "id"
	TokenUseRefresh = "refresh"
)

// TokenMinter produces a token from a claims map. Minter sub-modules
// need not import Athens; the signature only uses basic types.
//
// kid identifies key in the server's JWKS. Formats that have a key
// identifier (the JOSE kid header) should record it, so that verifiers
// can pick the right key after a rotation.
//
// tokenType is the token type URI being minted. For our own issuance it is
// one of TokenTypeAccessToken, TokenTypeIDToken or TokenTypeRefreshToken;
// for a token exchange it is the requested_token_type. Minters that issue
// something other than what was asked for can implement TokenTyper to
// say so.
//
// ttl is how long the token lives. Minters return NoExpiry for tokens
// that don't expire by time (e.g. a biscuit whose checks depend on a
// resource), and we then leave expires_in out of the token response. A
// zero or negative ttl is a bug in the minter, and we panic on it.
type TokenMinter interface {
	Mint(ctx context.Context, kid string, key crypto.Signer, tokenType string, claims map[string]any) (token string, ttl time.Duration, err error)
}

// TokenTyper is optionally implemented by a TokenMinter to name the token
// type URI of the tokens it issues. We report it as issued_token_type in
// token exchange responses; without it, we report the requested type.
type TokenTyper interface {
	TokenTypeURI() string
}

// TokenValidator parses and validates tokens previously issued by a
// TokenMinter. Returns the claims map from the token.
//
// keys are the server's current public keys, by the same key identifiers
// Mint was given. Formats that record a key identifier should look up that
// key; the others try each in turn. Formats that need no key at all ignore
// the map.
//
// If the token isn't of the validator's format (or the validator didn't
// issue it), Validate must return an error that IsUnknownToken recognises.
// Any other error means that the token is of its format and failed to
// verify. The distinction matters for chains of validators, which must not
// move on to the next validator in the second case.
type TokenValidator interface {
	Validate(ctx context.Context, keys map[string]crypto.PublicKey, token string) (map[string]any, error)
}

// SubjectTokenValidator validates tokens issued by another server, for
// the token exchange grant (RFC 8693). Unlike TokenValidator, it has to
// find the issuer's keys by itself.
type SubjectTokenValidator interface {
	ValidateSubjectToken(ctx context.Context, token string) (map[string]any, error)
}

// ExchangeGuard validates whether a token exchange should proceed, based
// on properties of the token format (e.g. reject attenuated biscuits).
// Set it on the Server's ExchangeGuard field.
//
// Note that the requested scope must always be a subset of the subject
// token's scope, guard or not, and that which clients may exchange what
// for which audience is the Policy's job, not the guard's.
type ExchangeGuard interface {
	CanExchange(ctx context.Context, token string, requestedScope []string, grantedScope []string) error
}

// IsUnknownToken reports whether err (or an error it wraps) says that
// the token wasn't the implementation's to handle, i.e. whether it has a
// TokenUnknown method that returns true.
//
// This is a method rather than a sentinel value so that minters in other
// modules can report it without importing Athens, much like net.Error
// reports a timeout.
func IsUnknownToken(err error) bool {
	u, ok := errors.AsType[interface {
		error
		TokenUnknown() bool
	}](err)
	return ok && u.TokenUnknown()
}

// UnknownToken wraps err into an error that IsUnknownToken recognises.
// Implementations that don't import Athens declare their own error type
// with a TokenUnknown method instead.
func UnknownToken(err error) error {
	return unknownTokenError{err}
}

type unknownTokenError struct{ err error }

func (e unknownTokenError) Error() string {
	if e.err == nil {
		return "unknown token"
	}
	return "unknown token: " + e.err.Error()
}

func (e unknownTokenError) Unwrap() error      { return e.err }
func (e unknownTokenError) TokenUnknown() bool { return true }

// TokenRevoker is optionally implemented by minters that support
// revocation (e.g. the opaque minter). Athens calls this during
// refresh token rotation to invalidate the old token.
type TokenRevoker interface {
	// Revoke invalidates the token at the source. If the implementation
	// didn't issue the token, or already deleted it, it must return an
	// error that IsUnknownToken recognises.
	Revoke(ctx context.Context, token string) error
}

// MultiValidator tries each validator in order, returning the first
// successful result.
//
// If every validator says the token isn't theirs, so does the returned
// error. If one of them recognised the token but refused it, we return
// that refusal instead. Revocation goes to whichever validator issued the
// token.
type MultiValidator []TokenValidator

// Validate implements TokenValidator.
func (mv MultiValidator) Validate(ctx context.Context, keys map[string]crypto.PublicKey, token string) (map[string]any, error) {
	if len(mv) == 0 {
		return nil, errors.New("no validators configured")
	}
	var unknown, refused []error
	for _, v := range mv {
		claims, err := v.Validate(ctx, keys, token)
		if err == nil {
			return claims, nil
		}
		if IsUnknownToken(err) {
			unknown = append(unknown, err)
		} else {
			refused = append(refused, err)
		}
	}
	if len(refused) > 0 {
		return nil, errors.Join(refused...)
	}
	return nil, UnknownToken(errors.Join(unknown...))
}

// Revoke implements TokenRevoker. The first validator that knows the
// token revokes it.
func (mv MultiValidator) Revoke(ctx context.Context, token string) error {
	var errs []error
	for _, v := range mv {
		r, ok := v.(TokenRevoker)
		if !ok {
			continue
		}
		err := r.Revoke(ctx, token)
		if err == nil {
			return nil
		}
		if !IsUnknownToken(err) {
			return err
		}
		errs = append(errs, err)
	}
	return UnknownToken(errors.Join(errs...))
}

// ClaimRoute maps the presence of a claim to a token type URI, for
// RoutingMinter.
type ClaimRoute struct {
	Claim string
	URI   string
}

// RoutingMinter dispatches to different minters based on the requested
// token type URI or the presence of specific claims. This is how one
// server can hand out JWTs to one audience and biscuits to another.
//
// Routing order:
//  1. If tokenType matches a key in URIs, use that minter.
//  2. Otherwise, check claims against Claims in order; the first route
//     whose claim is present maps to a URI, which is then looked up in URIs.
//  3. Fall back to Default.
//
// Validation tries every minter in URIs that implements TokenValidator,
// then Default.
type RoutingMinter struct {
	URIs    map[string]TokenMinter
	Claims  []ClaimRoute
	Default TokenMinter
}

// Mint implements TokenMinter.
func (m RoutingMinter) Mint(ctx context.Context, kid string, key crypto.Signer, tokenType string, claims map[string]any) (string, time.Duration, error) {
	if minter, ok := m.URIs[tokenType]; ok {
		return minter.Mint(ctx, kid, key, tokenType, claims)
	}
	for _, route := range m.Claims {
		if _, ok := claims[route.Claim]; !ok {
			continue
		}
		if minter, ok := m.URIs[route.URI]; ok {
			return minter.Mint(ctx, kid, key, route.URI, claims)
		}
	}
	if m.Default != nil {
		return m.Default.Mint(ctx, kid, key, tokenType, claims)
	}
	return "", 0, fmt.Errorf("no minter for token type %q", tokenType)
}

// Validate implements TokenValidator. Minters in URIs are tried in URI
// order, each once, then Default.
func (m RoutingMinter) Validate(ctx context.Context, keys map[string]crypto.PublicKey, token string) (map[string]any, error) {
	return m.validators().Validate(ctx, keys, token)
}

// Revoke implements TokenRevoker.
func (m RoutingMinter) Revoke(ctx context.Context, token string) error {
	return m.validators().Revoke(ctx, token)
}

func (m RoutingMinter) validators() MultiValidator {
	var validators MultiValidator
	add := func(minter TokenMinter) {
		v, ok := minter.(TokenValidator)
		if !ok {
			return
		}
		for _, seen := range validators {
			if sameValidator(seen, v) {
				return
			}
		}
		validators = append(validators, v)
	}
	uris := make([]string, 0, len(m.URIs))
	for uri := range m.URIs {
		uris = append(uris, uri)
	}
	slices.Sort(uris)
	for _, uri := range uris {
		add(m.URIs[uri])
	}
	add(m.Default)
	return validators
}

// UserInfoProvider returns claims about a user for the userinfo endpoint.
// Optional; if not set, Athens serves claims from the UserStore, filtered
// by the token's scope.
type UserInfoProvider interface {
	UserInfo(ctx context.Context, subject string, scope []string) (map[string]any, error)
}

// Client represents a registered OAuth 2.0 client.
//
// The fields describing what the client may do are enforced by
// DefaultPolicy. Custom policies are free to interpret them differently.
type Client struct {
	ID string
	// Secret is the client secret, for confidential clients. How it is
	// stored and compared is up to the ClientStore (see ValidateSecret).
	Secret string

	// RegistrationToken is the RFC 7592 registration access token, for
	// client self-management. Empty disables self-management.
	RegistrationToken string

	// RedirectURIs are the redirect URIs the client may use. We match
	// them exactly.
	RedirectURIs []string

	// GrantTypes are the grant_type values the client may use. If empty,
	// authorization_code and refresh_token (the RFC 7591 default).
	GrantTypes []string

	// ResponseTypes are the response_type values the client may use. If
	// empty, "code".
	ResponseTypes []string

	// Scope is the set of scopes the client may request. If empty, any.
	Scope []string

	// TokenEndpointAuth is the client authentication method: "none" for
	// public clients, "client_secret_basic" or "client_secret_post".
	// Empty means either secret method.
	TokenEndpointAuth string
}

// Public reports whether the client authenticates with no secret.
func (c *Client) Public() bool {
	return c.TokenEndpointAuth == "none"
}

// ClientStore provides access to registered clients.
type ClientStore interface {
	// GetClient returns the client with the given ID, or an error if there
	// is no such client.
	GetClient(ctx context.Context, id string) (*Client, error)
	// ValidateSecret checks the secret a client presented against its
	// registered one. It is only called for confidential clients.
	//
	// Implementations must compare in constant time, and must refuse an
	// empty secret. Otherwise, a client registered without a secret is
	// effectively public without having been marked so.
	ValidateSecret(ctx context.Context, client *Client, secret string) error
}

// ClientRegistrar extends ClientStore with dynamic client registration
// (RFC 7591) and management (RFC 7592). The registration endpoints are
// only served if Server.Clients implements it.
type ClientRegistrar interface {
	ClientStore
	// RegisterClient creates a client from a registration request. Whether
	// registration is open or needs an initial access token is up to the
	// registrar; it returns an *Error to refuse.
	RegisterClient(ctx context.Context, req *RegistrationRequest) (*Client, error)
	UpdateClient(ctx context.Context, id string, meta *ClientMetadata) (*Client, error)
	DeleteClient(ctx context.Context, id string) error
}

// RegistrationRequest is what a client sends to register (RFC 7591).
type RegistrationRequest struct {
	// InitialAccessToken is the bearer token presented with the request,
	// or "" if there was none.
	InitialAccessToken string

	// Metadata is the submitted client metadata.
	Metadata *ClientMetadata
}

// ClientMetadata is the metadata submitted during dynamic client
// registration (RFC 7591) and updates (RFC 7592).
type ClientMetadata struct {
	// ClientID is set in RFC 7592 update requests, and must match the
	// registration being updated. It is ignored on registration.
	ClientID                string   `json:"client_id,omitempty"`
	RedirectURIs            []string `json:"redirect_uris"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method,omitempty"`
	GrantTypes              []string `json:"grant_types,omitempty"`
	ResponseTypes           []string `json:"response_types,omitempty"`
	Scope                   string   `json:"scope,omitempty"`
	ClientName              string   `json:"client_name,omitempty"`
	ClientURI               string   `json:"client_uri,omitempty"`
	LogoURI                 string   `json:"logo_uri,omitempty"`
	TOSURI                  string   `json:"tos_uri,omitempty"`
	PolicyURI               string   `json:"policy_uri,omitempty"`
	Contacts                []string `json:"contacts,omitempty"`
}

// GrantRequest describes what a client is asking for. We hand it to the
// Policy before issuing any code or token.
type GrantRequest struct {
	Client *Client
	// GrantType is the grant_type at the token or device endpoint, or ""
	// at the authorization endpoint.
	GrantType string

	// ResponseType is the response_type at the authorization endpoint.
	ResponseType string

	// Scope is the scope being requested.
	Scope []string

	// GrantedScope is the scope of the token being presented, for the
	// refresh_token and token exchange grants (nil otherwise). We have
	// already checked that Scope is a subset of it.
	GrantedScope []string

	// Audience is the requested audience of a token exchange, or "" if
	// none was requested.
	Audience string

	// SubjectTokenType is the subject_token_type URI of a token exchange,
	// or "" if the client sent none.
	SubjectTokenType string

	// CodeChallengeMethod is the PKCE method of an authorization request,
	// or "" if the client sent no code_challenge.
	CodeChallengeMethod string

	// SubjectClaims are the verified claims of the subject token of a
	// token exchange (nil for other grants). This is where a policy looks
	// when it needs to know who the subject token was issued to or by.
	SubjectClaims map[string]any
}

// Policy decides what a client may do. We consult it at the authorization
// endpoint and before every token issuance. Returning an *Error picks the
// response the client gets; any other error is reported as
// unauthorized_client.
type Policy interface {
	Authorize(ctx context.Context, req *GrantRequest) error
}

// DefaultPolicy is the policy Server uses when Policy is nil. It does what
// the specifications say: it enforces the Client's GrantTypes,
// ResponseTypes and Scope (with the documented defaults for empty lists),
// requires PKCE from public clients, and for token exchange only allows
// the client's own ID as audience and access tokens as subject tokens.
//
// OAuth is full of peers that break one of these rules. Deployments that
// have to talk to one write their own Policy and relax that rule. The
// rules we keep regardless are the ones whose relaxation would harm
// someone other than that deployment.
type DefaultPolicy struct{}

// Authorize implements Policy.
func (DefaultPolicy) Authorize(_ context.Context, req *GrantRequest) error {
	c := req.Client
	if req.GrantType != "" {
		grants := c.GrantTypes
		if len(grants) == 0 {
			grants = []string{GrantAuthorizationCode, GrantRefreshToken}
		}
		if !slices.Contains(grants, req.GrantType) {
			return &Error{Code: UnauthorizedClient, Description: "grant type not allowed for this client"}
		}
	}
	if req.ResponseType != "" {
		types := c.ResponseTypes
		if len(types) == 0 {
			types = []string{"code"}
		}
		if !slices.Contains(types, req.ResponseType) {
			return &Error{Code: UnauthorizedClient, Description: "response type not allowed for this client"}
		}
	}
	if len(c.Scope) > 0 {
		for _, s := range req.Scope {
			if !slices.Contains(c.Scope, s) {
				return &Error{Code: InvalidScope, Description: fmt.Sprintf("scope %q not allowed for this client", s)}
			}
		}
	}
	// PKCE (RFC 7636) is the only protection a public client has against
	// code interception.
	if req.ResponseType != "" && c.Public() && req.CodeChallengeMethod == "" {
		return &Error{Code: InvalidRequest, Description: "code_challenge is required for public clients"}
	}
	if req.Audience != "" && req.Audience != c.ID {
		return &Error{Code: InvalidRequest, Description: "audience not allowed for this client"}
	}
	if req.GrantType == GrantTokenExchange && req.SubjectTokenType != TokenTypeAccessToken && req.SubjectTokenType != TokenTypeJWT {
		return &Error{Code: InvalidRequest, Description: "subject_token_type not allowed"}
	}
	return nil
}

// KeyManager manages signing keys. Athens provides RotatingKeyManager;
// consumers may supply their own.
type KeyManager interface {
	CurrentKey(ctx context.Context) (kid string, key crypto.Signer, err error)
	PublicKeys(ctx context.Context) ([]PublicKey, error)
}

// PublicKey is a public key entry served on the JWKS endpoint.
type PublicKey struct {
	KID       string
	Algorithm string
	Key       crypto.PublicKey
	ExpiresAt time.Time
}

// KeySet turns the keys a KeyManager publishes into the map that
// TokenValidator.Validate takes.
func KeySet(pubs []PublicKey) map[string]crypto.PublicKey {
	keys := make(map[string]crypto.PublicKey, len(pubs))
	for _, pub := range pubs {
		keys[pub.KID] = pub.Key
	}
	return keys
}

// User is an Athens-managed user account. Athens assigns its own subject
// identifier and tracks which upstream connections are linked.
type User struct {
	Subject     string
	Claims      map[string]any
	Connections map[string]string // connection name -> upstream subject
}

// UserStore manages user accounts. Athens calls GetOrCreateUser during
// the callback flow; the implementation controls the merge policy
// (e.g. match by verified email across connections).
//
// Note that we read the returned User after the call returns, so an
// implementation that keeps mutating the same value under its lock must
// hand out a copy.
type UserStore interface {
	GetOrCreateUser(ctx context.Context, connection string, upstreamSubject string, claims map[string]any) (*User, error)
	GetUser(ctx context.Context, subject string) (*User, error)
}

// Store is the backing store for Athens' internal state.
// Device code support is optional; implement DeviceCodeStore as well to
// enable it.
type Store interface {
	CodeStore
	TokenStatusStore
	AuthSessionStore
	UserStore
}

// AuthCode is an authorization code issued during the authorization flow.
type AuthCode struct {
	Code                string
	ClientID            string
	Subject             string
	Scope               []string
	RedirectURI         string
	Nonce               string
	ExpiresAt           time.Time
	PKCEChallenge       string
	PKCEChallengeMethod string
}

// CodeStore persists and redeems authorization codes.
type CodeStore interface {
	SaveCode(ctx context.Context, code *AuthCode) error
	// RedeemCode returns the code and deletes it, so that a second call
	// with the same code fails. We check ExpiresAt ourselves, but an
	// implementation is free to drop expired codes too.
	RedeemCode(ctx context.Context, code string) (*AuthCode, error)
}

// TokenRecord describes an issued token.
//
// The access token and the ID token issued with it share one record. The
// refresh token gets its own, so that rotating it doesn't revoke the
// access token that is still in use.
type TokenRecord struct {
	TokenID  string
	Subject  string
	ClientID string
	Scope    []string
	Grant    string
	// Use is the token's role: TokenUseAccess or TokenUseRefresh.
	Use      string
	IssuedAt time.Time
	Revoked  bool
}

// TokenStatusStore tracks issued tokens and their revocation state.
// Every token issuance registers a record before the token is returned
// to the client, which means that a token we failed to register is never
// handed out.
type TokenStatusStore interface {
	RegisterToken(ctx context.Context, record *TokenRecord) error
	RevokeToken(ctx context.Context, tokenID string) error
	// IsRevoked reports whether the token was revoked. If it returns an
	// error, we refuse the token rather than assume it wasn't.
	IsRevoked(ctx context.Context, tokenID string) (bool, error)
}

// PendingAuth is the state Athens persists between redirecting the user
// to an upstream connector and handling the callback.
type PendingAuth struct {
	State               string
	Connection          string
	ClientID            string
	RedirectURI         string
	ResponseType        string
	ResponseMode        ResponseMode
	Scope               []string
	ClientState         string
	Nonce               string
	PKCEChallenge       string
	PKCEChallengeMethod string
	ExpiresAt           time.Time
}

// AuthSessionStore persists pending authorization sessions.
type AuthSessionStore interface {
	SavePendingAuth(ctx context.Context, auth *PendingAuth) error
	// GetPendingAuth returns the session and deletes it, so that a
	// callback cannot be replayed. Athens checks ExpiresAt itself.
	GetPendingAuth(ctx context.Context, state string) (*PendingAuth, error)
}

// DeviceAuth is a pending device authorization (RFC 8628).
type DeviceAuth struct {
	DeviceCode string
	UserCode   string
	ClientID   string
	Scope      []string
	ExpiresAt  time.Time
	// Interval is the polling interval, in seconds, that the client was
	// told to respect.
	Interval int

	// LastPolledAt is when the client last polled the token endpoint with
	// this device code. We update it through SaveDeviceAuth.
	LastPolledAt time.Time
	Subject      string
	Approved     bool
}

// DeviceCodeStore persists device authorization state. Implement this
// on your Store to enable the device code flow (RFC 8628), and set
// Server.DeviceVerificationURI to the page where users enter the code.
type DeviceCodeStore interface {
	// SaveDeviceAuth creates or replaces the record keyed by DeviceCode.
	// It must fail if a different record already uses the same UserCode.
	//
	// Note that we call this on every poll, with the record we just read,
	// to update LastPolledAt and Interval. If an approval landed in
	// between, it must survive, so implementations should update those
	// two fields rather than overwrite Approved and Subject.
	SaveDeviceAuth(ctx context.Context, auth *DeviceAuth) error
	GetDeviceAuth(ctx context.Context, deviceCode string) (*DeviceAuth, error)
	GetDeviceAuthByUserCode(ctx context.Context, userCode string) (*DeviceAuth, error)
	// ApproveDeviceAuth is called by the application's verification page
	// once the user has approved the code.
	ApproveDeviceAuth(ctx context.Context, userCode string, subject string) error
	// DeleteDeviceAuth removes the record. We call it before issuing
	// tokens, so that a device code is redeemed at most once.
	DeleteDeviceAuth(ctx context.Context, deviceCode string) error
}
