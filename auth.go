// Copyright Franklin "Snaipe" Mathieu.
//
// Use of this source code is governed by the MIT license that can be
// found in the LICENSE file.

// Package athens is a framework for building OpenID Connect and OAuth 2.0
// authorization servers. It implements the protocol endpoints and leaves
// every deployment decision to the application: where users come from
// (Connector), what tokens look like (TokenMinter), which clients may do
// what (Policy), how keys rotate (KeyManager) and where state lives
// (Store).
//
// A Server is a plain struct. Fill in its fields and call Handler or Serve.
package athens

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"slices"
	"time"
)

// ConnectorConfig associates a connector with the display metadata the
// application's login page needs.
type ConnectorConfig struct {
	// ID is the value a client passes as the "connection" parameter of
	// the authorization request to select this connector.
	ID string
	// Name is a human-readable label for the login page.
	Name string
	// Icon is an optional icon URL for the login page.
	Icon string
	// Connector authenticates users against the upstream provider.
	Connector Connector
}

// Connector authenticates users via an external identity provider.
// Implementations use only standard library types so that connector
// modules need not depend on Athens.
type Connector interface {
	// AuthURL returns the URL to redirect the user to for authentication.
	// callbackURL is Athens' callback endpoint; the upstream provider must
	// redirect back to it. state is an opaque token that must be forwarded
	// as the "state" parameter in the upstream authorization request.
	// The connector uses its own configured scopes for the upstream request;
	// the client's requested scopes are Athens' concern, not the connector's.
	AuthURL(callbackURL string, state string) (string, error)

	// Exchange trades an authorization code from the upstream provider for
	// a user identity. It returns the upstream subject identifier and a
	// claims map. callbackURL must match the value used in AuthURL.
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

// ClaimTokenUse is the claim Athens adds to every token it mints to record
// the token's role, so that an ID token cannot be presented as an access
// token or an access token as a refresh token. Minters must round-trip it
// like any other claim; a minter that drops it fails validation closed.
const ClaimTokenUse = "token_use"

// Values of the ClaimTokenUse claim.
const (
	TokenUseAccess  = "access"
	TokenUseID      = "id"
	TokenUseRefresh = "refresh"
)

// TokenMinter produces one token from a claims map. Implementations use
// only standard library types so that minter modules need not depend on
// Athens.
//
// kid identifies key in the server's JWKS; a minter whose format has a
// key identifier (the JOSE kid header) records it so verifiers can pick
// the right key after a rotation. tokenType is the token type URI being
// minted: TokenTypeAccessToken, TokenTypeIDToken or TokenTypeRefreshToken
// for the server's own issuance, or the requested_token_type of a token
// exchange. A minter that implements TokenTyper reports the URI of what
// it actually issued.
type TokenMinter interface {
	Mint(ctx context.Context, kid string, key crypto.Signer, tokenType string, claims map[string]any) (token string, ttl time.Duration, err error)
}

// TokenTyper is optionally implemented by a TokenMinter to name the token
// type URI of the tokens it issues, reported as issued_token_type in token
// exchange responses. When absent, the requested type is reported.
type TokenTyper interface {
	TokenTypeURI() string
}

// TokenValidator parses and verifies a token previously issued by a
// TokenMinter, returning its claims. keys are the server's current public
// keys by key identifier, the same identifiers Mint was given; a
// validator whose format records one selects that key and otherwise
// tries each. Formats that need no key ignore the map.
//
// For a token that is not of the validator's format, or that it did not
// issue, Validate returns an error that IsUnknownToken recognises. Any
// other error means the token is of its format and failed verification,
// which a chain of validators must not mistake for "try the next one".
type TokenValidator interface {
	Validate(ctx context.Context, keys map[string]crypto.PublicKey, token string) (map[string]any, error)
}

// SubjectTokenValidator verifies a token issued by another server, for the
// token exchange grant (RFC 8693). It obtains the issuer's keys itself.
type SubjectTokenValidator interface {
	ValidateSubjectToken(ctx context.Context, token string) (map[string]any, error)
}

// ExchangeGuard decides whether a token exchange may proceed based on
// properties of the token format (for example, a biscuit minter rejects
// attenuated tokens). Set it on Server.ExchangeGuard. When nil, the
// requested scope must be a subset of the subject token's scope.
//
// Client policy (which clients may exchange, for which audiences) is the
// Policy's job, not the guard's.
type ExchangeGuard interface {
	CanExchange(ctx context.Context, token string, requestedScope []string, grantedScope []string) error
}

// IsUnknownToken reports whether err, or an error it wraps, says the
// token was not the implementation's to handle: an error with a
// TokenUnknown method returning true. The method rather than a sentinel
// value lets minters in other modules report it without importing
// Athens, as net.Error reports a timeout.
func IsUnknownToken(err error) bool {
	u, ok := errors.AsType[interface {
		error
		TokenUnknown() bool
	}](err)
	return ok && u.TokenUnknown()
}

// UnknownToken wraps err as an unknown-token error, for implementations
// that import Athens anyway. Others declare their own error type with a
// TokenUnknown method.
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

// TokenRevoker is optionally implemented by minters whose tokens can be
// invalidated at the source (the opaque minter deletes the record). Athens
// calls it when a refresh token is rotated or revoked.
type TokenRevoker interface {
	// Revoke invalidates the token at the source. For a token the
	// implementation did not issue or has already deleted it returns an
	// error that IsUnknownToken recognises.
	Revoke(ctx context.Context, token string) error
}

// MultiValidator tries each validator in order and returns the first
// successful result. When every member reports the token as not its own,
// so does the returned error; when a member recognised the token and
// refused it, that refusal is the error. It revokes through the member
// that issued the token.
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

// Revoke implements TokenRevoker: the first member that knows the token
// revokes it. When none does, the error says the token is unknown.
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

// RoutingMinter dispatches to different minters by requested token type
// URI or by the presence of specific claims, so that one server can hand
// out JWTs to one audience and biscuits to another.
//
// Routing order:
//  1. If tokenType matches a key in URIs, use that minter.
//  2. Otherwise, the first ClaimRoute whose claim is present selects the
//     minter registered under its URI.
//  3. Otherwise, Default.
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

// Validate implements TokenValidator: the minters in URIs are tried in
// URI order, each once, then Default.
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
// Optional: when unset, Athens serves the user's claims from the Store
// filtered by the token's scope.
type UserInfoProvider interface {
	UserInfo(ctx context.Context, subject string, scope []string) (map[string]any, error)
}

// Client is a registered OAuth 2.0 client. Its policy fields are enforced
// by DefaultPolicy; a custom Policy may interpret them differently.
type Client struct {
	ID string
	// Secret is the client secret for confidential clients. How it is
	// stored and compared is the ClientStore's decision (ValidateSecret).
	Secret string
	// RegistrationToken is the RFC 7592 registration access token that
	// lets the client manage its own registration. Empty disables
	// self-management. It is compared in constant time against the
	// bearer token presented on the registration endpoint.
	RegistrationToken string
	// RedirectURIs are the exact redirect URIs the client may use.
	RedirectURIs []string
	// GrantTypes lists the grant_type values the client may use. Empty
	// means authorization_code and refresh_token (the RFC 7591 default).
	GrantTypes []string
	// ResponseTypes lists the response_type values the client may use.
	// Empty means "code".
	ResponseTypes []string
	// Scope lists the scopes the client may request. Empty means any.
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
	// GetClient returns the client with the given ID, or an error when
	// it does not exist.
	GetClient(ctx context.Context, id string) (*Client, error)
	// ValidateSecret checks a presented secret against the client's. It is
	// only called for confidential clients. Implementations must compare
	// in constant time and must refuse an empty secret, or a client
	// registered without one becomes public without being marked so.
	ValidateSecret(ctx context.Context, client *Client, secret string) error
}

// ClientRegistrar extends ClientStore with dynamic client registration
// (RFC 7591) and management (RFC 7592). When Server.Clients implements it,
// the registration endpoints are served.
type ClientRegistrar interface {
	ClientStore
	// RegisterClient creates a client from the submitted metadata.
	// initialAccessToken is the bearer token presented with the request,
	// or "" when none was: the registrar decides whether registration is
	// open or requires one, and returns an *Error to refuse.
	RegisterClient(ctx context.Context, initialAccessToken string, meta *ClientMetadata) (*Client, error)
	UpdateClient(ctx context.Context, id string, meta *ClientMetadata) (*Client, error)
	DeleteClient(ctx context.Context, id string) error
}

// ClientMetadata is the metadata submitted during dynamic client
// registration (RFC 7591) and updates (RFC 7592).
type ClientMetadata struct {
	// ClientID is set in RFC 7592 update requests and must match the
	// registration being updated; it is ignored on registration.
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

// GrantRequest describes what a client is asking for. The Policy sees it
// before any code or token is issued.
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
	// refresh_token and token exchange grants; nil otherwise. Athens has
	// already checked that Scope is a subset of it.
	GrantedScope []string
	// Audience is the requested audience of a token exchange, "" when
	// none was requested.
	Audience string
	// SubjectTokenType is the subject_token_type URI of a token exchange,
	// "" when the client sent none.
	SubjectTokenType string
	// CodeChallengeMethod is the PKCE method of an authorization request,
	// "" when the client sent no code_challenge.
	CodeChallengeMethod string
	// SubjectClaims are the verified claims of the subject token of a
	// token exchange; nil for other grants. A policy that must know which
	// audience or issuer the subject token was for reads them here.
	SubjectClaims map[string]any
}

// Policy decides what a client may do. Athens consults it at the
// authorization endpoint and before every token issuance. Returning an
// *Error sets the response; any other error is answered as
// unauthorized_client.
type Policy interface {
	Authorize(ctx context.Context, req *GrantRequest) error
}

// DefaultPolicy is the specification-following policy Server uses when
// Policy is nil. It enforces the Client's own fields (GrantTypes,
// ResponseTypes, Scope, with the documented defaults for empty lists),
// requires PKCE from public clients, allows only the client's own ID as a
// token exchange audience and only access tokens (TokenTypeAccessToken,
// TokenTypeJWT) as subject tokens. A deployment that must talk to a peer
// which breaks one of these rules writes a Policy that relaxes it; the
// rules Athens keeps regardless are the ones whose relaxation would harm
// another party.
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

// KeyManager supplies the current signing key and the public key set
// served on the JWKS endpoint. RotatingKeyManager is the provided
// implementation.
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

// User is an Athens-managed user account. Athens assigns its own subject
// identifier and tracks which upstream connections are linked.
type User struct {
	Subject     string
	Claims      map[string]any
	Connections map[string]string // connection name -> upstream subject
}

// UserStore manages user accounts. Athens calls GetOrCreateUser during
// the callback flow; the implementation controls the merge policy
// (for example, match by verified email across connections). The returned
// User is read by Athens after the call returns, so an implementation
// that keeps mutating the same value must hand out a copy.
type UserStore interface {
	GetOrCreateUser(ctx context.Context, connection string, upstreamSubject string, claims map[string]any) (*User, error)
	GetUser(ctx context.Context, subject string) (*User, error)
}

// Store is the backing store for Athens' internal state. Device code
// support is optional: implement DeviceCodeStore as well to enable it.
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
	// with the same code fails. Athens checks ExpiresAt itself, but an
	// implementation may also drop expired codes.
	RedeemCode(ctx context.Context, code string) (*AuthCode, error)
}

// TokenRecord describes an issued token. An access token and the ID token
// issued with it share one record; a refresh token has its own, so that
// rotating it never revokes the access token still in use.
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

// TokenStatusStore tracks issued tokens and their revocation state. Every
// issuance registers a record before the token is returned to the client,
// so a token that could not be registered is never handed out.
type TokenStatusStore interface {
	RegisterToken(ctx context.Context, record *TokenRecord) error
	RevokeToken(ctx context.Context, tokenID string) error
	// IsRevoked reports whether the token was revoked. An error is
	// treated as "unknown" and the token is refused, never accepted.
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
	// Interval is the minimum polling interval in seconds the client was
	// told to respect.
	Interval int
	// LastPolledAt is when the client last polled the token endpoint with
	// this device code; Athens updates it through SaveDeviceAuth.
	LastPolledAt time.Time
	Subject      string
	Approved     bool
}

// DeviceCodeStore persists device authorization state. Implement it on
// your Store to enable the device code flow (RFC 8628), and set
// Server.DeviceVerificationURI to the page where users enter the code.
type DeviceCodeStore interface {
	// SaveDeviceAuth creates or replaces the record keyed by DeviceCode.
	// It must fail when a different record already uses the same UserCode.
	// Athens calls it on every poll to record LastPolledAt and Interval
	// with the record it read; an approval that landed in between must
	// survive, so implementations update those two fields rather than
	// overwrite Approved and Subject.
	SaveDeviceAuth(ctx context.Context, auth *DeviceAuth) error
	GetDeviceAuth(ctx context.Context, deviceCode string) (*DeviceAuth, error)
	GetDeviceAuthByUserCode(ctx context.Context, userCode string) (*DeviceAuth, error)
	// ApproveDeviceAuth is called by the application's verification page
	// once the user has approved the code.
	ApproveDeviceAuth(ctx context.Context, userCode string, subject string) error
	// DeleteDeviceAuth removes the record; Athens calls it before issuing
	// tokens so a device code is redeemed at most once.
	DeleteDeviceAuth(ctx context.Context, deviceCode string) error
}
