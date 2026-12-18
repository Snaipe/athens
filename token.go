// Copyright Franklin "Snaipe" Mathieu.
//
// Use of this source code is governed by the MIT license that can be
// found in the LICENSE file.

package athens

import (
	"context"
	"fmt"
	"net/http"
	"time"
)

// tokenResponse is the token endpoint's success body (RFC 6749 §5.1,
// OpenID Connect Core §3.1.3.3, RFC 8693 §2.2.1).
type tokenResponse struct {
	AccessToken     string `json:"access_token"`
	TokenType       string `json:"token_type"`
	ExpiresIn       int    `json:"expires_in,omitempty"`
	Scope           string `json:"scope,omitempty"`
	IDToken         string `json:"id_token,omitempty"`
	RefreshToken    string `json:"refresh_token,omitempty"`
	IssuedTokenType string `json:"issued_token_type,omitempty"`
}

func (s *Server) postToken(resp http.ResponseWriter, req *http.Request) error {
	if err := req.ParseForm(); err != nil {
		return &Error{Code: InvalidRequest, Description: "malformed request body", Cause: err}
	}
	client, err := s.authenticateClient(req)
	if err != nil {
		return err
	}

	grant := req.Form.Get("grant_type")
	var set *tokenResponse
	switch grant {
	case GrantAuthorizationCode:
		set, err = s.authorizationCodeGrant(req, client)
	case GrantRefreshToken:
		set, err = s.refreshTokenGrant(req, client)
	case GrantClientCredentials:
		set, err = s.clientCredentialsGrant(req, client)
	case GrantDeviceCode:
		set, err = s.deviceCodeGrant(req, client)
	case GrantTokenExchange:
		set, err = s.tokenExchangeGrant(req, client)
	default:
		return &Error{Code: UnsupportedGrantType}
	}
	if err != nil {
		return err
	}
	return writeSensitiveJSON(resp, req, http.StatusOK, set)
}

func (s *Server) authorizationCodeGrant(req *http.Request, client *Client) (*tokenResponse, error) {
	authCode, err := s.Store.RedeemCode(req.Context(), req.Form.Get("code"))
	if err != nil || time.Now().After(authCode.ExpiresAt) {
		return nil, &Error{Code: InvalidGrant, Description: "invalid or expired authorization code", Cause: err}
	}
	if authCode.ClientID != client.ID {
		return nil, &Error{Code: InvalidGrant, Description: "client mismatch"}
	}
	if authCode.RedirectURI != req.Form.Get("redirect_uri") {
		return nil, &Error{Code: InvalidGrant, Description: "redirect_uri mismatch"}
	}
	if authCode.PKCEChallenge != "" {
		verifier := req.Form.Get("code_verifier")
		if verifier == "" {
			return nil, &Error{Code: InvalidGrant, Description: "code_verifier required"}
		}
		if !verifyPKCE(authCode.PKCEChallenge, authCode.PKCEChallengeMethod, verifier) {
			return nil, &Error{Code: InvalidGrant, Description: "PKCE verification failed"}
		}
	}
	if err := s.authorize(req.Context(), &GrantRequest{Client: client, GrantType: GrantAuthorizationCode, Scope: authCode.Scope}); err != nil {
		return nil, err
	}
	return s.issue(req.Context(), issuance{
		client:  client,
		subject: authCode.Subject,
		scope:   authCode.Scope,
		nonce:   authCode.Nonce,
		grant:   GrantAuthorizationCode,
	})
}

// refreshTokenGrant rotates the refresh token.
//
// We revoke the presented token before issuing the new one, so that two
// requests replaying the same refresh token can't both succeed (RFC 9700
// §4.14.2). The price is that if we then fail to issue, the client has to
// log in again. That's the lesser harm.
func (s *Server) refreshTokenGrant(req *http.Request, client *Client) (*tokenResponse, error) {
	if s.RefreshTokens == nil {
		return nil, &Error{Code: UnsupportedGrantType}
	}
	refreshToken := req.Form.Get("refresh_token")
	info, _, err := s.validate(req.Context(), TokenUseRefresh, refreshToken)
	if err != nil {
		return nil, &Error{Code: InvalidGrant, Description: "invalid refresh token", Cause: err}
	}
	if info.Audience != client.ID {
		return nil, &Error{Code: InvalidGrant, Description: "client mismatch"}
	}
	if err := s.checkRevoked(req.Context(), info); err != nil {
		return nil, err
	}

	scope := info.Scope
	if requested := splitScope(req.Form.Get("scope")); len(requested) > 0 {
		// The new scope may not exceed the original grant (RFC 6749 §6).
		if extra, ok := subsetOf(requested, info.Scope); !ok {
			return nil, &Error{Code: InvalidScope, Description: fmt.Sprintf("scope %q was not granted", extra)}
		}
		scope = requested
	}
	if err := s.authorize(req.Context(), &GrantRequest{Client: client, GrantType: GrantRefreshToken, Scope: scope, GrantedScope: info.Scope}); err != nil {
		return nil, err
	}

	if info.TokenID != "" {
		if err := s.Store.RevokeToken(req.Context(), info.TokenID); err != nil {
			return nil, serverError(fmt.Errorf("revoking rotated refresh token %s: %w", info.TokenID, err))
		}
	}
	if err := s.revokeAtSource(req.Context(), TokenUseRefresh, refreshToken); err != nil {
		return nil, serverError(err)
	}
	return s.issue(req.Context(), issuance{
		client:  client,
		subject: info.Subject,
		scope:   scope,
		grant:   GrantRefreshToken,
		// The new refresh token keeps the original grant. Otherwise,
		// narrowing the access token's scope would strand the client
		// (RFC 6749 §6).
		refreshScope: info.Scope,
	})
}

func (s *Server) clientCredentialsGrant(req *http.Request, client *Client) (*tokenResponse, error) {
	if client.Public() {
		return nil, &Error{Code: UnauthorizedClient, Description: "public clients cannot use client_credentials"}
	}
	scope := splitScope(req.Form.Get("scope"))
	if err := s.authorize(req.Context(), &GrantRequest{Client: client, GrantType: GrantClientCredentials, Scope: scope}); err != nil {
		return nil, err
	}
	return s.issue(req.Context(), issuance{
		client:   client,
		subject:  client.ID,
		scope:    scope,
		grant:    GrantClientCredentials,
		userless: true,
	})
}

func (s *Server) deviceCodeGrant(req *http.Request, client *Client) (*tokenResponse, error) {
	dcs, ok := s.deviceStore()
	if !ok {
		return nil, &Error{Code: UnsupportedGrantType}
	}
	deviceCode := req.Form.Get("device_code")
	if deviceCode == "" {
		return nil, &Error{Code: InvalidRequest, Description: "device_code required"}
	}
	auth, err := dcs.GetDeviceAuth(req.Context(), deviceCode)
	if err != nil {
		return nil, &Error{Code: InvalidGrant, Cause: err}
	}
	if auth.ClientID != client.ID {
		return nil, &Error{Code: InvalidGrant, Description: "client mismatch"}
	}
	now := time.Now()
	if now.After(auth.ExpiresAt) {
		return nil, &Error{Code: ExpiredToken}
	}

	// Clients polling faster than the interval are told to slow down,
	// and the interval they must respect grows (RFC 8628 §3.5).
	tooSoon := !auth.LastPolledAt.IsZero() && now.Sub(auth.LastPolledAt) < time.Duration(auth.Interval)*time.Second
	auth.LastPolledAt = now
	if tooSoon {
		auth.Interval += int(devicePollInterval.Seconds())
	}
	if err := dcs.SaveDeviceAuth(req.Context(), auth); err != nil {
		return nil, serverError(fmt.Errorf("recording device poll: %w", err))
	}
	if tooSoon {
		return nil, &Error{Code: SlowDown}
	}
	if !auth.Approved {
		return nil, &Error{Code: AuthorizationPending}
	}

	if err := s.authorize(req.Context(), &GrantRequest{Client: client, GrantType: GrantDeviceCode, Scope: auth.Scope}); err != nil {
		return nil, err
	}
	// Consume the code before issuing. If issuance fails, the device just
	// restarts the flow, whereas a code that outlives its tokens could be
	// replayed.
	if err := dcs.DeleteDeviceAuth(req.Context(), deviceCode); err != nil {
		return nil, serverError(fmt.Errorf("consuming device code: %w", err))
	}
	return s.issue(req.Context(), issuance{
		client:  client,
		subject: auth.Subject,
		scope:   auth.Scope,
		grant:   GrantDeviceCode,
	})
}

func (s *Server) tokenExchangeGrant(req *http.Request, client *Client) (*tokenResponse, error) {
	if s.ExchangeValidator == nil {
		return nil, &Error{Code: UnsupportedGrantType}
	}
	subjectToken := req.Form.Get("subject_token")
	if subjectToken == "" {
		return nil, &Error{Code: InvalidRequest, Description: "subject_token required"}
	}
	claims, err := s.ExchangeValidator.ValidateSubjectToken(req.Context(), subjectToken)
	if err != nil {
		return nil, &Error{Code: InvalidGrant, Description: "invalid subject_token", Cause: err}
	}
	info := extractTokenInfo(claims)
	if err := s.checkRevoked(req.Context(), info); err != nil {
		return nil, err
	}

	scope := info.Scope
	if requested := splitScope(req.Form.Get("scope")); len(requested) > 0 {
		// The exchanged token carries no more than the subject token did
		// (RFC 8693 §2.1). The guard adds format checks on top of this; it
		// never replaces it.
		if extra, ok := subsetOf(requested, info.Scope); !ok {
			return nil, &Error{Code: InvalidScope, Description: fmt.Sprintf("scope %q not in subject token", extra)}
		}
		scope = requested
	}
	if s.ExchangeGuard != nil {
		if err := s.ExchangeGuard.CanExchange(req.Context(), subjectToken, scope, info.Scope); err != nil {
			return nil, &Error{Code: InvalidGrant, Description: err.Error()}
		}
	}

	audience := req.Form.Get("audience")
	if err := s.authorize(req.Context(), &GrantRequest{
		Client:           client,
		GrantType:        GrantTokenExchange,
		Scope:            scope,
		GrantedScope:     info.Scope,
		Audience:         audience,
		SubjectTokenType: req.Form.Get("subject_token_type"),
		SubjectClaims:    claims,
	}); err != nil {
		return nil, err
	}
	if audience == "" {
		audience = client.ID
	}

	requestedType := req.Form.Get("requested_token_type")
	if requestedType == "" {
		requestedType = TokenTypeAccessToken
	}

	// Pass through the form parameters the application asked for as
	// claims, so minters can route on them and include them. Never under
	// a reserved claim name, though.
	extra := map[string]any{}
	for _, name := range s.ExchangeClaims {
		if v := req.Form.Get(name); v != "" && !reservedClaims[name] {
			extra[name] = v
		}
	}

	return s.issue(req.Context(), issuance{
		client:    client,
		subject:   info.Subject,
		scope:     scope,
		grant:     GrantTokenExchange,
		audience:  audience,
		extra:     extra,
		tokenType: requestedType,
		userless:  true,
	})
}

// issuance is everything that issue needs to mint a token response.
type issuance struct {
	client  *Client
	subject string
	scope   []string
	nonce   string
	grant   string
	// audience, if set, overrides the client ID as the token audience.
	audience string
	// extra claims. These are added before the reserved ones, so they
	// can't override them.
	extra map[string]any
	// userless is set for client credentials and token exchange. We then
	// add no user claims, and mint no ID or refresh token.
	userless bool
	// tokenType, if set, mints exactly one token of that type URI instead
	// of the access/ID/refresh set. Token exchange uses this.
	tokenType string
	// refreshScope, if set, is the scope of the refresh token instead of
	// scope. Refresh rotation after a narrowing uses this.
	refreshScope []string
}

// issue mints the tokens and registers them. We only return them once
// they are registered, because a token the store doesn't know about
// could never be revoked.
func (s *Server) issue(ctx context.Context, iss issuance) (*tokenResponse, error) {
	var userClaims map[string]any
	if !iss.userless {
		user, err := s.Store.GetUser(ctx, iss.subject)
		if err != nil {
			return nil, serverError(fmt.Errorf("loading user %s: %w", iss.subject, err))
		}
		userClaims = filterClaims(user.Claims, iss.scope)
	}

	kid, key, err := s.Keys.CurrentKey(ctx)
	if err != nil {
		return nil, serverError(fmt.Errorf("loading signing key: %w", err))
	}
	tokenID, err := generateToken()
	if err != nil {
		return nil, serverError(err)
	}

	audience := iss.audience
	if audience == "" {
		audience = iss.client.ID
	}
	base := map[string]any{}
	for k, v := range iss.extra {
		base[k] = v
	}
	for k, v := range userClaims {
		base[k] = v
	}
	base["jti"] = tokenID
	base["sub"] = iss.subject
	base["aud"] = audience
	base["client_id"] = iss.client.ID // RFC 9068 §2.2: who the token was issued to
	base["scope"] = iss.scope
	if iss.nonce != "" {
		base["nonce"] = iss.nonce
	}
	claimsFor := func(use string, tokenID string, scope []string) map[string]any {
		claims := make(map[string]any, len(base)+1)
		for k, v := range base {
			claims[k] = v
		}
		claims[ClaimTokenUse] = use
		claims["jti"] = tokenID
		claims["scope"] = scope
		return claims
	}
	records := []*TokenRecord{{
		TokenID: tokenID, Subject: iss.subject, ClientID: iss.client.ID,
		Scope: iss.scope, Grant: iss.grant, Use: TokenUseAccess, IssuedAt: time.Now(),
	}}

	set := &tokenResponse{TokenType: "Bearer", Scope: joinScope(iss.scope)}

	if iss.tokenType != "" {
		use, minter, err := s.minterForType(iss.tokenType)
		if err != nil {
			return nil, err
		}
		token, ttl, err := minter.Mint(ctx, kid, key, iss.tokenType, claimsFor(use, tokenID, iss.scope))
		if err != nil {
			return nil, serverError(fmt.Errorf("minting %s: %w", iss.tokenType, err))
		}
		set.AccessToken = token
		if ttl != NoExpiry {
			set.ExpiresIn = expiresIn(ttl)
		}
		set.IssuedTokenType = iss.tokenType
		if t, ok := minter.(TokenTyper); ok {
			set.IssuedTokenType = t.TokenTypeURI()
		}
	} else {
		token, ttl, err := s.AccessTokens.Mint(ctx, kid, key, TokenTypeAccessToken, claimsFor(TokenUseAccess, tokenID, iss.scope))
		if err != nil {
			return nil, serverError(fmt.Errorf("minting access token: %w", err))
		}
		set.AccessToken = token
		if ttl != NoExpiry {
			set.ExpiresIn = expiresIn(ttl)
		}

		if !iss.userless && s.IDTokens != nil && containsScope(iss.scope, "openid") {
			token, _, err := s.IDTokens.Mint(ctx, kid, key, TokenTypeIDToken, claimsFor(TokenUseID, tokenID, iss.scope))
			if err != nil {
				return nil, serverError(fmt.Errorf("minting ID token: %w", err))
			}
			set.IDToken = token
		}
		refreshScope := iss.refreshScope
		if refreshScope == nil {
			refreshScope = iss.scope
		}
		if !iss.userless && s.RefreshTokens != nil && containsScope(refreshScope, "offline_access") {
			// The refresh token gets its own record. Otherwise, revoking it
			// on rotation would also revoke the access token still in use.
			refreshID, err := generateToken()
			if err != nil {
				return nil, serverError(err)
			}
			token, _, err := s.RefreshTokens.Mint(ctx, kid, key, TokenTypeRefreshToken, claimsFor(TokenUseRefresh, refreshID, refreshScope))
			if err != nil {
				return nil, serverError(fmt.Errorf("minting refresh token: %w", err))
			}
			set.RefreshToken = token
			records = append(records, &TokenRecord{
				TokenID: refreshID, Subject: iss.subject, ClientID: iss.client.ID,
				Scope: refreshScope, Grant: iss.grant, Use: TokenUseRefresh, IssuedAt: time.Now(),
			})
		}
	}

	for _, record := range records {
		if err := s.Store.RegisterToken(ctx, record); err != nil {
			return nil, serverError(fmt.Errorf("registering token %s: %w", record.TokenID, err))
		}
	}
	return set, nil
}

// expiresIn turns the lifetime a minter returned into the expires_in
// value of the token response.
//
// A minter that returns no lifetime is broken, and we panic rather than
// mint tokens with a lifetime we don't know. Note that expires_in is a
// whole number of seconds, so we round up: a token that lives half a
// second expires in one second, never in zero.
func expiresIn(ttl time.Duration) int {
	if ttl <= 0 {
		panic(fmt.Sprintf("athens: minter returned a token lifetime of %v", ttl))
	}
	return int((ttl + time.Second - 1) / time.Second)
}

// minterForType picks the minter and the token use for the requested
// token type URI of a token exchange.
func (s *Server) minterForType(uri string) (string, TokenMinter, error) {
	var use string
	var minter TokenMinter
	switch uri {
	case TokenTypeAccessToken, TokenTypeJWT:
		use, minter = TokenUseAccess, s.AccessTokens
	case TokenTypeIDToken:
		use, minter = TokenUseID, s.IDTokens
	case TokenTypeRefreshToken:
		use, minter = TokenUseRefresh, s.RefreshTokens
	default:
		// Application-defined URIs go to AccessTokens, which is expected
		// to be a RoutingMinter in that case.
		use, minter = TokenUseAccess, s.AccessTokens
	}
	if minter == nil {
		return "", nil, &Error{Code: InvalidRequest, Description: "unsupported requested_token_type"}
	}
	return use, minter, nil
}
