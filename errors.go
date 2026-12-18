// Copyright Franklin "Snaipe" Mathieu.
//
// Use of this source code is governed by the MIT license that can be
// found in the LICENSE file.

package athens

import (
	"net/http"
	"net/url"
)

// ErrorCode is an OAuth 2.0 error code, sent as the "error" member of an
// error response (RFC 6749 §5.2, RFC 8628 §3.5).
type ErrorCode string

const (
	InvalidRequest          ErrorCode = "invalid_request"
	UnauthorizedClient      ErrorCode = "unauthorized_client"
	AccessDenied            ErrorCode = "access_denied"
	UnsupportedResponseType ErrorCode = "unsupported_response_type"
	InvalidScope            ErrorCode = "invalid_scope"
	ServerError             ErrorCode = "server_error"
	UnsupportedGrantType    ErrorCode = "unsupported_grant_type"
	InvalidGrant            ErrorCode = "invalid_grant"
	InvalidClient           ErrorCode = "invalid_client"
	AuthorizationPending    ErrorCode = "authorization_pending"
	SlowDown                ErrorCode = "slow_down"
	ExpiredToken            ErrorCode = "expired_token"
	// InvalidToken is the bearer-token error of RFC 6750 §3.1.
	InvalidToken ErrorCode = "invalid_token"
	// InvalidRedirectURI is the registration error of RFC 7591 §3.2.2.
	InvalidRedirectURI ErrorCode = "invalid_redirect_uri"
)

// ResponseMode is how the authorization endpoint returns its result to
// the client's redirect URI (OAuth 2.0 Multiple Response Type Encoding
// Practices).
type ResponseMode string

const (
	ResponseQuery    ResponseMode = "query"
	ResponseFragment ResponseMode = "fragment"
)

// Error is an OAuth 2.0 error response. Stores, policies and registrars
// return it to choose the status and code the client sees. Any other
// error they return is answered as server_error, and logged.
type Error struct {
	// Status is the HTTP status. If zero, we use 400, or 401 for the
	// error codes that call for it.
	Status      int       `json:"-"`
	Code        ErrorCode `json:"error"`
	Description string    `json:"error_description,omitempty"`
	// Cause is logged on the server and never sent to the client.
	Cause error `json:"-"`
}

func (e *Error) Error() string {
	if e.Description != "" {
		return string(e.Code) + ": " + e.Description
	}
	return string(e.Code)
}

func (e *Error) Unwrap() error { return e.Cause }

func (e *Error) status() int {
	switch {
	case e.Status != 0:
		return e.Status
	case e.Code == InvalidClient, e.Code == InvalidToken:
		return http.StatusUnauthorized
	case e.Code == ServerError:
		return http.StatusInternalServerError
	default:
		return http.StatusBadRequest
	}
}

func serverError(cause error) *Error {
	return &Error{Code: ServerError, Cause: cause}
}

// redirectError is an authorization endpoint error delivered to the
// client's redirect URI (RFC 6749 §4.1.2.1).
type redirectError struct {
	Code        ErrorCode
	Description string
	RedirectURI *url.URL
	Mode        ResponseMode
	ClientState string
	// Cause is logged on the server.
	Cause error
}

func (e *redirectError) Error() string {
	if e.Description != "" {
		return string(e.Code) + ": " + e.Description
	}
	return string(e.Code)
}

func (e *redirectError) Unwrap() error { return e.Cause }

func (e *redirectError) location() string {
	values := url.Values{}
	values.Set("error", string(e.Code))
	if e.Description != "" {
		values.Set("error_description", e.Description)
	}
	if e.ClientState != "" {
		values.Set("state", e.ClientState)
	}
	return redirectLocation(e.RedirectURI, e.Mode, values)
}

// redirectLocation builds the redirect URI with values in the query or in
// the fragment, keeping whatever query the registered URI already has.
func redirectLocation(base *url.URL, mode ResponseMode, values url.Values) string {
	u := *base
	switch mode {
	case ResponseFragment:
		// This has to be Fragment, not RawFragment. String() only emits
		// RawFragment if it is a valid encoding of Fragment, which means
		// that setting RawFragment alone yields a URL with no fragment at
		// all.
		u.Fragment = values.Encode()
	default:
		q := u.Query()
		for k, vs := range values {
			q[k] = vs
		}
		u.RawQuery = q.Encode()
	}
	return u.String()
}
