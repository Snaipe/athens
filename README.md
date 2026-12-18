# Athens

Athens is a Go framework for building OpenID Connect and OAuth 2.0
authorization servers. You embed it in your own application rather than
run it as a separate product.

Athens implements the protocol itself (the authorization code flow with
PKCE, refresh tokens, client credentials, device authorization, token
exchange, introspection, revocation, dynamic client registration, discovery
and JWKS), and asks you for the rest. Where users come from, what tokens
look like, which clients may do what, how keys rotate and where state is
stored are all small interfaces that you implement, with a default that
does the safe thing when there is one.

## Why

Most OIDC servers are opinionated about the token format (JWT), the storage
(their database) and the deployment (a separate service with its own config
language). Athens inverts that. You bring the storage, the identity
providers and the policy, and Athens brings the endpoints.

In particular, the token format is a plugin. The reason Athens exists is to
issue [Biscuit](https://www.biscuitsec.org/) tokens from a standard OIDC
flow, so that services can attenuate capabilities offline while clients
keep speaking plain OAuth.

## Overview

```
                 ┌──────────────┐
  browser ──────>│ /authorize   │──> Connector (Google, GitHub, any OIDC, ...)
                 │ /callback    │<──
                 │              │──> Policy (what may this client do?)
  client ───────>│ /oauth/token │──> AccessTokens / IDTokens / RefreshTokens (TokenMinter)
                 │              │──> Store (codes, sessions, token status, users)
  services ─────>│ /userinfo    │──> Validator (defaults to the minters)
                 │ /introspect  │
                 │ /revoke      │
                 │ /jwks        │──> KeyManager
                 └──────────────┘
```

An `athens.Server` is a plain struct. Fill in the fields, then either call
`Serve` on a listener or mount `Handler()` on your own mux:

```go
jwt := jwtminter.New(jwtminter.Config{Issuer: issuer})

srv := &athens.Server{
	Connectors: []athens.ConnectorConfig{
		{ID: "google", Name: "Google", Connector: google},
	},
	Clients:       clients,
	AccessTokens:  jwt,
	IDTokens:      jwt,
	RefreshTokens: opaque.New(opaque.Config{Store: store}),
	// Validator defaults to the minters above. Set it if you need to
	// accept more formats than you mint.
	Keys:          keys,
	Store:         store,
	OpenIDConfig:  athens.OpenIDConfiguration{Issuer: issuer},
}
log.Fatal(srv.Serve(listener))
```

Endpoint URLs you leave empty in `OpenIDConfig` are derived from `Issuer`.
`Serve` sets a read-header timeout if you didn't set one; the other timeouts
on `HTTPServer` are yours to choose.

## Extension points

| Interface | Responsibility | Default or provided implementations |
|---|---|---|
| `Connector` | Authenticate a user against an upstream provider | `ext/connector/oidc` (any OIDC issuer), `ext/connector/github` |
| `TokenMinter` | Turn a claims map into one token | `jwt`, `opaque`, `ext/minter/biscuit`, `RoutingMinter` to pick one per request |
| `TokenValidator` | Parse and verify your own tokens, of any role or format | the minters above; `MultiValidator` to accept several formats, for example after a format migration |
| `Policy` | Decide which grants, scopes, response types and audiences a client may use | `DefaultPolicy`, which enforces the `Client` fields |
| `SubjectTokenValidator` | Verify a token issued by another server, for token exchange | `TrustedIssuer`, `federation.Validator` |
| `ExchangeGuard` | Token-format rules for exchange (reject attenuated biscuits) | default: requested scope must be a subset of the subject token's |
| `KeyManager` | Supply the current signing key and the public key set | `RotatingKeyManager` |
| `Store` | Persist codes, sessions, token status and users | you implement this on your own database |
| `DeviceCodeStore` | Persist device authorizations; optional | you implement this; also set `DeviceVerificationURI` |
| `ClientStore` / `ClientRegistrar` | Look up clients; optionally allow RFC 7591/7592 registration | you implement this; the registrar decides whether registration is open |
| `UserInfoProvider` | Override the userinfo response; optional | default: the user's stored claims filtered by scope |

Connectors and minters deliberately use only standard library types in their
signatures, and do not import Athens. This is what lets each extension live
in its own Go module with its own dependency tree, so that pulling in the
biscuit minter does not force `biscuit-go` on users of the JWT minter. A
minter only returns the token and its lifetime; Athens builds the token
response.

### Policy

OAuth leaves a lot of decisions to the server. Which grant types, response
types and scopes may a client use? Must public clients use PKCE? Which
audiences may a token exchange target? Athens puts all of these behind the
`Policy` interface, and `DefaultPolicy` answers them the way the
specifications say, reading what it needs from the `Client` record.

The reason this is an interface rather than a set of knobs is that OAuth
is full of peers that get one of these wrong, and you will eventually have
to talk to one. When that happens, you write your own `Policy` that relaxes
that one rule, and nothing else changes.

Some things are not up to the policy, because getting them wrong hurts
someone other than you. Codes and device codes are single-use. Refreshing
never widens the original scope. Tokens are registered before they are
handed out, so that they can be revoked later, and a revocation check that
fails counts as "revoked". Every token also carries a `token_use` claim, so
that an ID token can't be passed off as an access token, nor an access
token as a refresh token.

Similarly, who may register a client is the `ClientRegistrar`'s decision,
and the page where users type their device code is yours to write; Athens
only needs its URL.

### Trust between servers

There are two ways for one Athens instance to accept tokens issued by
another and exchange them for its own (RFC 8693):

- `TrustedIssuer` trusts a single OIDC issuer by discovery and JWKS. No
  configuration beyond the issuer URL.
- `federation` implements OpenID Federation trust chains. You configure
  the trust anchors and their keys, and the resolver walks the chain from
  the token's issuer up to one of them, verifying every statement on the
  way, including the anchor's own. The keys that verify the token are
  the ones the issuer publishes for its OpenID provider role in that chain.

Note that with federation, the issuer named in a token decides what the
resolver fetches. We only ever fetch `https` URLs (redirects included), and
the `Resolver.Allow` hook lets you restrict the resolver to the federations
you actually belong to.

Set either one as `ExchangeValidator` on the server to enable the token
exchange grant. If you need request parameters to end up in the exchanged
token, list them in `ExchangeClaims`.

## Endpoints

| Method | Path | Spec |
|---|---|---|
| GET | `/.well-known/openid-configuration` | OIDC Discovery |
| GET | `/connectors` | List configured login providers |
| GET, POST | `/authorize` | Authorization endpoint, with PKCE |
| GET | `/callback` | Upstream provider callback |
| POST | `/oauth/token` | `authorization_code`, `refresh_token`, `client_credentials`, `device_code`, `token-exchange` |
| GET | `/oauth/jwks` | JSON Web Key Set |
| GET | `/userinfo` | OIDC UserInfo |
| POST | `/oauth/revoke` | RFC 7009 revocation |
| POST | `/oauth/introspect` | RFC 7662 introspection |
| POST | `/oauth/device` | RFC 8628 device authorization, only when `Store` implements `DeviceCodeStore` and `DeviceVerificationURI` is set |
| POST, GET, PUT, DELETE | `/oauth/register[/{client_id}]` | RFC 7591/7592, only when `Clients` implements `ClientRegistrar` |

These paths are relative to the mux the handler is mounted on. If `Issuer`
has a path, mount the handler behind `http.StripPrefix`.

## Running the example

The example in `example/sso` runs three servers in one process and needs no
configuration:

- an SSO server on port 8080, with a Google connector using Google's public
  gcloud client ID and a local test connector that logs anyone in,
- a second Athens instance on port 8082 that trusts the SSO as a federation
  trust anchor and offers token exchange,
- a tiny test client on port 8081 with login buttons, a device flow demo and
  its verification page.

```sh
cd example/sso
go run .
```

Then open <http://localhost:8081>, log in, inspect the tokens, and click
"Exchange at Service" to trade the SSO token for a service token.

Set `GITHUB_CLIENT_ID` and `GITHUB_CLIENT_SECRET`, or `MICROSOFT_CLIENT_ID`
and `MICROSOFT_CLIENT_SECRET`, to add those providers. `GOOGLE_CLIENT_ID`
and `GOOGLE_CLIENT_SECRET` override the default public credentials. Do that
before you use the example for anything beyond a demo.

The in-memory store in the example is written to be copied. It only merges
accounts across connectors on a verified email, hands out copies of user
records, and compares secrets in constant time.

## Module layout

```
snai.pe/athens                        core server, interfaces, policy, keys, JWKS, trusted issuer
snai.pe/athens/jwt                    JWT minter and validator
snai.pe/athens/opaque                 opaque token minter backed by your store
snai.pe/athens/federation             OpenID Federation resolver and validator
snai.pe/athens/ext/minter/biscuit     Biscuit token minter (separate module)
snai.pe/athens/ext/connector/oidc     generic OIDC connector (separate module)
snai.pe/athens/ext/connector/github   GitHub OAuth connector (separate module)
snai.pe/athens/example/sso            runnable end-to-end example
```

The `ext` packages and the example are separate Go modules, so that their
third-party dependencies stay out of the core module.

## Status

Athens is early. The protocol surface is in place, every grant and the
registration endpoints have end-to-end tests with their failure paths, and
the example works. The API has not stabilised yet, and will break before
1.0.

## License

MIT. See [LICENSE](LICENSE).
