# OpenID Connect sign-in

Kestra Open Source runs a single account. OpenID Connect (OIDC) lets you sign in to that account through your
existing identity provider — Authelia, Keycloak, Entra ID, Okta, and any other conformant provider — instead of
the local password.

This is **authentication only**. Users, roles, groups, tenants, SCIM and LDAP are Enterprise features. Every
identity the provider authenticates and the allowlist accepts signs in to the same instance with the same full
rights.

Basic authentication stays enabled: it is the break-glass path when the provider is misconfigured, and it stays
the only way CLI, SDK and other API clients authenticate.

## How the login works

1. With `kestra.server.oidc.enabled: true`, the login page shows a sign-in button labelled with `display-name`.
   The button calls `GET /api/v1/oidc/login?from=<ui path>`.
2. Kestra reads the provider's discovery document, then redirects to its authorization endpoint with a random
   `state`, a `nonce` and a PKCE `S256` challenge. The attempt is bound to the browser by a signed `OIDC_STATE`
   cookie that expires after 5 minutes.
3. The provider redirects back to `GET /api/v1/oidc/callback`. Kestra checks the state and nonce, exchanges the
   code at the token endpoint (PKCE verifier, client secret over HTTP Basic), and validates the ID token:
   signature against the provider's JWKS with an algorithm allowlist, then `iss`, `aud`, `azp`, `exp`, `iat`
   and `nonce`.
4. The identity is accepted when its email is on the allowlist. Kestra sets the signed `OIDC_AUTH` session
   cookie and redirects to `${contextPath}/ui${from}`.
5. `AuthenticationFilter` accepts either a basic-auth session or a valid `OIDC_AUTH` cookie, so the UI and
   `/api/v1/**` work the same after either login. The OIDC cookie is ambient, so it is covered by
   `CsrfTokenFilter` like the basic-auth cookie: browser mutations still need the CSRF token.

There is no server-side session store. The `OIDC_AUTH` cookie holds the subject, the email and the validity
window, signed with HMAC-SHA256 over `kestra.encryption.secret-key`, so any webserver node verifies it without
shared session state. Provider access tokens are discarded after login and never stored.

## Prerequisites

At the identity provider:

- A confidential client (`client_secret_basic` at the token endpoint) using the authorization code flow with
  PKCE, and the `openid` scope.
- The redirect URI below registered **exactly**, including scheme, host, port, path and context path. Providers
  compare it byte for byte and reject a mismatch with an error page before Kestra is ever called.
- An `email` claim on the ID token (or `preferred_username`), and `email_verified` when required.

In Kestra:

- `kestra.encryption.secret-key` set to a non-blank value, identical on **every** webserver instance. It signs
  the login attempt and the session, so instances that disagree cannot complete each other's logins.
- Kestra served over a URL the browser can reach; the browser, not the server, talks to the provider's
  authorization endpoint.

## Register the client

| Field | Value |
|---|---|
| Client type | Confidential (`client_secret_basic`) |
| Grant / response type | `authorization_code` / `code` |
| Redirect URI | `<kestra url><context path>/api/v1/oidc/callback` |
| Scopes | `openid email profile` |

The redirect URI is `kestra.server.oidc.redirect-uri` when set. When it is omitted, Kestra derives it from
`kestra.url` plus the context path, so `kestra.url: https://kestra.example.com` and a server context path of
`/kestra` produce `https://kestra.example.com/kestra/api/v1/oidc/callback`.

### Example: Authelia

```yaml
identity_providers:
  oidc:
    clients:
      - client_id: kestra
        client_name: Kestra
        client_secret: '$pbkdf2-sha512$...' # authelia crypto hash generate pbkdf2 --password '...'
        public: false
        authorization_policy: two_factor
        token_endpoint_auth_method: client_secret_basic
        grant_types: [authorization_code]
        response_types: [code]
        scopes: [openid, email, profile]
        redirect_uris:
          - https://kestra.example.com/api/v1/oidc/callback
```

Other providers expose the same fields under their own names; only the redirect URI and the client secret are
carried over to Kestra's configuration.

## Configuration

```yaml
kestra:
  encryption:
    secret-key: ${KESTRA_ENCRYPTION_SECRET_KEY}
  server:
    oidc:
      enabled: true
      issuer: https://auth.example.com
      client-id: kestra
      client-secret: ${OIDC_CLIENT_SECRET}
      display-name: Authalia
      allowed-emails:
        - admin@example.com
      allowed-domains:
        - example.com
```

| Property | Default | Description |
|---|---|---|
| `enabled` | `false` | Shows the sign-in button and registers the OIDC routes. |
| `issuer` | — | **Required.** Base URL of the provider; discovery is read from `<issuer>/.well-known/openid-configuration`. The `iss` claim must match it, ignoring a trailing slash. |
| `client-id` | — | **Required.** Client identifier registered at the provider. |
| `client-secret` | — | **Required.** Client secret, sent only to the token endpoint. Keep it out of the config file. |
| `display-name` | `SSO` | Label of the sign-in button. |
| `scopes` | `openid, email, profile` | Scopes requested for the authorization code. |
| `redirect-uri` | `<kestra.url><context path>/api/v1/oidc/callback` | The URL registered at the provider. |
| `allowed-emails` | `[]` | Exact emails allowed to sign in, compared case-insensitively. At least one of this or `allowed-domains` is required. |
| `allowed-domains` | `[]` | Domains allowed to sign in, matched against the part after `@`; a subdomain does not match its parent domain. |
| `require-verified-email` | `true` | Rejects identities whose `email_verified` claim is not true. |
| `session-ttl` | `PT8H` | Lifetime of the `OIDC_AUTH` cookie; signing in again renews it. |
| `allowed-algorithms` | `RS256, ES256` | ID token signature algorithms accepted from the provider. |

Startup fails, before the server binds, when OIDC is enabled and the encryption key, `issuer`, `client-id`,
`client-secret`, both allowlists or the redirect URI are missing or malformed. It never fails because the
provider is down: discovery is fetched on the first login and cached for an hour, and the JWKS is refreshed
when an unknown key id appears (at most once every 10 seconds) with 10 second timeouts.

### Environment variables

Every property maps to an environment variable, which is the simplest way to keep the secret out of a file:

```bash
KESTRA_ENCRYPTION_SECRET_KEY=...
KESTRA_SERVER_OIDC_ENABLED=true
KESTRA_SERVER_OIDC_ISSUER=https://auth.example.com
KESTRA_SERVER_OIDC_CLIENT_ID=kestra
KESTRA_SERVER_OIDC_CLIENT_SECRET=...
KESTRA_SERVER_OIDC_DISPLAY_NAME=Authalia
KESTRA_SERVER_OIDC_REDIRECT_URI=https://kestra.example.com/api/v1/oidc/callback
KESTRA_SERVER_OIDC_ALLOWED_EMAILS=admin@example.com
KESTRA_SERVER_OIDC_ALLOWED_DOMAINS=example.com
```

List properties take comma-separated values here (`KESTRA_SERVER_OIDC_SCOPES=openid,email,profile`).

### Helm

The chart takes Kestra configuration under `configurations.application`, which is mounted as a configuration
file:

```yaml
configurations:
  application:
    kestra:
      encryption:
        secret-key: ${KESTRA_ENCRYPTION_SECRET_KEY}
      server:
        oidc:
          enabled: true
          issuer: https://auth.example.com
          client-id: kestra
          redirect-uri: https://kestra.example.com/api/v1/oidc/callback
          allowed-domains: [example.com]
  secrets:
    - name: kestra-oidc
      key: oidc.yml # kestra.server.oidc.client-secret, kept out of the values file
```

## Verify the setup

1. `curl -s http://localhost:8080/api/v1/configs/login` returns `"isOidcEnabled":true` and the provider name in
   `oidcDisplayName`.
2. Open `/ui/login` and click the provider button. You are sent to the provider, and back to the UI once the
   identity is accepted.
3. In the browser's developer tools, `OIDC_AUTH` is present, `HttpOnly`, and `Secure` when Kestra is served over
   HTTPS (see `kestra.webserver.cookies.secure` below).
4. A request with that cookie — `curl -b 'OIDC_AUTH=...' http://localhost:8080/api/v1/configs` — returns 200,
   and the same request without it returns 401.
5. Logging out clears `OIDC_AUTH` and `kestraBasicAuthenticated`; basic authentication keeps working alongside.

## Sessions and cookies

- `OIDC_AUTH` is `HttpOnly`, `SameSite=Lax`, scoped to `/`, and `Secure` according to
  `kestra.webserver.cookies.secure`. That property is unset by default, in which case the `Secure` attribute
  follows the request scheme and a TLS-terminating proxy's `Forwarded`/`X-Forwarded-Proto` header; set it
  explicitly when the proxy does not send the header.
- The cookie is signed, not encrypted: it carries `sub` and `email`, which anyone holding it can read. Do not
  paste it into logs or tickets, and prefer a narrow allowlist over a shared one.
- Sessions live in the cookie, so logging out of one browser does not log out the others, and there is no way to
  revoke a single session server-side.
- **Rotating `kestra.encryption.secret-key` signs everyone out**, including OIDC sessions, and aborts login
  attempts that were in flight. Do it deliberately: old cookies stop verifying immediately.
- Each webserver instance must use the same key, otherwise a login started on one instance fails on another.
- The `OIDC_AUTH` cookie is ambient (sent by the browser automatically), so CSRF validation applies to
  mutations exactly as for the basic-auth cookie.

## Security notes

- Every accepted identity is the one Open Source account, with full rights to flows, executions and secrets.
  Treat `allowed-emails` as the admin list; a domain allowlist grants that to everyone in the domain who can
  authenticate to the provider.
- Keep the basic-auth password initialized and known: it is the only way in if the provider or the client
  registration breaks, and the only way for API clients.
- The provider's authorization endpoint is reached by the browser, the token and JWKS endpoints by the server;
  both need working DNS and TLS from their side.
- The client secret is a credential: pass it through the environment or a mounted secret, not a values file
  committed to git.
- If the provider signs ID tokens with a private CA, add that CA to the JVM truststore of every webserver.

## Troubleshooting

Login failures are logged at `WARN` by `io.kestra.webserver.controllers.api.OidcController`; the browser only
sees `/ui/login?error=oidc` with a generic message, so read the server log for the reason.

| Log message | Cause and fix |
|---|---|
| `OIDC is enabled but no encryption key is configured…` | Set `kestra.encryption.secret-key`. |
| `OIDC is enabled but 'kestra.server.oidc.issuer' is not set…` | `issuer`, `client-id`, `client-secret` or the redirect URI is missing; check the other startup messages. |
| `OIDC is enabled but no identity is allowed to sign in…` | Both allowlists are empty. Add an email or a domain. |
| `OIDC is enabled but the redirect URI is unknown…` | Set `redirect-uri`, or `kestra.url` so it can be derived. |
| `Cannot reach the identity provider at '…'` | DNS, firewall or TLS. A private CA missing from the JVM truststore also lands here. |
| `The identity provider answered HTTP 400 for '…token…'` | Wrong client secret, a `redirect-uri` that differs from the registered one, or a provider expecting PKCE/`client_secret_post` instead of `client_secret_basic`. |
| `The identity provider returned an ID token that cannot be parsed.` | The token endpoint answered something that is not an ID token; check the provider's logs for the token request. |
| `The ID token signature does not match the key published…` / `publishes no key` | The provider rotated keys, or signs with an algorithm outside `allowed-algorithms`. |
| `The ID token was issued by '…', which is not the configured issuer.` | `issuer` differs from the `iss` claim (path included; a trailing slash is ignored). |
| `The ID token was not issued for the client '…'.` | The `aud` claim does not contain `client-id`: the client registration and `client-id` refer to different clients. |
| `The login attempt is unknown or has expired.` | The `OIDC_STATE` cookie was dropped (cookies blocked, a 5 minute delay, or a different `encryption.secret-key` on this instance), or the provider redirected to a different Kestra URL than the one the login started on. |
| `The login state does not match…` / `The ID token nonce does not match…` | A second login tab replaced the first one's attempt, or the provider ignores the `nonce`/`state` parameters. Retry in a single tab. |
| `'…' is not allowed to sign in to this instance.` | The identity's email is outside both allowlists. |
| `The identity provider did not confirm '…' as a verified email address.` | `email_verified` is false or absent; fix the provider's claim, or set `require-verified-email: false` knowingly. |
| `The ID token has no 'email' claim…` | Request the `email` scope, and let the provider release the claim. |

## Not covered

Users, roles, groups, tenants, SCIM provisioning, LDAP and per-user permissions need Kestra Enterprise. This
integration authenticates one account and nothing else, which is why the allowlist is mandatory.
