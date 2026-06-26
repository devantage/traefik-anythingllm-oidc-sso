# Traefik AnythingLLM OIDC SSO

Traefik middleware plugin that authenticates AnythingLLM users with any OIDC provider. The provider endpoints can be loaded from a discovery document or configured individually.

## Flow

0. On startup, the plugin either sends a `GET` request to `oidcProviderConfigEndpoint` and reads `authorization_endpoint`, `token_endpoint`, `userinfo_endpoint`, and optionally `end_session_endpoint`, or uses the separately configured endpoint URLs.
1. Requests to `/api/*` bypass the middleware entirely and are forwarded straight to the AnythingLLM backend, which handles its own API authentication.
2. Unauthenticated browser navigations are redirected to the OIDC authorization endpoint. Non-HTML requests get `401 Unauthorized`.
3. Traefik receives the OIDC callback at `callbackPath`.
4. The plugin exchanges the authorization code at the OIDC token endpoint.
5. The plugin calls the OIDC userinfo endpoint and extracts the configured username claim.
6. The plugin looks up the user in AnythingLLM and can create it automatically when enabled.
7. If `anythingLLMDefaultWorkspacesSlugs` is configured, the plugin ensures the user belongs to those workspaces.
8. The plugin requests a temporary login URL from AnythingLLM using `/api/v1/users/{id}/issue-auth-token`.
9. The browser is redirected to the `loginPath` returned by AnythingLLM.
10. When AnythingLLM-side logout is detected, the plugin either redirects to the configured OIDC end-session endpoint or clears the session and restarts login silently.

## Requirements

- Traefik with plugin support enabled.
- An OIDC provider with a client configured for the Traefik callback URL.
- AnythingLLM running in multi-user mode with onboarding completed.
- AnythingLLM configured with `SIMPLE_SSO_ENABLED=1`.
- An AnythingLLM API key able to list users, create users, manage workspace users, and issue temporary auth tokens.

## Installation

```yaml
experimental:
  plugins:
    anythingllmOidcSso:
      moduleName: github.com/devantage/traefik-anythingllm-oidc-sso
      version: v1.0.0
```

## Usage

Minimal example with inline secrets:

```yaml
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: anythingllm-oidc-sso
spec:
  plugin:
    anythingllmOidcSso:
      oidcProviderConfigEndpoint: https://login.example.com/.well-known/openid-configuration
      oidcProviderClientId: anythingllm
      oidcProviderClientSecret: OIDC_CLIENT_SECRET
      anythingLLMBaseURL: http://anythingllm.default.svc.cluster.local:3001
      anythingLLMApiKey: ANYTHINGLLM_API_KEY
      anythingLLMCreateUsers: true
      anythingLLMDefaultRole: default
      anythingLLMDefaultWorkspacesSlugs:
        - onboarding
        - company-docs
      callbackPath: /sso/callback
      loginPath: /sso/login
      logoutPath: /sso/logout
      sessionCookieName: _anythingllm_oidc_sso
      sessionCookieSecure: true
      sessionSecret: TRAEFIK_ANYTHINGLLM_SESSION_SECRET
      sessionTTLSeconds: 3600
```

Alternative example using environment variables for sensitive values:

```yaml
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: anythingllm-oidc-sso
spec:
  plugin:
    anythingllmOidcSso:
      oidcProviderConfigEndpoint: https://login.example.com/.well-known/openid-configuration
      oidcProviderClientId: anythingllm
      oidcProviderClientSecretEnv: OIDC_CLIENT_SECRET_ENV
      oidcProviderScopes: openid profile email
      oidcProviderUsernameClaim: preferred_username
      anythingLLMBaseURL: http://anythingllm.default.svc.cluster.local:3001
      anythingLLMApiKeyEnv: ANYTHINGLLM_API_KEY_ENV
      anythingLLMCreateUsers: true
      anythingLLMDefaultRole: default
      callbackPath: /sso/callback
      loginPath: /sso/login
      logoutPath: /sso/logout
      sessionCookieName: _anythingllm_oidc_sso
      sessionCookieSecure: true
      sessionSecretEnv: TRAEFIK_ANYTHINGLLM_SESSION_SECRET_ENV
      sessionTTLSeconds: 3600
```

Alternative example using OIDC endpoints directly instead of discovery:

```yaml
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: anythingllm-oidc-sso
spec:
  plugin:
    anythingllmOidcSso:
      oidcProviderAuthorizationEndpoint: https://login.example.com/oauth2/v1/authorize
      oidcProviderTokenEndpoint: https://login.example.com/oauth2/v1/token
      oidcProviderUserInfoEndpoint: https://login.example.com/oauth2/v1/userinfo
      oidcProviderEndSessionEndpoint: https://login.example.com/oauth2/v1/logout
      oidcProviderClientId: anythingllm
      oidcProviderClientSecretEnv: OIDC_CLIENT_SECRET_ENV
      anythingLLMBaseURL: http://anythingllm.default.svc.cluster.local:3001
      anythingLLMApiKeyEnv: ANYTHINGLLM_API_KEY_ENV
      sessionSecretEnv: TRAEFIK_ANYTHINGLLM_SESSION_SECRET_ENV
```

## Configuration Parameters

| Name                                | Description                                                                                                                 | Required    | Default                 |
| ----------------------------------- | --------------------------------------------------------------------------------------------------------------------------- | ----------- | ----------------------- |
| `oidcProviderConfigEndpoint`        | OIDC discovery document URL. The plugin fetches this URL with `GET` and uses the returned endpoints.                        | Conditional | None                    |
| `oidcProviderAuthorizationEndpoint` | OIDC authorization endpoint URL. Required when `oidcProviderConfigEndpoint` is not set.                                     | Conditional | None                    |
| `oidcProviderTokenEndpoint`         | OIDC token endpoint URL. Required when `oidcProviderConfigEndpoint` is not set.                                             | Conditional | None                    |
| `oidcProviderUserInfoEndpoint`      | OIDC userinfo endpoint URL. Required when `oidcProviderConfigEndpoint` is not set.                                          | Conditional | None                    |
| `oidcProviderEndSessionEndpoint`    | OIDC end-session/logout endpoint URL. Optional when configuring endpoints directly.                                         | No          | None                    |
| `oidcProviderClientId`              | OIDC client ID.                                                                                                             | Yes         | None                    |
| `oidcProviderClientSecret`          | OIDC client secret provided directly.                                                                                       | Conditional | None                    |
| `oidcProviderClientSecretEnv`       | Environment variable containing the OIDC client secret.                                                                     | Conditional | None                    |
| `oidcProviderScopes`                | Space-separated OAuth scopes requested during login.                                                                        | No          | `openid profile email`  |
| `oidcProviderUsernameClaim`         | Claim used as the AnythingLLM username. Falls back to `sub` when the configured claim is missing or empty.                  | No          | `preferred_username`    |
| `anythingLLMBaseURL`                | Base URL for outbound AnythingLLM API calls. Use an internal backend URL to avoid routing these calls back through Traefik. | Yes         | None                    |
| `anythingLLMApiKey`                 | AnythingLLM API key provided directly.                                                                                      | Conditional | None                    |
| `anythingLLMApiKeyEnv`              | Environment variable containing the AnythingLLM API key.                                                                    | Conditional | None                    |
| `anythingLLMCreateUsers`            | Automatically creates missing AnythingLLM users.                                                                            | No          | `true`                  |
| `anythingLLMDefaultRole`            | Role assigned to automatically created users.                                                                               | No          | `default`               |
| `anythingLLMDefaultWorkspacesSlugs` | Workspace slugs assigned to authenticated users.                                                                            | No          | None                    |
| `anythingLLMLogoutDetectionPath`    | Path AnythingLLM redirects to after native logout. Empty disables detection.                                                | No          | `/login`                |
| `callbackPath`                      | Path where Traefik receives the OIDC callback.                                                                              | No          | `/sso/callback`         |
| `loginPath`                         | Path intercepted by the middleware to start OIDC login.                                                                     | No          | `/sso/login`            |
| `logoutPath`                        | Path intercepted by the middleware to clear the session and trigger provider logout when available.                         | No          | `/sso/logout`           |
| `logoutFlow`                        | `explicit` redirects to the OIDC end-session endpoint when available; `silent` clears the session and restarts login.       | No          | `explicit`              |
| `sessionCookieName`                 | Name of the signed session cookie. The plugin also uses `<sessionCookieName>_state` during login.                           | No          | `_anythingllm_oidc_sso` |
| `sessionCookieSecure`               | Marks middleware cookies as `Secure`.                                                                                       | No          | `true`                  |
| `insecureSkipTLSVerify`             | Disables TLS certificate verification for outbound requests to the OIDC provider and AnythingLLM.                           | No          | `false`                 |
| `sessionSecret`                     | Secret used to sign middleware cookies.                                                                                     | Conditional | None                    |
| `sessionSecretEnv`                  | Environment variable containing the session signing secret.                                                                 | Conditional | None                    |
| `sessionTTLSeconds`                 | Lifetime of the signed session cookie in seconds.                                                                           | No          | `3600`                  |
