package traefik_anythingllm_oidc_sso

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

type Config struct {
	OIDCProviderConfigEndpoint        string   `json:"oidcProviderConfigEndpoint,omitempty"`
	OIDCProviderAuthorizationEndpoint string   `json:"oidcProviderAuthorizationEndpoint,omitempty"`
	OIDCProviderTokenEndpoint         string   `json:"oidcProviderTokenEndpoint,omitempty"`
	OIDCProviderUserInfoEndpoint      string   `json:"oidcProviderUserInfoEndpoint,omitempty"`
	OIDCProviderEndSessionEndpoint    string   `json:"oidcProviderEndSessionEndpoint,omitempty"`
	OIDCProviderClientID              string   `json:"oidcProviderClientId,omitempty"`
	OIDCProviderClientSecret          string   `json:"oidcProviderClientSecret,omitempty"`
	OIDCProviderClientSecretEnv       string   `json:"oidcProviderClientSecretEnv,omitempty"`
	OIDCProviderScopes                string   `json:"oidcProviderScopes,omitempty"`
	OIDCProviderUsernameClaim         string   `json:"oidcProviderUsernameClaim,omitempty"`
	AnythingLLMBaseURL                string   `json:"anythingLLMBaseURL,omitempty"`
	AnythingLLMApiKey                 string   `json:"anythingLLMApiKey,omitempty"`
	AnythingLLMApiKeyEnv              string   `json:"anythingLLMApiKeyEnv,omitempty"`
	AnythingLLMCreateUsers            bool     `json:"anythingLLMCreateUsers,omitempty"`
	AnythingLLMDefaultRole            string   `json:"anythingLLMDefaultRole,omitempty"`
	AnythingLLMDefaultWorkspacesSlugs []string `json:"anythingLLMDefaultWorkspacesSlugs,omitempty"`
	AnythingLLMLogoutDetectionPath    string   `json:"anythingLLMLogoutDetectionPath,omitempty"`
	CallbackPath                      string   `json:"callbackPath,omitempty"`
	LoginPath                         string   `json:"loginPath,omitempty"`
	LogoutPath                        string   `json:"logoutPath,omitempty"`
	LogoutFlow                        string   `json:"logoutFlow,omitempty"`
	SessionCookieName                 string   `json:"sessionCookieName,omitempty"`
	SessionCookieSecure               bool     `json:"sessionCookieSecure,omitempty"`
	InsecureSkipTLSVerify             bool     `json:"insecureSkipTLSVerify,omitempty"`
	SessionSecret                     string   `json:"sessionSecret,omitempty"`
	SessionSecretEnv                  string   `json:"sessionSecretEnv,omitempty"`
	SessionTTLSeconds                 int      `json:"sessionTTLSeconds,omitempty"`
}

func CreateConfig() *Config {
	return &Config{
		OIDCProviderScopes:             "openid profile email",
		OIDCProviderUsernameClaim:      "preferred_username",
		AnythingLLMCreateUsers:         true,
		AnythingLLMDefaultRole:         "default",
		AnythingLLMLogoutDetectionPath: "/login",
		CallbackPath:                   "/sso/callback",
		LoginPath:                      "/sso/login",
		LogoutPath:                     "/sso/logout",
		LogoutFlow:                     "explicit",
		SessionCookieName:              "_anythingllm_oidc_sso",
		SessionCookieSecure:            true,
		SessionTTLSeconds:              3600,
	}
}

type Middleware struct {
	next                     http.Handler
	name                     string
	config                   *Config
	client                   *http.Client
	oidcProviderMetadata     *OIDCProviderMetadata
	oidcProviderClientSecret string
	anythingLLMKey           string
	sessionSecret            []byte
	stateCookieName          string
}

func New(ctx context.Context, next http.Handler, config *Config, name string) (http.Handler, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	if config == nil {
		config = CreateConfig()
	}

	oidcProviderClientSecret := resolveValue(config.OIDCProviderClientSecretEnv, config.OIDCProviderClientSecret)

	anythingLLMApiKey := resolveValue(config.AnythingLLMApiKeyEnv, config.AnythingLLMApiKey)

	sessionSecret := resolveValue(config.SessionSecretEnv, config.SessionSecret)

	config.OIDCProviderConfigEndpoint = strings.TrimSpace(config.OIDCProviderConfigEndpoint)
	config.OIDCProviderAuthorizationEndpoint = strings.TrimSpace(config.OIDCProviderAuthorizationEndpoint)
	config.OIDCProviderTokenEndpoint = strings.TrimSpace(config.OIDCProviderTokenEndpoint)
	config.OIDCProviderUserInfoEndpoint = strings.TrimSpace(config.OIDCProviderUserInfoEndpoint)
	config.OIDCProviderEndSessionEndpoint = strings.TrimSpace(config.OIDCProviderEndSessionEndpoint)
	config.OIDCProviderClientID = strings.TrimSpace(config.OIDCProviderClientID)
	config.OIDCProviderUsernameClaim = strings.TrimSpace(config.OIDCProviderUsernameClaim)
	config.AnythingLLMBaseURL = strings.TrimRight(strings.TrimSpace(config.AnythingLLMBaseURL), "/")

	switch {
	case !config.hasOIDCProviderDiscovery() && !config.hasOIDCProviderEndpoints():
		return nil, errors.New("OIDC provider configuration is incomplete. Set oidcProviderConfigEndpoint for discovery, or set oidcProviderAuthorizationEndpoint, oidcProviderTokenEndpoint, and oidcProviderUserInfoEndpoint")
	case config.OIDCProviderClientID == "":
		return nil, errors.New("OIDC client ID is missing. Set oidcProviderClientId")
	case oidcProviderClientSecret == "":
		return nil, errors.New("OIDC client secret is missing. Set oidcProviderClientSecret, or set oidcProviderClientSecretEnv to the name of an environment variable that contains it")
	case config.AnythingLLMBaseURL == "":
		return nil, errors.New("AnythingLLM base URL is missing. Set anythingLLMBaseURL to the internal AnythingLLM URL used for API calls")
	case anythingLLMApiKey == "":
		return nil, errors.New("AnythingLLM API key is missing. Set anythingLLMApiKey, or set anythingLLMApiKeyEnv to the name of an environment variable that contains it")
	case sessionSecret == "":
		return nil, errors.New("Session signing secret is missing. Set sessionSecret, or set sessionSecretEnv to the name of an environment variable that contains it")
	}

	if config.SessionTTLSeconds <= 0 {
		config.SessionTTLSeconds = 3600
	}

	config.AnythingLLMLogoutDetectionPath = ensureLeadingSlash(config.AnythingLLMLogoutDetectionPath)
	config.CallbackPath = ensureLeadingSlash(config.CallbackPath)
	config.LoginPath = ensureLeadingSlash(config.LoginPath)
	config.LogoutPath = ensureLeadingSlash(config.LogoutPath)

	switch config.LogoutFlow {
	case "", "explicit":
		config.LogoutFlow = "explicit"
	case "silent":
	default:
		return nil, fmt.Errorf("Invalid logoutFlow %q. Use %q to redirect to the OIDC logout endpoint, or %q to clear the session and immediately start login again", config.LogoutFlow, "explicit", "silent")
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()

	if config.InsecureSkipTLSVerify {
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}

	middleware := &Middleware{
		next:                     next,
		name:                     name,
		config:                   config,
		client:                   &http.Client{Timeout: 15 * time.Second, Transport: transport},
		oidcProviderClientSecret: oidcProviderClientSecret,
		anythingLLMKey:           anythingLLMApiKey,
		sessionSecret:            []byte(sessionSecret),
		stateCookieName:          config.SessionCookieName + "_state",
	}

	metadata, err := middleware.resolveOIDCProviderMetadata(ctx)

	if err != nil {
		return nil, err
	}

	middleware.oidcProviderMetadata = metadata

	return middleware, nil
}

func (c *Config) hasOIDCProviderDiscovery() bool {
	return c.OIDCProviderConfigEndpoint != ""
}

func (c *Config) hasOIDCProviderEndpoints() bool {
	return c.OIDCProviderAuthorizationEndpoint != "" &&
		c.OIDCProviderTokenEndpoint != "" &&
		c.OIDCProviderUserInfoEndpoint != ""
}

func (m *Middleware) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	if isAnythingLLMAPIPath(req.URL.Path) {
		m.next.ServeHTTP(rw, req)

		return
	}

	switch req.URL.Path {
	case m.config.CallbackPath:
		m.handleCallback(rw, req)

		return
	case m.config.LoginPath:
		m.handleLogin(rw, req)

		return
	case m.config.LogoutPath:
		m.handleLogout(rw, req)

		return
	}

	if _, ok := m.readSession(req); ok {
		if m.config.AnythingLLMLogoutDetectionPath != "" && req.URL.Path == m.config.AnythingLLMLogoutDetectionPath {
			m.handleAnythingLLMLogout(rw, req)

			return
		}

		m.next.ServeHTTP(rw, req)

		return
	}

	if !shouldStartLogin(req) {
		m.writeError(rw, http.StatusUnauthorized, "Authentication is required. Open this page in a browser to start the OIDC login flow")

		return
	}

	m.startLogin(rw, req)
}

func (m *Middleware) handleLogin(rw http.ResponseWriter, req *http.Request) {
	if _, ok := m.readSession(req); ok {
		http.Redirect(rw, req, m.publicURL(req, "/"), http.StatusFound)
		return
	}

	m.startLogin(rw, req)
}

func (m *Middleware) startLogin(rw http.ResponseWriter, req *http.Request) {
	nonce, err := randomToken(32)

	if err != nil {
		m.writeTechnicalError(rw, req, http.StatusInternalServerError, "Could not start login because the middleware failed to generate a secure state token", err)
		return
	}

	state := StatePayload{
		Nonce:     nonce,
		ExpiresAt: time.Now().Add(10 * time.Minute).Unix(),
	}

	if err := m.writeSignedCookie(rw, m.stateCookieName, state, 10*time.Minute); err != nil {
		m.writeTechnicalError(rw, req, http.StatusInternalServerError, "Could not start login because the middleware failed to save the temporary login state cookie", err)
		return
	}

	http.Redirect(rw, req, m.oidcProviderAuthURL(m.publicURL(req, m.config.CallbackPath), nonce), http.StatusFound)
}

func (m *Middleware) handleCallback(rw http.ResponseWriter, req *http.Request) {
	defer m.clearCookie(rw, m.stateCookieName)

	if errMessage := req.URL.Query().Get("error"); errMessage != "" {
		m.writeLog("OIDC provider rejected the login request for %s %s: %s", req.Method, req.URL.RequestURI(), errMessage)
		m.writeError(rw, http.StatusUnauthorized, "The identity provider did not complete the login request. Start the login flow again or contact your administrator if the problem continues")
		return
	}

	code := req.URL.Query().Get("code")

	stateToken := req.URL.Query().Get("state")

	if code == "" || stateToken == "" {
		m.writeError(rw, http.StatusBadRequest, "The OIDC callback is missing required parameters. Expected both code and state")
		return
	}

	state, ok := m.readState(req)

	if !ok || state.Nonce != stateToken {
		m.writeError(rw, http.StatusUnauthorized, "The OIDC login state is invalid or expired. Start the login flow again")
		return
	}

	tokenResponse, err := m.exchangeCode(req.Context(), code, m.publicURL(req, m.config.CallbackPath))

	if err != nil {
		m.writeTechnicalError(rw, req, http.StatusBadGateway, "OIDC token exchange failed", err)
		return
	}

	userInfo, err := m.fetchUserInfo(req.Context(), tokenResponse.AccessToken)

	if err != nil {
		m.writeTechnicalError(rw, req, http.StatusBadGateway, "OIDC userinfo request failed", err)
		return
	}

	username := oidcUsername(userInfo, m.config.OIDCProviderUsernameClaim)

	if username == "" {
		m.writeTechnicalError(rw, req, http.StatusForbidden, "OIDC userinfo response did not include a usable username", errors.New("check oidcProviderUsernameClaim or ensure the provider returns sub"))
		return
	}

	userID, err := m.ensureAnythingLLMUser(req.Context(), username)

	if err != nil {
		m.writeTechnicalError(rw, req, http.StatusBadGateway, "AnythingLLM user lookup or provisioning failed", err)
		return
	}

	if err := m.syncDefaultWorkspaces(req.Context(), userID); err != nil {
		m.writeTechnicalError(rw, req, http.StatusBadGateway, "AnythingLLM workspace synchronization failed", err)
		return
	}

	loginPath, err := m.issueAnythingLLMToken(req.Context(), userID)

	if err != nil {
		m.writeTechnicalError(rw, req, http.StatusBadGateway, "AnythingLLM auth token issuance failed", err)
		return
	}

	ttl := time.Duration(m.config.SessionTTLSeconds) * time.Second

	if err := m.writeSignedCookie(rw, m.config.SessionCookieName, SessionPayload{
		Username:      username,
		UsernameClaim: m.config.OIDCProviderUsernameClaim,
		ExpiresAt:     time.Now().Add(ttl).Unix(),
	}, ttl); err != nil {
		m.writeTechnicalError(rw, req, http.StatusInternalServerError, "Login succeeded, but the middleware failed to save the session cookie", err)

		return
	}

	http.Redirect(rw, req, m.publicURL(req, loginPath), http.StatusFound)
}

func (m *Middleware) handleLogout(rw http.ResponseWriter, req *http.Request) {
	m.clearCookie(rw, m.config.SessionCookieName)

	m.clearCookie(rw, m.stateCookieName)

	query := url.Values{}

	query.Set("client_id", m.config.OIDCProviderClientID)
	query.Set("post_logout_redirect_uri", m.publicURL(req, "/"))

	if m.oidcProviderMetadata.EndSessionEndpoint == "" {
		http.Redirect(rw, req, m.publicURL(req, "/"), http.StatusFound)

		return
	}

	http.Redirect(rw, req, m.oidcProviderMetadata.EndSessionEndpoint+"?"+query.Encode(), http.StatusFound)
}

func (m *Middleware) handleAnythingLLMLogout(rw http.ResponseWriter, req *http.Request) {
	if m.config.LogoutFlow == "silent" {
		m.clearCookie(rw, m.config.SessionCookieName)
		m.clearCookie(rw, m.stateCookieName)
		m.startLogin(rw, req)

		return
	}

	m.handleLogout(rw, req)
}

type OIDCProviderExchangeTokenResponse struct {
	AccessToken string `json:"access_token"`
}

type OIDCProviderMetadata struct {
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserInfoEndpoint      string `json:"userinfo_endpoint"`
	EndSessionEndpoint    string `json:"end_session_endpoint"`
}

func (m *Middleware) resolveOIDCProviderMetadata(ctx context.Context) (*OIDCProviderMetadata, error) {
	if m.config.OIDCProviderConfigEndpoint != "" {
		return m.fetchOIDCProviderMetadata(ctx)
	}

	metadata := OIDCProviderMetadata{
		AuthorizationEndpoint: m.config.OIDCProviderAuthorizationEndpoint,
		TokenEndpoint:         m.config.OIDCProviderTokenEndpoint,
		UserInfoEndpoint:      m.config.OIDCProviderUserInfoEndpoint,
		EndSessionEndpoint:    m.config.OIDCProviderEndSessionEndpoint,
	}

	if err := metadata.validate(); err != nil {
		return nil, fmt.Errorf("OIDC provider endpoint configuration is invalid: %w", err)
	}

	return &metadata, nil
}

func (m *Middleware) fetchOIDCProviderMetadata(ctx context.Context) (*OIDCProviderMetadata, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, m.config.OIDCProviderConfigEndpoint, nil)

	if err != nil {
		return nil, err
	}

	var metadata OIDCProviderMetadata

	responseBody, err := m.do(request)

	if err != nil {
		return nil, fmt.Errorf("Could not load OIDC provider configuration from oidcProviderConfigEndpoint %q: %w", m.config.OIDCProviderConfigEndpoint, err)
	}

	if err := json.Unmarshal(responseBody, &metadata); err != nil {
		return nil, fmt.Errorf("Could not parse the OIDC provider discovery response from %q as JSON: %w", m.config.OIDCProviderConfigEndpoint, err)
	}

	if err := metadata.validate(); err != nil {
		return nil, fmt.Errorf("The OIDC provider discovery response from %q is missing required fields: %w", m.config.OIDCProviderConfigEndpoint, err)
	}

	return &metadata, nil
}

func (m *OIDCProviderMetadata) validate() error {
	switch {
	case strings.TrimSpace(m.AuthorizationEndpoint) == "":
		return errors.New("authorization_endpoint is missing")
	case strings.TrimSpace(m.TokenEndpoint) == "":
		return errors.New("token_endpoint is missing")
	case strings.TrimSpace(m.UserInfoEndpoint) == "":
		return errors.New("userinfo_endpoint is missing")
	}

	m.AuthorizationEndpoint = strings.TrimSpace(m.AuthorizationEndpoint)
	m.TokenEndpoint = strings.TrimSpace(m.TokenEndpoint)
	m.UserInfoEndpoint = strings.TrimSpace(m.UserInfoEndpoint)
	m.EndSessionEndpoint = strings.TrimSpace(m.EndSessionEndpoint)

	return nil
}

func (m *Middleware) exchangeCode(ctx context.Context, code, redirectURI string) (*OIDCProviderExchangeTokenResponse, error) {
	form := url.Values{}

	form.Set("grant_type", "authorization_code")
	form.Set("client_id", m.config.OIDCProviderClientID)
	form.Set("client_secret", m.oidcProviderClientSecret)
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)

	request, err := http.NewRequestWithContext(ctx, http.MethodPost, m.oidcProviderMetadata.TokenEndpoint, strings.NewReader(form.Encode()))

	if err != nil {
		return nil, err
	}

	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	var token OIDCProviderExchangeTokenResponse

	responseBody, err := m.do(request)

	if err != nil {
		return nil, fmt.Errorf("Could not exchange the OIDC authorization code for an access token at %q: %w", m.oidcProviderMetadata.TokenEndpoint, err)
	}

	if err := json.Unmarshal(responseBody, &token); err != nil {
		return nil, fmt.Errorf("Could not parse the OIDC token response from %q as JSON: %w", m.oidcProviderMetadata.TokenEndpoint, err)
	}

	if token.AccessToken == "" {
		return nil, errors.New("The OIDC token response did not include access_token")
	}

	return &token, nil
}

func (m *Middleware) fetchUserInfo(ctx context.Context, accessToken string) (map[string]any, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, m.oidcProviderMetadata.UserInfoEndpoint, nil)

	if err != nil {
		return nil, err
	}

	request.Header.Set("Authorization", "Bearer "+accessToken)

	var body map[string]any

	responseBody, err := m.do(request)

	if err != nil {
		return nil, fmt.Errorf("Could not fetch OIDC userinfo from %q: %w", m.oidcProviderMetadata.UserInfoEndpoint, err)
	}

	if err := json.Unmarshal(responseBody, &body); err != nil {
		return nil, fmt.Errorf("Could not parse the OIDC userinfo response from %q as JSON: %w", m.oidcProviderMetadata.UserInfoEndpoint, err)
	}

	return body, nil
}

func (m *Middleware) oidcProviderAuthURL(redirectURI, state string) string {
	query := url.Values{}

	query.Set("client_id", m.config.OIDCProviderClientID)
	query.Set("response_type", "code")
	query.Set("scope", m.config.OIDCProviderScopes)
	query.Set("redirect_uri", redirectURI)
	query.Set("state", state)

	return m.oidcProviderMetadata.AuthorizationEndpoint + "?" + query.Encode()
}

func claimString(payload map[string]any, key string) string {
	value, ok := payload[key]

	if !ok {
		return ""
	}

	text, _ := value.(string)

	return strings.TrimSpace(text)
}

func oidcUsername(payload map[string]any, usernameClaim string) string {
	return firstNonEmpty(
		claimString(payload, usernameClaim),
		claimString(payload, "sub"),
	)
}

type AnythingLLMUser struct {
	ID       int    `json:"id"`
	Username string `json:"username"`
}

type AnythingLLMListUsersResponse struct {
	Users []AnythingLLMUser `json:"users"`
}

type AnythingCreateUserResponse struct {
	User  *AnythingLLMUser `json:"user"`
	Error string           `json:"error"`
}

type AnythingLLMWorkspace struct {
	ID   int    `json:"id"`
	Slug string `json:"slug"`
}

type AnythingLLMWorkspacesResponse struct {
	Workspaces []AnythingLLMWorkspace `json:"workspaces"`
}

type AnythingLLMWorkspaceUser struct {
	UserID int `json:"userId"`
}

type AnythingLLMWorkspaceUsersResponse struct {
	Users []AnythingLLMWorkspaceUser `json:"users"`
}

type AnythingLLMWorkspaceManageUsersResponse struct {
	Success bool   `json:"success"`
	Error   string `json:"error"`
}

type AnythingLLMIssueTokenResponse struct {
	LoginPath string `json:"loginPath"`
}

func (m *Middleware) ensureAnythingLLMUser(ctx context.Context, username string) (int, error) {
	users, err := m.listAnythingLLMUsers(ctx)

	if err != nil {
		return 0, err
	}

	for _, user := range users {
		if strings.EqualFold(user.Username, username) {
			return user.ID, nil
		}
	}

	if !m.config.AnythingLLMCreateUsers {
		return 0, fmt.Errorf("AnythingLLM user %q was not found, and automatic user creation is disabled. Enable anythingLLMCreateUsers or create the user in AnythingLLM", username)
	}

	password, err := randomToken(24)

	if err != nil {
		return 0, fmt.Errorf("Could not generate a temporary password for new AnythingLLM user %q: %w", username, err)
	}

	payload := map[string]string{
		"username": username,
		"password": password,
		"role":     m.config.AnythingLLMDefaultRole,
	}

	var body AnythingCreateUserResponse

	responseBody, err := m.callAnythingLLM(ctx, http.MethodPost, "/api/v1/admin/users/new", payload)

	if err != nil {
		return 0, fmt.Errorf("Could not create AnythingLLM user %q: %w", username, err)
	}

	if err := json.Unmarshal(responseBody, &body); err != nil {
		return 0, fmt.Errorf("Could not parse the AnythingLLM create-user response for %q as JSON: %w", username, err)
	}

	if body.User == nil {
		return 0, fmt.Errorf("AnythingLLM did not return a user after creating %q: %s", username, firstNonEmpty(body.Error, "response did not include user"))
	}

	return body.User.ID, nil
}

func (m *Middleware) listAnythingLLMUsers(ctx context.Context) ([]AnythingLLMUser, error) {
	var body AnythingLLMListUsersResponse

	responseBody, err := m.callAnythingLLM(ctx, http.MethodGet, "/api/v1/users", nil)

	if err != nil {
		return nil, fmt.Errorf("Could not list AnythingLLM users: %w", err)
	}

	if err := json.Unmarshal(responseBody, &body); err != nil {
		return nil, fmt.Errorf("Could not parse the AnythingLLM users response as JSON: %w", err)
	}

	return body.Users, nil
}

func (m *Middleware) syncDefaultWorkspaces(ctx context.Context, userID int) error {
	targetSlugs := normalizedWorkspaceSlugs(m.config.AnythingLLMDefaultWorkspacesSlugs)

	if len(targetSlugs) == 0 {
		return nil
	}

	workspaces, err := m.listAnythingLLMWorkspaces(ctx)

	if err != nil {
		return err
	}

	workspaceBySlug := make(map[string]AnythingLLMWorkspace, len(workspaces))

	for _, workspace := range workspaces {
		workspaceBySlug[workspace.Slug] = workspace
	}

	for _, workspaceSlug := range targetSlugs {
		workspace, ok := workspaceBySlug[workspaceSlug]

		if !ok {
			return fmt.Errorf("AnythingLLM workspace %q was not found. Check anythingLLMDefaultWorkspacesSlugs or create the workspace in AnythingLLM", workspaceSlug)
		}

		users, err := m.listAnythingLLMWorkspaceUsers(ctx, workspace.ID)

		if err != nil {
			return err
		}

		if workspaceHasUser(users, userID) {
			continue
		}

		if err := m.addUserToAnythingLLMWorkspace(ctx, workspace.Slug, userID); err != nil {
			return err
		}
	}

	return nil
}

func (m *Middleware) listAnythingLLMWorkspaces(ctx context.Context) ([]AnythingLLMWorkspace, error) {
	var body AnythingLLMWorkspacesResponse

	responseBody, err := m.callAnythingLLM(ctx, http.MethodGet, "/api/v1/workspaces", nil)

	if err != nil {
		return nil, fmt.Errorf("Could not list AnythingLLM workspaces: %w", err)
	}

	if err := json.Unmarshal(responseBody, &body); err != nil {
		return nil, fmt.Errorf("Could not parse the AnythingLLM workspaces response as JSON: %w", err)
	}

	return body.Workspaces, nil
}

func (m *Middleware) listAnythingLLMWorkspaceUsers(ctx context.Context, workspaceID int) ([]AnythingLLMWorkspaceUser, error) {
	var body AnythingLLMWorkspaceUsersResponse

	path := fmt.Sprintf("/api/v1/admin/workspaces/%d/users", workspaceID)

	responseBody, err := m.callAnythingLLM(ctx, http.MethodGet, path, nil)

	if err != nil {
		return nil, fmt.Errorf("Could not list users for AnythingLLM workspace ID %d: %w", workspaceID, err)
	}

	if err := json.Unmarshal(responseBody, &body); err != nil {
		return nil, fmt.Errorf("Could not parse the AnythingLLM workspace-users response for workspace ID %d as JSON: %w", workspaceID, err)
	}

	return body.Users, nil
}

func (m *Middleware) addUserToAnythingLLMWorkspace(ctx context.Context, workspaceSlug string, userID int) error {
	payload := map[string]any{"userIds": []int{userID}, "reset": false}

	var body AnythingLLMWorkspaceManageUsersResponse

	path := "/api/v1/admin/workspaces/" + url.PathEscape(workspaceSlug) + "/manage-users"

	responseBody, err := m.callAnythingLLM(ctx, http.MethodPost, path, payload)

	if err != nil {
		return fmt.Errorf("Could not add user ID %d to AnythingLLM workspace %q: %w", userID, workspaceSlug, err)
	}

	if err := json.Unmarshal(responseBody, &body); err != nil {
		return fmt.Errorf("Could not parse the AnythingLLM workspace membership response for workspace %q as JSON: %w", workspaceSlug, err)
	}

	if !body.Success {
		return fmt.Errorf("AnythingLLM rejected the membership update for workspace %q: %s", workspaceSlug, firstNonEmpty(body.Error, "response did not include an error message"))
	}

	return nil
}

func (m *Middleware) issueAnythingLLMToken(ctx context.Context, userID int) (string, error) {
	var body AnythingLLMIssueTokenResponse

	path := fmt.Sprintf("/api/v1/users/%d/issue-auth-token", userID)

	responseBody, err := m.callAnythingLLM(ctx, http.MethodGet, path, nil)

	if err != nil {
		return "", fmt.Errorf("Could not issue an AnythingLLM auth token for user ID %d: %w", userID, err)
	}

	if err := json.Unmarshal(responseBody, &body); err != nil {
		return "", fmt.Errorf("Could not parse the AnythingLLM auth-token response for user ID %d as JSON: %w", userID, err)
	}

	if body.LoginPath == "" {
		return "", errors.New("AnythingLLM auth-token response did not include loginPath")
	}

	return body.LoginPath, nil
}

func (m *Middleware) callAnythingLLM(ctx context.Context, method, path string, body any) ([]byte, error) {
	var reader io.Reader

	if body != nil {
		raw, err := json.Marshal(body)

		if err != nil {
			return nil, err
		}

		reader = bytes.NewReader(raw)
	}

	request, err := http.NewRequestWithContext(ctx, method, m.config.AnythingLLMBaseURL+path, reader)

	if err != nil {
		return nil, err
	}

	request.Header.Set("Authorization", "Bearer "+m.anythingLLMKey)

	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}

	return m.do(request)
}

func isAnythingLLMAPIPath(path string) bool {
	return path == "/api" || strings.HasPrefix(path, "/api/")
}

func normalizedWorkspaceSlugs(values []string) []string {
	if len(values) == 0 {
		return nil
	}

	slugs := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))

	for _, value := range values {
		value = strings.TrimSpace(value)

		if value == "" {
			continue
		}

		if _, ok := seen[value]; ok {
			continue
		}

		seen[value] = struct{}{}
		slugs = append(slugs, value)
	}

	return slugs
}

func workspaceHasUser(users []AnythingLLMWorkspaceUser, userID int) bool {
	for _, user := range users {
		if user.UserID == userID {
			return true
		}
	}

	return false
}

type StatePayload struct {
	Nonce     string `json:"nonce"`
	ExpiresAt int64  `json:"expiresAt"`
}

type SessionPayload struct {
	Username      string `json:"username"`
	UsernameClaim string `json:"usernameClaim"`
	ExpiresAt     int64  `json:"expiresAt"`
}

func (m *Middleware) readSession(req *http.Request) (*SessionPayload, bool) {
	var payload SessionPayload

	if !m.readSignedCookie(req, m.config.SessionCookieName, &payload) {
		return nil, false
	}

	if payload.UsernameClaim != m.config.OIDCProviderUsernameClaim {
		return nil, false
	}

	if payload.ExpiresAt < time.Now().Unix() {
		return nil, false
	}

	return &payload, true
}

func (m *Middleware) readState(req *http.Request) (*StatePayload, bool) {
	var payload StatePayload

	if !m.readSignedCookie(req, m.stateCookieName, &payload) {
		return nil, false
	}

	if payload.ExpiresAt < time.Now().Unix() {
		return nil, false
	}

	return &payload, true
}

func (m *Middleware) writeSignedCookie(rw http.ResponseWriter, name string, payload any, ttl time.Duration) error {
	raw, err := json.Marshal(payload)

	if err != nil {
		return err
	}

	encodedPayload := base64.RawURLEncoding.EncodeToString(raw)

	signature := m.sign(raw)

	value := encodedPayload + "." + base64.RawURLEncoding.EncodeToString(signature)

	http.SetCookie(rw, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		MaxAge:   int(ttl.Seconds()),
		Expires:  time.Now().Add(ttl),
		HttpOnly: true,
		Secure:   m.config.SessionCookieSecure,
		SameSite: http.SameSiteLaxMode,
	})

	return nil
}

func (m *Middleware) readSignedCookie(req *http.Request, name string, target any) bool {
	cookie, err := req.Cookie(name)

	if err != nil {
		return false
	}

	parts := strings.Split(cookie.Value, ".")

	if len(parts) != 2 {
		return false
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[0])

	if err != nil {
		return false
	}

	signature, err := base64.RawURLEncoding.DecodeString(parts[1])

	if err != nil {
		return false
	}

	if !hmac.Equal(signature, m.sign(payload)) {
		return false
	}

	return json.Unmarshal(payload, target) == nil
}

func (m *Middleware) clearCookie(rw http.ResponseWriter, name string) {
	http.SetCookie(rw, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
		HttpOnly: true,
		Secure:   m.config.SessionCookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

func (m *Middleware) sign(payload []byte) []byte {
	mac := hmac.New(sha256.New, m.sessionSecret)

	mac.Write(payload)

	return mac.Sum(nil)
}

func (m *Middleware) do(req *http.Request) ([]byte, error) {
	response, err := m.client.Do(req)

	if err != nil {
		return nil, err
	}

	defer response.Body.Close()

	if response.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(response.Body, 512))
		bodyText := strings.TrimSpace(string(body))

		if bodyText == "" {
			return nil, fmt.Errorf("request to %s returned %s with an empty response body", req.URL.Redacted(), response.Status)
		}

		return nil, fmt.Errorf("request to %s returned %s: %s", req.URL.Redacted(), response.Status, bodyText)
	}

	return io.ReadAll(response.Body)
}

func (m *Middleware) publicURL(req *http.Request, path string) string {
	scheme := "http"

	if proto := strings.TrimSpace(req.Header.Get("X-Forwarded-Proto")); proto != "" {
		scheme = proto
	} else if req.TLS != nil {
		scheme = "https"
	}

	host := strings.TrimSpace(req.Header.Get("X-Forwarded-Host"))

	if host == "" {
		host = req.Host
	}

	return scheme + "://" + host + path
}

func (m *Middleware) writeError(rw http.ResponseWriter, status int, message string) {
	rw.Header().Set("Content-Type", "text/plain; charset=utf-8")

	rw.WriteHeader(status)

	_, _ = rw.Write([]byte(m.name + ": " + message))
}

func (m *Middleware) writeTechnicalError(rw http.ResponseWriter, req *http.Request, status int, summary string, err error) {
	path := ""
	method := ""

	if req != nil {
		path = req.URL.RequestURI()
		method = req.Method
	}

	m.writeLog("%s %s failed with HTTP %d: %s: %v", method, path, status, summary, err)

	m.writeError(rw, status, "An authentication error occurred. Contact your administrator and ask them to check the logs")
}

func (m *Middleware) writeLog(format string, args ...any) {
	_, _ = os.Stdout.WriteString(m.name + ": " + fmt.Sprintf(format, args...) + "\n")
}

func shouldStartLogin(req *http.Request) bool {
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		return false
	}

	if strings.EqualFold(req.Header.Get("Sec-Fetch-Mode"), "navigate") {
		return true
	}

	accept := strings.ToLower(req.Header.Get("Accept"))

	if strings.Contains(accept, "text/plain") || strings.Contains(accept, "text/html") || strings.Contains(accept, "application/javascript") || strings.Contains(accept, "text/css") {
		return true
	}

	return accept == "" && req.URL.Path == "/"
}

func resolveValue(envName, value string) string {
	if envName != "" {
		if v := strings.TrimSpace(os.Getenv(envName)); v != "" {
			return v
		}
	}

	return strings.TrimSpace(value)
}

func randomToken(size int) (string, error) {
	buffer := make([]byte, size)

	if _, err := rand.Read(buffer); err != nil {
		return "", err
	}

	return base64.RawURLEncoding.EncodeToString(buffer), nil
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		value = strings.TrimSpace(value)

		if value != "" {
			return value
		}
	}

	return ""
}

func ensureLeadingSlash(p string) string {
	if p == "" || strings.HasPrefix(p, "/") {
		return p
	}

	return "/" + p
}
