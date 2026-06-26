package traefik_anythingllm_oidc_sso

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

var testOIDCProvider = newTestOIDCProvider()

type testOIDCProviderServer struct {
	ConfigEndpoint        string
	AuthorizationEndpoint string
	TokenEndpoint         string
	UserInfoEndpoint      string
	EndSessionEndpoint    string
}

func newTestOIDCProvider() *testOIDCProviderServer {
	var server *httptest.Server

	server = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		rw.Header().Set("Content-Type", "application/json")

		switch req.URL.Path {
		case "/.well-known/openid-configuration":
			if req.Method != http.MethodGet {
				rw.WriteHeader(http.StatusMethodNotAllowed)

				return
			}

			_ = json.NewEncoder(rw).Encode(map[string]string{
				"authorization_endpoint": server.URL + "/oauth2/v1/authorize",
				"token_endpoint":         server.URL + "/oauth2/v1/token",
				"userinfo_endpoint":      server.URL + "/oauth2/v1/userinfo",
				"end_session_endpoint":   server.URL + "/oauth2/v1/logout",
			})
		case "/oauth2/v1/token":
			if req.Method != http.MethodPost {
				rw.WriteHeader(http.StatusMethodNotAllowed)

				return
			}

			_ = json.NewEncoder(rw).Encode(map[string]string{"access_token": "access-token"})
		case "/oauth2/v1/userinfo":
			if req.Method != http.MethodGet {
				rw.WriteHeader(http.StatusMethodNotAllowed)

				return
			}

			_ = json.NewEncoder(rw).Encode(map[string]string{
				"preferred_username": "alice",
				"email":              "alice@example.com",
				"sub":                "user-1",
			})
		default:
			http.NotFound(rw, req)
		}
	}))

	return &testOIDCProviderServer{
		ConfigEndpoint:        server.URL + "/.well-known/openid-configuration",
		AuthorizationEndpoint: server.URL + "/oauth2/v1/authorize",
		TokenEndpoint:         server.URL + "/oauth2/v1/token",
		UserInfoEndpoint:      server.URL + "/oauth2/v1/userinfo",
		EndSessionEndpoint:    server.URL + "/oauth2/v1/logout",
	}
}

func TestNewDiscoversOIDCProviderEndpoints(t *testing.T) {
	handler, err := New(context.Background(), http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusNoContent)
	}), &Config{
		OIDCProviderConfigEndpoint: testOIDCProvider.ConfigEndpoint,
		OIDCProviderClientID:       "anythingllm",
		OIDCProviderClientSecret:   "secret",
		AnythingLLMBaseURL:         "https://anythingllm.example.com",
		AnythingLLMApiKey:          "api-key",
		SessionSecret:              "session-secret",
	}, "anythingllm-oidc-sso")
	if err != nil {
		t.Fatalf("unexpected error creating middleware: %v", err)
	}

	middleware := handler.(*Middleware)

	if middleware.oidcProviderMetadata.AuthorizationEndpoint != testOIDCProvider.AuthorizationEndpoint {
		t.Fatalf("expected discovered authorization endpoint, got %q", middleware.oidcProviderMetadata.AuthorizationEndpoint)
	}

	if middleware.oidcProviderMetadata.TokenEndpoint != testOIDCProvider.TokenEndpoint {
		t.Fatalf("expected discovered token endpoint, got %q", middleware.oidcProviderMetadata.TokenEndpoint)
	}

	if middleware.oidcProviderMetadata.UserInfoEndpoint != testOIDCProvider.UserInfoEndpoint {
		t.Fatalf("expected discovered userinfo endpoint, got %q", middleware.oidcProviderMetadata.UserInfoEndpoint)
	}
}

func TestNewAcceptsExplicitOIDCProviderEndpoints(t *testing.T) {
	handler, err := New(context.Background(), http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusNoContent)
	}), &Config{
		OIDCProviderAuthorizationEndpoint: " " + testOIDCProvider.AuthorizationEndpoint + " ",
		OIDCProviderTokenEndpoint:         " " + testOIDCProvider.TokenEndpoint + " ",
		OIDCProviderUserInfoEndpoint:      " " + testOIDCProvider.UserInfoEndpoint + " ",
		OIDCProviderEndSessionEndpoint:    " " + testOIDCProvider.EndSessionEndpoint + " ",
		OIDCProviderClientID:              "anythingllm",
		OIDCProviderClientSecret:          "secret",
		AnythingLLMBaseURL:                "https://anythingllm.example.com",
		AnythingLLMApiKey:                 "api-key",
		SessionSecret:                     "session-secret",
	}, "anythingllm-oidc-sso")
	if err != nil {
		t.Fatalf("unexpected error creating middleware: %v", err)
	}

	middleware := handler.(*Middleware)

	if middleware.oidcProviderMetadata.AuthorizationEndpoint != testOIDCProvider.AuthorizationEndpoint {
		t.Fatalf("expected configured authorization endpoint, got %q", middleware.oidcProviderMetadata.AuthorizationEndpoint)
	}

	if middleware.oidcProviderMetadata.TokenEndpoint != testOIDCProvider.TokenEndpoint {
		t.Fatalf("expected configured token endpoint, got %q", middleware.oidcProviderMetadata.TokenEndpoint)
	}

	if middleware.oidcProviderMetadata.UserInfoEndpoint != testOIDCProvider.UserInfoEndpoint {
		t.Fatalf("expected configured userinfo endpoint, got %q", middleware.oidcProviderMetadata.UserInfoEndpoint)
	}

	if middleware.oidcProviderMetadata.EndSessionEndpoint != testOIDCProvider.EndSessionEndpoint {
		t.Fatalf("expected configured end session endpoint, got %q", middleware.oidcProviderMetadata.EndSessionEndpoint)
	}
}

func TestNewRejectsMissingOIDCProviderEndpointConfiguration(t *testing.T) {
	_, err := New(context.Background(), http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusNoContent)
	}), &Config{
		OIDCProviderAuthorizationEndpoint: testOIDCProvider.AuthorizationEndpoint,
		OIDCProviderClientID:              "anythingllm",
		OIDCProviderClientSecret:          "secret",
		AnythingLLMBaseURL:                "https://anythingllm.example.com",
		AnythingLLMApiKey:                 "api-key",
		SessionSecret:                     "session-secret",
	}, "anythingllm-oidc-sso")
	if err == nil {
		t.Fatalf("expected error for missing OIDC provider endpoint configuration")
	}

	if !strings.Contains(err.Error(), "Set oidcProviderConfigEndpoint for discovery") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestTokenAndUserInfoUseDiscoveredOIDCProviderEndpoints(t *testing.T) {
	handler, err := New(context.Background(), http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusNoContent)
	}), &Config{
		OIDCProviderConfigEndpoint: testOIDCProvider.ConfigEndpoint,
		OIDCProviderClientID:       "anythingllm",
		OIDCProviderClientSecret:   "secret",
		AnythingLLMBaseURL:         "https://anythingllm.example.com",
		AnythingLLMApiKey:          "api-key",
		SessionSecret:              "session-secret",
	}, "anythingllm-oidc-sso")
	if err != nil {
		t.Fatalf("unexpected error creating middleware: %v", err)
	}

	middleware := handler.(*Middleware)

	token, err := middleware.exchangeCode(context.Background(), "code", "https://llm.example.com/sso/callback")
	if err != nil {
		t.Fatalf("unexpected token exchange error: %v", err)
	}

	if token.AccessToken != "access-token" {
		t.Fatalf("expected access token from discovered endpoint, got %q", token.AccessToken)
	}

	userInfo, err := middleware.fetchUserInfo(context.Background(), token.AccessToken)
	if err != nil {
		t.Fatalf("unexpected userinfo error: %v", err)
	}

	if got := claimString(userInfo, "preferred_username"); got != "alice" {
		t.Fatalf("expected userinfo from discovered endpoint, got %q", got)
	}
}

func TestTechnicalCallbackErrorIsLoggedButNotShownToUser(t *testing.T) {
	tokenServer := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		http.Error(rw, "upstream secret detail", http.StatusInternalServerError)
	}))
	defer tokenServer.Close()

	handler, err := New(context.Background(), http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusNoContent)
	}), &Config{
		OIDCProviderAuthorizationEndpoint: testOIDCProvider.AuthorizationEndpoint,
		OIDCProviderTokenEndpoint:         tokenServer.URL,
		OIDCProviderUserInfoEndpoint:      testOIDCProvider.UserInfoEndpoint,
		OIDCProviderClientID:              "anythingllm",
		OIDCProviderClientSecret:          "secret",
		AnythingLLMBaseURL:                "https://anythingllm.example.com",
		AnythingLLMApiKey:                 "api-key",
		CallbackPath:                      "/sso/callback",
		SessionCookieName:                 "_anythingllm_oidc_sso",
		SessionSecret:                     "session-secret",
	}, "anythingllm-oidc-sso")
	if err != nil {
		t.Fatalf("unexpected error creating middleware: %v", err)
	}

	middleware := handler.(*Middleware)
	state := "callback-state"
	stateRecorder := httptest.NewRecorder()

	if err := middleware.writeSignedCookie(stateRecorder, middleware.stateCookieName, StatePayload{
		Nonce:     state,
		ExpiresAt: time.Now().Add(time.Minute).Unix(),
	}, time.Minute); err != nil {
		t.Fatalf("failed to seed state cookie: %v", err)
	}

	request := httptest.NewRequest(http.MethodGet, "https://llm.example.com/sso/callback?code=code&state="+state, nil)
	request.AddCookie(stateRecorder.Result().Cookies()[0])
	recorder := httptest.NewRecorder()

	logOutput := captureStdout(t, func() {
		handler.ServeHTTP(recorder, request)
	})

	if recorder.Code != http.StatusBadGateway {
		t.Fatalf("expected status %d, got %d", http.StatusBadGateway, recorder.Code)
	}

	body := recorder.Body.String()
	if !strings.Contains(body, "Contact your administrator") {
		t.Fatalf("expected generic user-facing error, got %q", body)
	}

	if strings.Contains(body, "upstream secret detail") || strings.Contains(body, tokenServer.URL) {
		t.Fatalf("technical details leaked to user-facing response: %q", body)
	}

	if !strings.Contains(logOutput, "upstream secret detail") || !strings.Contains(logOutput, "OIDC token exchange failed") {
		t.Fatalf("expected technical details in logs, got %q", logOutput)
	}
}

func TestOIDCProviderCallbackErrorIsLoggedButNotShownToUser(t *testing.T) {
	handler, err := New(context.Background(), http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusNoContent)
	}), &Config{
		OIDCProviderConfigEndpoint: testOIDCProvider.ConfigEndpoint,
		OIDCProviderClientID:       "anythingllm",
		OIDCProviderClientSecret:   "secret",
		AnythingLLMBaseURL:         "https://anythingllm.example.com",
		AnythingLLMApiKey:          "api-key",
		CallbackPath:               "/sso/callback",
		SessionSecret:              "session-secret",
	}, "anythingllm-oidc-sso")
	if err != nil {
		t.Fatalf("unexpected error creating middleware: %v", err)
	}

	request := httptest.NewRequest(http.MethodGet, "https://llm.example.com/sso/callback?error=server_secret_detail", nil)
	recorder := httptest.NewRecorder()

	logOutput := captureStdout(t, func() {
		handler.ServeHTTP(recorder, request)
	})

	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("expected status %d, got %d", http.StatusUnauthorized, recorder.Code)
	}

	body := recorder.Body.String()
	if strings.Contains(body, "server_secret_detail") {
		t.Fatalf("OIDC provider error detail leaked to user-facing response: %q", body)
	}

	if !strings.Contains(logOutput, "server_secret_detail") {
		t.Fatalf("expected OIDC provider error detail in logs, got %q", logOutput)
	}
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()

	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatalf("failed to create stdout pipe: %v", err)
	}

	oldStdout := os.Stdout
	os.Stdout = writer

	done := make(chan string, 1)
	go func() {
		var buffer bytes.Buffer
		_, _ = io.Copy(&buffer, reader)
		done <- buffer.String()
	}()

	fn()

	_ = writer.Close()
	os.Stdout = oldStdout

	output := <-done
	_ = reader.Close()

	return output
}

func TestOIDCUsernameFallsBackToSubjectOnly(t *testing.T) {
	userInfo := map[string]any{
		"email": "alice@example.com",
		"sub":   "user-1",
	}

	if got := oidcUsername(userInfo, "preferred_username"); got != "user-1" {
		t.Fatalf("expected username to fall back to subject, got %q", got)
	}
}

func TestRedirectsToOIDCProviderWhenSessionIsMissing(t *testing.T) {
	handler, err := New(context.Background(), http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusNoContent)
	}), &Config{
		OIDCProviderConfigEndpoint: testOIDCProvider.ConfigEndpoint,
		OIDCProviderClientID:       "anythingllm",
		OIDCProviderClientSecret:   "secret",
		OIDCProviderScopes:         "openid profile email",
		OIDCProviderUsernameClaim:  "preferred_username",
		AnythingLLMBaseURL:         "https://anythingllm.example.com",
		AnythingLLMApiKey:          "api-key",
		AnythingLLMCreateUsers:     true,
		AnythingLLMDefaultRole:     "default",
		CallbackPath:               "/sso/callback",
		SessionCookieName:          "_anythingllm_oidc_sso",
		SessionSecret:              "session-secret",
		SessionTTLSeconds:          3600,
	}, "anythingllm-oidc-sso")
	if err != nil {
		t.Fatalf("unexpected error creating middleware: %v", err)
	}

	request := httptest.NewRequest(http.MethodGet, "https://anythingllm.example.com/", nil)
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("Accept", "text/html")
	recorder := httptest.NewRecorder()

	handler.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusFound {
		t.Fatalf("expected status %d, got %d", http.StatusFound, recorder.Code)
	}

	location := recorder.Header().Get("Location")

	if !strings.HasPrefix(location, testOIDCProvider.AuthorizationEndpoint+"?") {
		t.Fatalf("unexpected redirect location: %s", location)
	}

	cookies := recorder.Result().Cookies()

	if len(cookies) == 0 || cookies[0].Name != "_anythingllm_oidc_sso_state" {
		t.Fatalf("expected state cookie to be set, got %+v", cookies)
	}
}

func TestLoginRouteRedirectsToOIDCProvider(t *testing.T) {
	handler, err := New(context.Background(), http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusNoContent)
	}), &Config{
		OIDCProviderConfigEndpoint: testOIDCProvider.ConfigEndpoint,
		OIDCProviderClientID:       "anythingllm",
		OIDCProviderClientSecret:   "secret",
		AnythingLLMBaseURL:         "https://anythingllm.example.com",
		AnythingLLMApiKey:          "api-key",
		AnythingLLMCreateUsers:     true,
		AnythingLLMDefaultRole:     "default",
		CallbackPath:               "/sso/callback",
		LoginPath:                  "/sso/login",
		SessionCookieName:          "_anythingllm_oidc_sso",
		SessionSecret:              "session-secret",
		SessionTTLSeconds:          3600,
	}, "anythingllm-oidc-sso")
	if err != nil {
		t.Fatalf("unexpected error creating middleware: %v", err)
	}

	request := httptest.NewRequest(http.MethodGet, "https://llm.example.com/sso/login", nil)
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("Accept", "*/*")
	recorder := httptest.NewRecorder()

	handler.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusFound {
		t.Fatalf("expected status %d, got %d", http.StatusFound, recorder.Code)
	}

	location := recorder.Header().Get("Location")

	if !strings.HasPrefix(location, testOIDCProvider.AuthorizationEndpoint+"?") {
		t.Fatalf("unexpected redirect location: %s", location)
	}

	if !strings.Contains(location, "redirect_uri=https%3A%2F%2Fllm.example.com%2Fsso%2Fcallback") {
		t.Fatalf("expected redirect_uri in OIDC provider URL, got %s", location)
	}

	middleware := handler.(*Middleware)

	var stateCookie *http.Cookie

	for _, cookie := range recorder.Result().Cookies() {
		if cookie.Name == middleware.stateCookieName {
			stateCookie = cookie
			break
		}
	}

	if stateCookie == nil {
		t.Fatalf("expected state cookie to be set")
	}
}

func TestLoginRouteShortCircuitsWhenSessionAlreadyValid(t *testing.T) {
	handler, err := New(context.Background(), http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusNoContent)
	}), &Config{
		OIDCProviderConfigEndpoint: testOIDCProvider.ConfigEndpoint,
		OIDCProviderClientID:       "anythingllm",
		OIDCProviderClientSecret:   "secret",
		OIDCProviderUsernameClaim:  "preferred_username",
		AnythingLLMBaseURL:         "https://anythingllm.example.com",
		AnythingLLMApiKey:          "api-key",
		AnythingLLMCreateUsers:     true,
		AnythingLLMDefaultRole:     "default",
		CallbackPath:               "/sso/callback",
		LoginPath:                  "/sso/login",
		SessionCookieName:          "_anythingllm_oidc_sso",
		SessionSecret:              "session-secret",
		SessionTTLSeconds:          3600,
	}, "anythingllm-oidc-sso")
	if err != nil {
		t.Fatalf("unexpected error creating middleware: %v", err)
	}

	middleware := handler.(*Middleware)

	sessionRecorder := httptest.NewRecorder()

	if err := middleware.writeSignedCookie(sessionRecorder, middleware.config.SessionCookieName, SessionPayload{
		Username:      "user",
		UsernameClaim: middleware.config.OIDCProviderUsernameClaim,
		ExpiresAt:     time.Now().Add(time.Hour).Unix(),
	}, time.Hour); err != nil {
		t.Fatalf("failed to seed session cookie: %v", err)
	}

	var sessionCookie *http.Cookie

	for _, cookie := range sessionRecorder.Result().Cookies() {
		if cookie.Name == middleware.config.SessionCookieName {
			sessionCookie = cookie
			break
		}
	}

	if sessionCookie == nil {
		t.Fatalf("expected seeded session cookie")
	}

	request := httptest.NewRequest(http.MethodGet, "https://llm.example.com/sso/login", nil)
	request.Header.Set("X-Forwarded-Proto", "https")
	request.AddCookie(sessionCookie)
	recorder := httptest.NewRecorder()

	handler.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusFound {
		t.Fatalf("expected status %d, got %d", http.StatusFound, recorder.Code)
	}

	if location := recorder.Header().Get("Location"); location != "https://llm.example.com/" {
		t.Fatalf("expected redirect to AnythingLLM root, got %q", location)
	}
}

func TestAnythingLLMLogoutDetectionTriggersOIDCProviderLogout(t *testing.T) {
	handler, err := New(context.Background(), http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		t.Fatalf("downstream should not be reached when AnythingLLM logout is detected")
	}), &Config{
		OIDCProviderConfigEndpoint:     testOIDCProvider.ConfigEndpoint,
		OIDCProviderClientID:           "anythingllm",
		OIDCProviderClientSecret:       "secret",
		OIDCProviderUsernameClaim:      "preferred_username",
		AnythingLLMBaseURL:             "https://anythingllm.example.com",
		AnythingLLMApiKey:              "api-key",
		AnythingLLMCreateUsers:         true,
		AnythingLLMDefaultRole:         "default",
		AnythingLLMLogoutDetectionPath: "/login",
		CallbackPath:                   "/sso/callback",
		LoginPath:                      "/sso/login",
		LogoutPath:                     "/sso/logout",
		LogoutFlow:                     "explicit",
		SessionCookieName:              "_anythingllm_oidc_sso",
		SessionSecret:                  "session-secret",
		SessionTTLSeconds:              3600,
	}, "anythingllm-oidc-sso")
	if err != nil {
		t.Fatalf("unexpected error creating middleware: %v", err)
	}

	middleware := handler.(*Middleware)

	sessionCookie := seedSessionCookie(t, middleware)

	request := httptest.NewRequest(http.MethodGet, "https://llm.example.com/login?nt=1", nil)
	request.Header.Set("X-Forwarded-Proto", "https")
	request.AddCookie(sessionCookie)
	recorder := httptest.NewRecorder()

	handler.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusFound {
		t.Fatalf("expected status %d, got %d", http.StatusFound, recorder.Code)
	}

	location := recorder.Header().Get("Location")

	if !strings.HasPrefix(location, testOIDCProvider.EndSessionEndpoint+"?") {
		t.Fatalf("expected redirect to OIDCProvider logout, got %q", location)
	}

	assertCookieCleared(t, recorder.Result().Cookies(), middleware.config.SessionCookieName)
}

func TestAnythingLLMLogoutDetectionSilentRestartsSSO(t *testing.T) {
	handler, err := New(context.Background(), http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		t.Fatalf("downstream should not be reached when AnythingLLM logout is detected")
	}), &Config{
		OIDCProviderConfigEndpoint:     testOIDCProvider.ConfigEndpoint,
		OIDCProviderClientID:           "anythingllm",
		OIDCProviderClientSecret:       "secret",
		OIDCProviderUsernameClaim:      "preferred_username",
		AnythingLLMBaseURL:             "https://anythingllm.example.com",
		AnythingLLMApiKey:              "api-key",
		AnythingLLMCreateUsers:         true,
		AnythingLLMDefaultRole:         "default",
		AnythingLLMLogoutDetectionPath: "/login",
		CallbackPath:                   "/sso/callback",
		LoginPath:                      "/sso/login",
		LogoutPath:                     "/sso/logout",
		LogoutFlow:                     "silent",
		SessionCookieName:              "_anythingllm_oidc_sso",
		SessionSecret:                  "session-secret",
		SessionTTLSeconds:              3600,
	}, "anythingllm-oidc-sso")
	if err != nil {
		t.Fatalf("unexpected error creating middleware: %v", err)
	}

	middleware := handler.(*Middleware)

	sessionCookie := seedSessionCookie(t, middleware)

	request := httptest.NewRequest(http.MethodGet, "https://llm.example.com/login?nt=1", nil)
	request.Header.Set("X-Forwarded-Proto", "https")
	request.AddCookie(sessionCookie)
	recorder := httptest.NewRecorder()

	handler.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusFound {
		t.Fatalf("expected status %d, got %d", http.StatusFound, recorder.Code)
	}

	location := recorder.Header().Get("Location")

	if !strings.HasPrefix(location, testOIDCProvider.AuthorizationEndpoint+"?") {
		t.Fatalf("expected redirect to OIDCProvider auth, got %q", location)
	}

	assertCookieCleared(t, recorder.Result().Cookies(), middleware.config.SessionCookieName)
}

func TestAnythingLLMLogoutDetectionPassesThroughWithoutSession(t *testing.T) {
	downstreamCalled := false

	handler, err := New(context.Background(), http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		downstreamCalled = true
		rw.WriteHeader(http.StatusNoContent)
	}), &Config{
		OIDCProviderConfigEndpoint:     testOIDCProvider.ConfigEndpoint,
		OIDCProviderClientID:           "anythingllm",
		OIDCProviderClientSecret:       "secret",
		OIDCProviderUsernameClaim:      "preferred_username",
		AnythingLLMBaseURL:             "https://anythingllm.example.com",
		AnythingLLMApiKey:              "api-key",
		AnythingLLMCreateUsers:         true,
		AnythingLLMDefaultRole:         "default",
		AnythingLLMLogoutDetectionPath: "/login",
		CallbackPath:                   "/sso/callback",
		LoginPath:                      "/sso/login",
		LogoutPath:                     "/sso/logout",
		LogoutFlow:                     "explicit",
		SessionCookieName:              "_anythingllm_oidc_sso",
		SessionSecret:                  "session-secret",
		SessionTTLSeconds:              3600,
	}, "anythingllm-oidc-sso")
	if err != nil {
		t.Fatalf("unexpected error creating middleware: %v", err)
	}

	request := httptest.NewRequest(http.MethodGet, "https://llm.example.com/login?nt=1", nil)
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("Accept", "text/html")
	recorder := httptest.NewRecorder()

	handler.ServeHTTP(recorder, request)

	if downstreamCalled {
		t.Fatalf("downstream should not be reached when no session is present")
	}

	if recorder.Code != http.StatusFound {
		t.Fatalf("expected status %d, got %d", http.StatusFound, recorder.Code)
	}

	if location := recorder.Header().Get("Location"); !strings.HasPrefix(location, testOIDCProvider.AuthorizationEndpoint+"?") {
		t.Fatalf("expected redirect to OIDCProvider auth (start login), got %q", location)
	}
}

func TestRejectsInvalidLogoutFlow(t *testing.T) {
	for _, logoutFlow := range []string{"explode", "oidcProvider"} {
		_, err := New(context.Background(), http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {}), &Config{
			OIDCProviderConfigEndpoint: testOIDCProvider.ConfigEndpoint,
			OIDCProviderClientID:       "anythingllm",
			OIDCProviderClientSecret:   "secret",
			AnythingLLMBaseURL:         "https://anythingllm.example.com",
			AnythingLLMApiKey:          "api-key",
			LogoutFlow:                 logoutFlow,
			SessionSecret:              "session-secret",
		}, "anythingllm-oidc-sso")
		if err == nil {
			t.Fatalf("expected error for invalid LogoutFlow %q", logoutFlow)
		}
	}
}

func seedSessionCookie(t *testing.T, m *Middleware) *http.Cookie {
	t.Helper()

	recorder := httptest.NewRecorder()

	if err := m.writeSignedCookie(recorder, m.config.SessionCookieName, SessionPayload{
		Username:      "user",
		UsernameClaim: m.config.OIDCProviderUsernameClaim,
		ExpiresAt:     time.Now().Add(time.Hour).Unix(),
	}, time.Hour); err != nil {
		t.Fatalf("failed to seed session cookie: %v", err)
	}

	for _, cookie := range recorder.Result().Cookies() {
		if cookie.Name == m.config.SessionCookieName {
			return cookie
		}
	}

	t.Fatalf("expected seeded session cookie")

	return nil
}

func assertCookieCleared(t *testing.T, cookies []*http.Cookie, name string) {
	t.Helper()

	for _, cookie := range cookies {
		if cookie.Name == name && cookie.MaxAge < 0 {
			return
		}
	}

	t.Fatalf("expected %q cookie to be cleared (MaxAge<0)", name)
}

func TestUnauthenticatedAssetRequestReturnsUnauthorizedInsteadOfRedirect(t *testing.T) {
	handler, err := New(context.Background(), http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusNoContent)
	}), &Config{
		OIDCProviderConfigEndpoint: testOIDCProvider.ConfigEndpoint,
		OIDCProviderClientID:       "anythingllm",
		OIDCProviderClientSecret:   "secret",
		OIDCProviderScopes:         "openid profile email",
		OIDCProviderUsernameClaim:  "preferred_username",
		AnythingLLMBaseURL:         "https://anythingllm.example.com",
		AnythingLLMApiKey:          "api-key",
		AnythingLLMCreateUsers:     true,
		AnythingLLMDefaultRole:     "default",
		CallbackPath:               "/sso/callback",
		SessionCookieName:          "_anythingllm_oidc_sso",
		SessionSecret:              "session-secret",
		SessionTTLSeconds:          3600,
	}, "anythingllm-oidc-sso")
	if err != nil {
		t.Fatalf("unexpected error creating middleware: %v", err)
	}

	request := httptest.NewRequest(http.MethodGet, "https://llm.example.com/manifest.json", nil)
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("Accept", "*/*")
	recorder := httptest.NewRecorder()

	handler.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("expected status %d, got %d", http.StatusUnauthorized, recorder.Code)
	}

	if location := recorder.Header().Get("Location"); location != "" {
		t.Fatalf("expected no redirect location, got %s", location)
	}
}

func TestReadSessionAcceptsMatchingUsernameClaim(t *testing.T) {
	handler, err := New(context.Background(), http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusNoContent)
	}), &Config{
		OIDCProviderConfigEndpoint: testOIDCProvider.ConfigEndpoint,
		OIDCProviderClientID:       "anythingllm",
		OIDCProviderClientSecret:   "secret",
		OIDCProviderUsernameClaim:  "email",
		AnythingLLMBaseURL:         "https://anythingllm.example.com",
		AnythingLLMApiKey:          "api-key",
		AnythingLLMCreateUsers:     true,
		AnythingLLMDefaultRole:     "default",
		SessionCookieName:          "_anythingllm_oidc_sso",
		SessionSecret:              "session-secret",
		SessionTTLSeconds:          3600,
	}, "anythingllm-oidc-sso")
	if err != nil {
		t.Fatalf("unexpected error creating middleware: %v", err)
	}

	middleware, ok := handler.(*Middleware)
	if !ok {
		t.Fatalf("expected *Middleware, got %T", handler)
	}

	cookieRecorder := httptest.NewRecorder()

	if err := middleware.writeSignedCookie(cookieRecorder, middleware.config.SessionCookieName, SessionPayload{
		Username:      "alice@example.com",
		UsernameClaim: "email",
		ExpiresAt:     time.Now().Add(time.Hour).Unix(),
	}, time.Hour); err != nil {
		t.Fatalf("failed to write session cookie: %v", err)
	}

	request := httptest.NewRequest(http.MethodGet, "https://llm.example.com/", nil)
	request.AddCookie(cookieRecorder.Result().Cookies()[0])

	session, ok := middleware.readSession(request)
	if !ok {
		t.Fatalf("expected session to be accepted")
	}

	if session.Username != "alice@example.com" {
		t.Fatalf("expected username to round-trip, got %q", session.Username)
	}
}

func TestReadSessionRejectsChangedUsernameClaim(t *testing.T) {
	handler, err := New(context.Background(), http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusNoContent)
	}), &Config{
		OIDCProviderConfigEndpoint: testOIDCProvider.ConfigEndpoint,
		OIDCProviderClientID:       "anythingllm",
		OIDCProviderClientSecret:   "secret",
		OIDCProviderUsernameClaim:  "email",
		AnythingLLMBaseURL:         "https://anythingllm.example.com",
		AnythingLLMApiKey:          "api-key",
		AnythingLLMCreateUsers:     true,
		AnythingLLMDefaultRole:     "default",
		SessionCookieName:          "_anythingllm_oidc_sso",
		SessionSecret:              "session-secret",
		SessionTTLSeconds:          3600,
	}, "anythingllm-oidc-sso")
	if err != nil {
		t.Fatalf("unexpected error creating middleware: %v", err)
	}

	middleware, ok := handler.(*Middleware)
	if !ok {
		t.Fatalf("expected *Middleware, got %T", handler)
	}

	cookieRecorder := httptest.NewRecorder()

	if err := middleware.writeSignedCookie(cookieRecorder, middleware.config.SessionCookieName, SessionPayload{
		Username:      "alice",
		UsernameClaim: "preferred_username",
		ExpiresAt:     time.Now().Add(time.Hour).Unix(),
	}, time.Hour); err != nil {
		t.Fatalf("failed to write session cookie: %v", err)
	}

	request := httptest.NewRequest(http.MethodGet, "https://llm.example.com/", nil)
	request.AddCookie(cookieRecorder.Result().Cookies()[0])

	if _, ok := middleware.readSession(request); ok {
		t.Fatalf("expected session to be rejected after username claim change")
	}
}

func TestReadSessionRejectsLegacySessionWithoutUsernameClaim(t *testing.T) {
	handler, err := New(context.Background(), http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusNoContent)
	}), &Config{
		OIDCProviderConfigEndpoint: testOIDCProvider.ConfigEndpoint,
		OIDCProviderClientID:       "anythingllm",
		OIDCProviderClientSecret:   "secret",
		OIDCProviderUsernameClaim:  "email",
		AnythingLLMBaseURL:         "https://anythingllm.example.com",
		AnythingLLMApiKey:          "api-key",
		AnythingLLMCreateUsers:     true,
		AnythingLLMDefaultRole:     "default",
		SessionCookieName:          "_anythingllm_oidc_sso",
		SessionSecret:              "session-secret",
		SessionTTLSeconds:          3600,
	}, "anythingllm-oidc-sso")
	if err != nil {
		t.Fatalf("unexpected error creating middleware: %v", err)
	}

	middleware, ok := handler.(*Middleware)
	if !ok {
		t.Fatalf("expected *Middleware, got %T", handler)
	}

	cookieRecorder := httptest.NewRecorder()

	if err := middleware.writeSignedCookie(cookieRecorder, middleware.config.SessionCookieName, struct {
		Username  string `json:"username"`
		ExpiresAt int64  `json:"expiresAt"`
	}{
		Username:  "alice",
		ExpiresAt: time.Now().Add(time.Hour).Unix(),
	}, time.Hour); err != nil {
		t.Fatalf("failed to write legacy session cookie: %v", err)
	}

	request := httptest.NewRequest(http.MethodGet, "https://llm.example.com/", nil)
	request.AddCookie(cookieRecorder.Result().Cookies()[0])

	if _, ok := middleware.readSession(request); ok {
		t.Fatalf("expected legacy session without usernameClaim to be rejected")
	}
}

func TestPublicURLDerivesFromForwardedHeaders(t *testing.T) {
	handler, err := New(context.Background(), http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusNoContent)
	}), &Config{
		OIDCProviderConfigEndpoint: testOIDCProvider.ConfigEndpoint,
		OIDCProviderClientID:       "anythingllm",
		OIDCProviderClientSecret:   "secret",
		AnythingLLMBaseURL:         "https://anythingllm.example.com",
		AnythingLLMApiKey:          "api-key",
		SessionSecret:              "session-secret",
	}, "anythingllm-oidc-sso")
	if err != nil {
		t.Fatalf("unexpected error creating middleware: %v", err)
	}

	middleware := handler.(*Middleware)

	request := httptest.NewRequest(http.MethodGet, "http://internal/", nil)
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("X-Forwarded-Host", "llm.example.com")

	if got := middleware.publicURL(request, "/sso/callback"); got != "https://llm.example.com/sso/callback" {
		t.Fatalf("expected publicURL to honor forwarded headers, got %q", got)
	}

	if got := middleware.publicURL(request, ""); got != "https://llm.example.com" {
		t.Fatalf("expected publicURL to return the bare base URL when path is empty, got %q", got)
	}
}

func TestPublicURLFallsBackToRequestHost(t *testing.T) {
	handler, err := New(context.Background(), http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusNoContent)
	}), &Config{
		OIDCProviderConfigEndpoint: testOIDCProvider.ConfigEndpoint,
		OIDCProviderClientID:       "anythingllm",
		OIDCProviderClientSecret:   "secret",
		AnythingLLMBaseURL:         "https://anythingllm.example.com",
		AnythingLLMApiKey:          "api-key",
		SessionSecret:              "session-secret",
	}, "anythingllm-oidc-sso")
	if err != nil {
		t.Fatalf("unexpected error creating middleware: %v", err)
	}

	middleware := handler.(*Middleware)

	request := httptest.NewRequest(http.MethodGet, "https://llm.example.com/sso/callback", nil)

	if got := middleware.publicURL(request, "/sso/callback"); got != "https://llm.example.com/sso/callback" {
		t.Fatalf("expected publicURL to derive scheme from req.TLS and host from req.Host, got %q", got)
	}
}

func TestServeHTTPBypassesAPIPaths(t *testing.T) {
	downstreamCalled := false

	handler, err := New(context.Background(), http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		downstreamCalled = true
		rw.WriteHeader(http.StatusOK)
	}), &Config{
		OIDCProviderConfigEndpoint: testOIDCProvider.ConfigEndpoint,
		OIDCProviderClientID:       "anythingllm",
		OIDCProviderClientSecret:   "secret",
		AnythingLLMBaseURL:         "https://anythingllm.example.com",
		AnythingLLMApiKey:          "api-key",
		CallbackPath:               "/sso/callback",
		SessionCookieName:          "_anythingllm_oidc_sso",
		SessionSecret:              "session-secret",
		SessionTTLSeconds:          3600,
	}, "anythingllm-oidc-sso")
	if err != nil {
		t.Fatalf("unexpected error creating middleware: %v", err)
	}

	request := httptest.NewRequest(http.MethodGet, "https://llm.example.com/api/v1/workspaces", nil)
	request.Header.Set("Accept", "application/json")
	recorder := httptest.NewRecorder()

	handler.ServeHTTP(recorder, request)

	if !downstreamCalled {
		t.Fatalf("expected /api/* requests to be passed through to the backend without authentication")
	}

	if recorder.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d", http.StatusOK, recorder.Code)
	}
}

func TestLogoutRedirectsToOIDCProviderLogout(t *testing.T) {
	handler, err := New(context.Background(), http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusNoContent)
	}), &Config{
		OIDCProviderConfigEndpoint: testOIDCProvider.ConfigEndpoint,
		OIDCProviderClientID:       "anythingllm",
		OIDCProviderClientSecret:   "secret",
		AnythingLLMBaseURL:         "https://anythingllm.example.com",
		AnythingLLMApiKey:          "api-key",
		LogoutPath:                 "/logout",
		SessionCookieName:          "_anythingllm_oidc_sso",
		SessionCookieSecure:        true,
		SessionSecret:              "session-secret",
	}, "anythingllm-oidc-sso")
	if err != nil {
		t.Fatalf("unexpected error creating middleware: %v", err)
	}

	request := httptest.NewRequest(http.MethodGet, "https://llm.example.com/logout", nil)
	request.Header.Set("X-Forwarded-Proto", "https")
	recorder := httptest.NewRecorder()

	handler.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusFound {
		t.Fatalf("expected status %d, got %d", http.StatusFound, recorder.Code)
	}

	location := recorder.Header().Get("Location")

	if !strings.HasPrefix(location, testOIDCProvider.EndSessionEndpoint+"?") {
		t.Fatalf("unexpected redirect location: %s", location)
	}

	if !strings.Contains(location, "client_id=anythingllm") {
		t.Fatalf("expected client_id in redirect location, got %s", location)
	}

	if !strings.Contains(location, "post_logout_redirect_uri=https%3A%2F%2Fllm.example.com%2F") {
		t.Fatalf("expected post_logout_redirect_uri in redirect location, got %s", location)
	}
}

func TestSyncDefaultWorkspacesAddsMissingMembershipOnly(t *testing.T) {
	t.Helper()

	var manageUsersCalls []string

	server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		rw.Header().Set("Content-Type", "application/json")

		switch req.URL.Path {
		case "/api/v1/workspaces":
			_ = json.NewEncoder(rw).Encode(map[string]any{
				"workspaces": []map[string]any{
					{"id": 10, "slug": "engineering", "name": "Engineering"},
					{"id": 20, "slug": "support", "name": "Support"},
				},
			})
		case "/api/v1/admin/workspaces/10/users":
			_ = json.NewEncoder(rw).Encode(map[string]any{
				"users": []map[string]any{
					{"userId": 7, "role": "default"},
				},
			})
		case "/api/v1/admin/workspaces/20/users":
			_ = json.NewEncoder(rw).Encode(map[string]any{
				"users": []map[string]any{
					{"userId": 1, "role": "admin"},
				},
			})
		case "/api/v1/admin/workspaces/support/manage-users":
			defer req.Body.Close()

			var body struct {
				UserIDs []int `json:"userIds"`
				Reset   bool  `json:"reset"`
			}

			if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
				t.Fatalf("failed to decode manage-users payload: %v", err)
			}

			if len(body.UserIDs) != 1 || body.UserIDs[0] != 7 {
				t.Fatalf("unexpected userIds payload: %+v", body.UserIDs)
			}

			if body.Reset {
				t.Fatalf("expected reset=false")
			}

			manageUsersCalls = append(manageUsersCalls, req.URL.Path)
			_ = json.NewEncoder(rw).Encode(map[string]any{
				"success": true,
				"error":   nil,
			})
		default:
			t.Fatalf("unexpected request path: %s", req.URL.Path)
		}
	}))
	defer server.Close()

	handler, err := New(context.Background(), http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusNoContent)
	}), &Config{
		OIDCProviderConfigEndpoint:        testOIDCProvider.ConfigEndpoint,
		OIDCProviderClientID:              "anythingllm",
		OIDCProviderClientSecret:          "secret",
		AnythingLLMBaseURL:                server.URL,
		AnythingLLMApiKey:                 "api-key",
		AnythingLLMDefaultWorkspacesSlugs: []string{"engineering", "support", "support"},
		SessionSecret:                     "session-secret",
	}, "anythingllm-oidc-sso")
	if err != nil {
		t.Fatalf("unexpected error creating middleware: %v", err)
	}

	middleware, ok := handler.(*Middleware)
	if !ok {
		t.Fatalf("expected *Middleware, got %T", handler)
	}

	if err := middleware.syncDefaultWorkspaces(context.Background(), 7); err != nil {
		t.Fatalf("unexpected sync error: %v", err)
	}

	if len(manageUsersCalls) != 1 {
		t.Fatalf("expected one manage-users call, got %d", len(manageUsersCalls))
	}
}
