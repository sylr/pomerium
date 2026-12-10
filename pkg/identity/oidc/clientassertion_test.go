package oidc_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/pomerium/pomerium/pkg/identity/oauth"
	"github.com/pomerium/pomerium/pkg/identity/oidc"
	"github.com/pomerium/pomerium/pkg/identity/pkce"
)

func TestClientAssertion(t *testing.T) {
	ctx, clearTimeout := context.WithTimeout(t.Context(), time.Second*10)
	t.Cleanup(clearTimeout)

	redirectURL, _ := url.Parse("https://localhost/oauth2/callback")
	jwtSigner, jwks := setupJWTSigning(t)

	assertionFile := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(assertionFile, []byte("ASSERTION_1\n"), 0o600))

	var mu sync.Mutex
	var tokenRequests []*http.Request
	var tokenForms []url.Values

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			json.NewEncoder(w).Encode(map[string]any{
				"issuer":              srv.URL,
				"jwks_uri":            srv.URL + "/jwks",
				"token_endpoint":      srv.URL + "/token",
				"userinfo_endpoint":   srv.URL + "/userinfo",
				"revocation_endpoint": srv.URL + "/revoke",
			})
		case "/jwks":
			json.NewEncoder(w).Encode(jwks)
		case "/token", "/revoke":
			require.NoError(t, r.ParseForm())
			mu.Lock()
			tokenRequests = append(tokenRequests, r)
			tokenForms = append(tokenForms, r.PostForm)
			mu.Unlock()
			if r.URL.Path == "/revoke" {
				return
			}

			now := time.Now()
			idToken, err := jwt.Signed(jwtSigner).Claims(jwt.Claims{
				Issuer:   srv.URL,
				Subject:  "USER_ID",
				Audience: jwt.Audience{"CLIENT_ID"},
				Expiry:   jwt.NewNumericDate(now.Add(time.Hour)),
				IssuedAt: jwt.NewNumericDate(now),
			}).Serialize()
			require.NoError(t, err)
			json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "ACCESS_TOKEN",
				"token_type":    "Bearer",
				"refresh_token": "REFRESH_TOKEN",
				"expires_in":    3600,
				"id_token":      idToken,
			})
		case "/userinfo":
			json.NewEncoder(w).Encode(map[string]any{"sub": "USER_ID"})
		default:
			assert.Failf(t, "unexpected http request", "url: %s", r.URL.String())
		}
	}))
	t.Cleanup(srv.Close)

	p, err := oidc.New(ctx, &oauth.Options{
		ProviderURL:         srv.URL,
		RedirectURL:         redirectURL,
		ClientID:            "CLIENT_ID",
		ClientAssertionFile: assertionFile,
	})
	require.NoError(t, err)

	assertClientAuth := func(t *testing.T, i int, expectedAssertion string) {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		require.Len(t, tokenForms, i+1)
		assert.Empty(t, tokenRequests[i].Header.Values("Authorization"), "must not send an Authorization header")
		form := tokenForms[i]
		assert.Equal(t, "CLIENT_ID", form.Get("client_id"))
		assert.Equal(t, oidc.ClientAssertionTypeJWTBearer, form.Get("client_assertion_type"))
		assert.Equal(t, expectedAssertion, form.Get("client_assertion"))
		assert.NotContains(t, form, "client_secret")
	}

	t.Run("exchange", func(t *testing.T) {
		verifier := oauth2.GenerateVerifier()
		exchangeCtx := pkce.WithPKCE(ctx, pkce.Params{Verifier: verifier, Method: "S256"})
		var claims Claims
		_, err := p.Authenticate(exchangeCtx, "CODE", &claims)
		require.NoError(t, err)
		assertClientAuth(t, 0, "ASSERTION_1")
		assert.Equal(t, "authorization_code", tokenForms[0].Get("grant_type"))
		assert.Equal(t, "CODE", tokenForms[0].Get("code"))
		assert.Equal(t, verifier, tokenForms[0].Get("code_verifier"), "PKCE verifier must be kept")
	})

	t.Run("refresh after rotation", func(t *testing.T) {
		require.NoError(t, os.WriteFile(assertionFile, []byte("ASSERTION_2"), 0o600))
		var claims Claims
		_, err := p.Refresh(ctx, &oauth2.Token{RefreshToken: "REFRESH_TOKEN"}, &claims)
		require.NoError(t, err)
		assertClientAuth(t, 1, "ASSERTION_2")
		assert.Equal(t, "refresh_token", tokenForms[1].Get("grant_type"))
		assert.Equal(t, "REFRESH_TOKEN", tokenForms[1].Get("refresh_token"))
	})

	t.Run("revoke", func(t *testing.T) {
		require.NoError(t, p.Revoke(ctx, &oauth2.Token{AccessToken: "ACCESS_TOKEN"}))
		assertClientAuth(t, 2, "ASSERTION_2")
	})

	t.Run("empty file", func(t *testing.T) {
		require.NoError(t, os.WriteFile(assertionFile, []byte(" \n"), 0o600))
		var claims Claims
		_, err := p.Refresh(ctx, &oauth2.Token{RefreshToken: "REFRESH_TOKEN"}, &claims)
		assert.ErrorContains(t, err, "is empty")
		mu.Lock()
		assert.Len(t, tokenForms, 3, "no request must be sent")
		mu.Unlock()
	})

	t.Run("missing file", func(t *testing.T) {
		require.NoError(t, os.Remove(assertionFile))
		var claims Claims
		_, err := p.Refresh(ctx, &oauth2.Token{RefreshToken: "REFRESH_TOKEN"}, &claims)
		assert.ErrorIs(t, err, os.ErrNotExist)
	})
}

// newAssertionProvider starts an identity provider whose discovery document
// is built by discovery and whose other endpoints are served by handler.
func newAssertionProvider(
	t *testing.T,
	discovery func(srvURL string) map[string]any,
	handler http.HandlerFunc,
) (*oidc.Provider, string) {
	t.Helper()

	assertionFile := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(assertionFile, []byte("ASSERTION"), 0o600))

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/openid-configuration" {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(discovery(srv.URL))
			return
		}
		handler(w, r)
	}))
	t.Cleanup(srv.Close)

	p, err := oidc.New(t.Context(), &oauth.Options{
		ProviderURL:         srv.URL,
		RedirectURL:         &url.URL{Scheme: "https", Host: "localhost"},
		ClientID:            "CLIENT_ID",
		ClientAssertionFile: assertionFile,
	})
	require.NoError(t, err)
	return p, assertionFile
}

func TestClientAssertionDoesNotFollowRedirects(t *testing.T) {
	t.Parallel()

	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			t.Parallel()

			elsewhere := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				assert.Failf(t, "redirect followed", "url: %s", r.URL.String())
			}))
			t.Cleanup(elsewhere.Close)

			p, _ := newAssertionProvider(t, func(srvURL string) map[string]any {
				return map[string]any{
					"issuer":              srvURL,
					"token_endpoint":      srvURL + "/token",
					"revocation_endpoint": srvURL + "/revoke",
				}
			}, func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, elsewhere.URL+r.URL.Path, status)
			})

			var claims Claims
			_, err := p.Refresh(t.Context(), &oauth2.Token{RefreshToken: "REFRESH_TOKEN"}, &claims)
			assert.Error(t, err, "refresh")
			err = p.Revoke(t.Context(), &oauth2.Token{AccessToken: "ACCESS_TOKEN"})
			assert.Error(t, err, "revoke")
		})
	}
}

func TestClientAssertionRevokeRejected(t *testing.T) {
	t.Parallel()

	p, _ := newAssertionProvider(t, func(srvURL string) map[string]any {
		return map[string]any{
			"issuer":              srvURL,
			"token_endpoint":      srvURL + "/token",
			"revocation_endpoint": srvURL + "/revoke",
		}
	}, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"error":"invalid_client"}`))
	})

	err := p.Revoke(t.Context(), &oauth2.Token{AccessToken: "ACCESS_TOKEN"})
	assert.ErrorContains(t, err, "401")
}

func TestClientAssertionEndpointValidation(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name          string
		tokenEndpoint string
		err           string
	}{
		{"plain http", "http://idp.example.com/token", "must use https"},
		{"credentials in url", "https://user:pass@idp.example.com/token", "must not contain credentials"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			p, _ := newAssertionProvider(t, func(srvURL string) map[string]any {
				return map[string]any{"issuer": srvURL, "token_endpoint": tc.tokenEndpoint}
			}, func(_ http.ResponseWriter, r *http.Request) {
				assert.Failf(t, "unexpected http request", "url: %s", r.URL.String())
			})

			var claims Claims
			_, err := p.Refresh(t.Context(), &oauth2.Token{RefreshToken: "REFRESH_TOKEN"}, &claims)
			assert.ErrorContains(t, err, tc.err)
			assert.NotContains(t, err.Error(), "pass", "the error must not leak the password")
		})
	}
}

func TestClientAssertionDevicePollingRereadsFile(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var assertions []string
	var assertionFile string

	p, file := newAssertionProvider(t, func(srvURL string) map[string]any {
		return map[string]any{"issuer": srvURL, "token_endpoint": srvURL + "/token"}
	}, func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, r.ParseForm())
		mu.Lock()
		assertions = append(assertions, r.PostForm.Get("client_assertion"))
		n := len(assertions)
		mu.Unlock()

		// Rotate the token, then ask the client to poll again.
		require.NoError(t, os.WriteFile(assertionFile, []byte(fmt.Sprintf("ASSERTION_%d", n+1)), 0o600))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		if n < 2 {
			w.Write([]byte(`{"error":"authorization_pending"}`))
		} else {
			w.Write([]byte(`{"error":"access_denied"}`))
		}
	})
	assertionFile = file

	var claims Claims
	_, err := p.DeviceAccessToken(t.Context(), &oauth2.DeviceAuthResponse{
		DeviceCode: "DEVICE_CODE",
		Interval:   1,
		Expiry:     time.Now().Add(time.Minute),
	}, &claims)
	assert.Error(t, err)

	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, []string{"ASSERTION", "ASSERTION_2"}, assertions)
}
