package config

import (
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/internal/testutil"
	"github.com/pomerium/pomerium/pkg/grpc/identity"
	"github.com/pomerium/pomerium/pkg/identity/oidc"
)

func TestOptions_GetIdentityProviderForPolicy(t *testing.T) {
	exampleScopes := []string{"scope1", "scope2", "scope3"}
	exampleRequestParams := map[string]string{"extra-param": "param-value"}
	exampleAccessTokenAllowedAudiences := []string{"audience1", "audience2"}
	opts := &Options{
		AuthenticateURLString:          "https://authenticate.example.com",
		ClientID:                       "client-id",
		ClientSecret:                   "client-secret",
		Provider:                       oidc.Name,
		ProviderURL:                    "https://my-idp.example.com",
		Scopes:                         exampleScopes,
		RequestParams:                  exampleRequestParams,
		IDPAccessTokenAllowedAudiences: &exampleAccessTokenAllowedAudiences,
	}
	idp, err := opts.GetIdentityProviderForPolicy(nil)
	require.NoError(t, err)

	assert.Equal(t, "https://authenticate.example.com", idp.AuthenticateServiceUrl)
	assert.Equal(t, "client-id", idp.ClientId)
	assert.Equal(t, "client-secret", idp.ClientSecret)
	assert.Equal(t, oidc.Name, idp.Type)
	assert.Equal(t, "https://my-idp.example.com", idp.Url)
	assert.Equal(t, exampleScopes, idp.Scopes)
	assert.Equal(t, exampleRequestParams, idp.RequestParams)
	assert.Equal(t, exampleAccessTokenAllowedAudiences, idp.AccessTokenAllowedAudiences.GetValues())

	// If a Policy is provided, it may override the client credentials and
	// access token allowed audiences.
	perPolicyAccessTokenAllowedAudiences := []string{"per-policy-allowed-audience"}
	idp, err = opts.GetIdentityProviderForPolicy(&Policy{
		IDPClientID:                    "per-policy-client-id",
		IDPClientSecret:                "per-policy-client-secret",
		IDPAccessTokenAllowedAudiences: &perPolicyAccessTokenAllowedAudiences,
	})
	require.NoError(t, err)

	assert.Equal(t, "https://authenticate.example.com", idp.AuthenticateServiceUrl)
	assert.Equal(t, "per-policy-client-id", idp.ClientId)
	assert.Equal(t, "per-policy-client-secret", idp.ClientSecret)
	assert.Equal(t, oidc.Name, idp.Type)
	assert.Equal(t, "https://my-idp.example.com", idp.Url)
	assert.Equal(t, exampleScopes, idp.Scopes)
	assert.Equal(t, exampleRequestParams, idp.RequestParams)
	assert.Equal(t, perPolicyAccessTokenAllowedAudiences, idp.AccessTokenAllowedAudiences.GetValues())
}

func TestOptions_ClientAssertionFile(t *testing.T) {
	t.Parallel()

	newOptions := func() *Options {
		return &Options{
			AuthenticateURLString: "https://authenticate.example.com",
			ClientID:              "client-id",
			ClientAssertionFile:   "/var/run/secrets/tokens/dex/token",
			Provider:              oidc.Name,
			ProviderURL:           "https://dex.example.com",
		}
	}
	opts := newOptions()
	require.NoError(t, opts.validateClientAssertion())

	idp, err := opts.GetIdentityProviderForPolicy(nil)
	require.NoError(t, err)
	assert.Equal(t, "/var/run/secrets/tokens/dex/token", idp.ClientAssertionFile)
	assert.Empty(t, idp.ClientSecret)

	// A route that sets its own client ID keeps the assertion.
	idp, err = opts.GetIdentityProviderForPolicy(&Policy{IDPClientID: "other-client"})
	require.NoError(t, err)
	assert.Equal(t, "/var/run/secrets/tokens/dex/token", idp.ClientAssertionFile)

	// A route that sets its own client secret uses it instead of the assertion.
	idp, err = opts.GetIdentityProviderForPolicy(&Policy{IDPClientSecret: "route-secret"})
	require.NoError(t, err)
	assert.Empty(t, idp.ClientAssertionFile)
	assert.Equal(t, "route-secret", idp.ClientSecret)

	for _, tc := range []struct {
		name string
		edit func(o *Options)
		err  string
	}{
		{"with client secret", func(o *Options) { o.ClientSecret = "secret" }, "cannot be used with idp_client_secret"},
		{"with client secret file", func(o *Options) { o.ClientSecretFile = "/secret" }, "cannot be used with idp_client_secret"},
		{"unsupported provider", func(o *Options) { o.Provider = "okta" }, `only supported with idp_provider "oidc"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := newOptions()
			tc.edit(o)
			assert.ErrorContains(t, o.validateClientAssertion(), tc.err)
		})
	}

	// A settings record may set the file while the provider comes from YAML.
	o := newOptions()
	o.Provider = ""
	assert.NoError(t, o.validateClientAssertion())
}

func TestPoliciesWithDifferentAudiencesShareProviderID(t *testing.T) {
	// ENG-2977: routes with different idp_access_token_allowed_audiences but the
	// same IdP should produce the same provider ID so users don't get forced to
	// re-login when navigating between them.
	opts := &Options{
		AuthenticateURLString: "https://authenticate.example.com",
		ClientID:              "client-id",
		ClientSecret:          "client-secret",
		Provider:              oidc.Name,
		ProviderURL:           "https://my-idp.example.com",
	}

	aud1 := []string{"audience1", "audience2"}
	aud2 := []string{"audience3"}

	idpNoAudiences, err := opts.GetIdentityProviderForPolicy(nil)
	require.NoError(t, err)

	idpWithAud1, err := opts.GetIdentityProviderForPolicy(&Policy{
		IDPAccessTokenAllowedAudiences: &aud1,
	})
	require.NoError(t, err)

	idpWithAud2, err := opts.GetIdentityProviderForPolicy(&Policy{
		IDPAccessTokenAllowedAudiences: &aud2,
	})
	require.NoError(t, err)

	assert.Equal(t, idpNoAudiences.GetId(), idpWithAud1.GetId(),
		"provider ID should not change when audiences are set")
	assert.Equal(t, idpNoAudiences.GetId(), idpWithAud2.GetId(),
		"provider ID should not change with different audiences")

	// Verify that audiences are still correctly populated on the provider
	// (the field still exists, just doesn't affect the hash).
	assert.Nil(t, idpNoAudiences.AccessTokenAllowedAudiences)
	assert.Equal(t, aud1, idpWithAud1.AccessTokenAllowedAudiences.GetValues())
	assert.Equal(t, aud2, idpWithAud2.AccessTokenAllowedAudiences.GetValues())
}

func TestHostedAuthenticateDerivedCredentials(t *testing.T) {
	// The credentials for hosted authenticate should be derived from the shared
	// secret deterministically.
	sharedSecret := []byte("12345678901234567890123456789012")

	opts := &Options{
		AuthenticateURLString: "https://authenticate.example.com",
		Provider:              "hosted",
		SharedKey:             base64.StdEncoding.EncodeToString(sharedSecret),
	}
	idp, err := opts.GetIdentityProviderForPolicy(nil)

	require.NoError(t, err)
	testutil.AssertProtoEqual(t, &identity.Provider{
		Id:                     "MYyOB5SZpAVTcgxvNqn06lhNq0VdantTikkv6QN0Z9B",
		AuthenticateServiceUrl: "https://authenticate.example.com",
		ClientId:               "https://authenticate.example.com",
		ClientSecret:           "dR0xnpwDSEWtwK/Gve7jL/u0p/ja3j4oW0i83AtdrJe28XFBWG8BQT5cqn11fzBUJqwkY9SBei/DTpo1FxvOAw",
		Type:                   "hosted",
		Url:                    "https://authenticate.pomerium.app",
	}, idp)
}
