package config

import (
	"context"
	"errors"
	"fmt"
	"slices"

	oteltrace "go.opentelemetry.io/otel/trace"

	"github.com/pomerium/pomerium/internal/urlutil"
	identitypb "github.com/pomerium/pomerium/pkg/grpc/identity"
	"github.com/pomerium/pomerium/pkg/identity"
	"github.com/pomerium/pomerium/pkg/identity/oauth/github"
	"github.com/pomerium/pomerium/pkg/identity/oidc"
	"github.com/pomerium/pomerium/pkg/identity/oidc/hosted"
)

var identityProviderVersions = map[string]int64{
	github.Name: github.Version,
}

// GetIdentityProviderForID returns the identity provider associated with the given IDP id.
// If none is found the default provider is returned.
func (o *Options) GetIdentityProviderForID(idpID string) (*identitypb.Provider, error) {
	for p := range o.GetAllPolicies() {
		idp, err := o.GetIdentityProviderForPolicy(p)
		if err != nil {
			return nil, err
		}
		if idp.GetId() == idpID {
			return idp, nil
		}
	}

	return o.GetIdentityProviderForPolicy(nil)
}

// GetIdentityProviderForPolicy gets the identity provider associated with the given policy.
// If policy is nil, or changes none of the default settings, the default provider is returned.
func (o *Options) GetIdentityProviderForPolicy(policy *Policy) (*identitypb.Provider, error) {
	clientSecret, err := o.GetClientSecret()
	if err != nil {
		return nil, err
	}

	authenticateURL, err := o.GetAuthenticateURL()
	if err != nil {
		return nil, err
	}

	idp := &identitypb.Provider{
		AuthenticateServiceUrl: authenticateURL.String(),
		ClientId:               o.ClientID,
		ClientSecret:           clientSecret,
		ClientAssertionFile:    o.ClientAssertionFile,
		Type:                   o.Provider,
		Scopes:                 o.Scopes,
		Url:                    o.ProviderURL,
		RequestParams:          o.RequestParams,
		Version:                identityProviderVersions[o.Provider],
	}
	if v := o.IDPAccessTokenAllowedAudiences; v != nil {
		idp.AccessTokenAllowedAudiences = &identitypb.Provider_StringList{
			Values: slices.Clone(*v),
		}
	}
	if policy != nil {
		if policy.IDPClientID != "" {
			idp.ClientId = policy.IDPClientID
		}
		if policy.IDPClientSecret != "" {
			idp.ClientSecret = policy.IDPClientSecret
			idp.ClientAssertionFile = ""
		}
		if v := policy.IDPAccessTokenAllowedAudiences; v != nil {
			idp.AccessTokenAllowedAudiences = &identitypb.Provider_StringList{
				Values: slices.Clone(*v),
			}
		}
	}
	// The new Hosted Authenticate OIDC flow requires some additional configuration.
	if o.Provider == hosted.Name {
		if err := hosted.DeriveProviderInfo(idp, o); err != nil {
			return nil, err
		}
	}
	idp.Id = idp.Hash()
	return idp, nil
}

// GetIdentityProviderForRequestURL gets the identity provider associated with the given request URL.
func (o *Options) GetIdentityProviderForRequestURL(requestURL string) (*identitypb.Provider, error) {
	u, err := urlutil.ParseAndValidateURL(requestURL)
	if err != nil {
		return nil, err
	}

	for p := range o.GetAllPolicies() {
		if p.Matches(u, o.IsRuntimeFlagSet(RuntimeFlagMatchAnyIncomingPort)) {
			return o.GetIdentityProviderForPolicy(p)
		}
	}
	return o.GetIdentityProviderForPolicy(nil)
}

// GetAuthenticator gets the authenticator for the given IDP id.
func (o *Options) GetAuthenticator(ctx context.Context, tracerProvider oteltrace.TracerProvider, idpID string) (identity.Authenticator, error) {
	redirectURL, err := o.GetAuthenticateRedirectURL()
	if err != nil {
		return nil, err
	}

	idp, err := o.GetIdentityProviderForID(idpID)
	if err != nil {
		return nil, err
	}

	return identity.GetIdentityProvider(ctx, tracerProvider, idp, redirectURL,
		o.RuntimeFlags[RuntimeFlagRefreshSessionAtIDTokenExpiration])
}

// validateClientAssertion checks that a client assertion file, when set, is
// the only client credential and is used with a provider that supports it.
func (o *Options) validateClientAssertion() error {
	if o.ClientAssertionFile == "" {
		return nil
	}
	if o.ClientSecret != "" || o.ClientSecretFile != "" {
		return errors.New("config: idp_client_assertion_file cannot be used with idp_client_secret or idp_client_secret_file")
	}
	// The provider may be set by another source (YAML or the settings API)
	// and is then checked when the merged configuration is validated.
	if o.Provider != "" && o.Provider != oidc.Name {
		return fmt.Errorf("config: idp_client_assertion_file is only supported with idp_provider %q", oidc.Name)
	}
	return nil
}
