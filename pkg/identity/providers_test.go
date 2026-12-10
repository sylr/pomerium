package identity

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/pomerium/pomerium/pkg/identity/oauth"
	"github.com/pomerium/pomerium/pkg/identity/oidc"
	"github.com/pomerium/pomerium/pkg/identity/oidc/okta"
)

func TestNewAuthenticator_ClientAssertion(t *testing.T) {
	t.Parallel()

	valid := oauth.Options{
		ProviderName:        oidc.Name,
		ProviderURL:         "https://dex.example.com",
		ClientID:            "pomerium",
		ClientAssertionFile: "/var/run/secrets/tokens/dex/token",
	}
	assert.NoError(t, validateClientAssertion(&valid))

	for _, tc := range []struct {
		name string
		edit func(o *oauth.Options)
		err  string
	}{
		{"other provider", func(o *oauth.Options) { o.ProviderName = okta.Name }, `not supported by provider "okta"`},
		{"with client secret", func(o *oauth.Options) { o.ClientSecret = "secret" }, "cannot be used with a client secret"},
		{"without client ID", func(o *oauth.Options) { o.ClientID = "" }, "requires a client ID"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			o := valid
			tc.edit(&o)
			_, err := NewAuthenticator(t.Context(), noop.NewTracerProvider(), o)
			assert.ErrorContains(t, err, tc.err)
		})
	}
}
