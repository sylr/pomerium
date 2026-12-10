package oidc

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"

	"golang.org/x/oauth2"

	"github.com/pomerium/pomerium/internal/version"
)

// ClientAssertionTypeJWTBearer is the client assertion type defined by RFC 7523 §2.2.
const ClientAssertionTypeJWTBearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" //nolint:gosec // a URN, not a credential

// ReadClientAssertion reads a client assertion, such as a Kubernetes projected
// service account token, from a file.
//
// Workload identity tokens are rotated in place by the platform that issues
// them, so the file is read again for every request rather than cached.
func ReadClientAssertion(path string) (string, error) {
	bs, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("identity/oidc: failed to read client assertion: %w", err)
	}
	assertion := strings.TrimSpace(string(bs))
	if assertion == "" {
		return "", fmt.Errorf("identity/oidc: client assertion file %s is empty", path)
	}
	return assertion, nil
}

// validateClientAssertionEndpoint checks that an endpoint can be sent a client
// assertion: over https (http only to a loopback address, for local
// development) and without credentials in the URL, which Go would turn into
// an Authorization header next to the assertion.
func validateClientAssertionEndpoint(endpoint string) (*url.URL, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, fmt.Errorf("identity/oidc: invalid endpoint %q: %w", endpoint, err)
	}
	if u.User != nil {
		return nil, fmt.Errorf("identity/oidc: endpoint %s must not contain credentials when using a client assertion", u.Redacted())
	}
	switch {
	case strings.EqualFold(u.Scheme, "https"):
	case strings.EqualFold(u.Scheme, "http") && isLoopback(u.Hostname()):
	default:
		return nil, fmt.Errorf("identity/oidc: endpoint %s must use https when using a client assertion", u.Redacted())
	}
	return u, nil
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// clientAssertionClient returns an HTTP client that adds the client assertion
// to POST requests sent to endpoint and never follows redirects, which would
// send the form, assertion included, to another location.
func (p *Provider) clientAssertionClient(ctx context.Context, endpoint string) (*http.Client, error) {
	u, err := validateClientAssertionEndpoint(endpoint)
	if err != nil {
		return nil, err
	}

	base := http.DefaultTransport
	if c, ok := ctx.Value(oauth2.HTTPClient).(*http.Client); ok && c.Transport != nil {
		base = c.Transport
	}

	return &http.Client{
		Transport: &clientAssertionTransport{
			base:     base,
			endpoint: u,
			path:     p.clientAssertionFile,
		},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

// withClientAssertion returns a context whose oauth2 HTTP client adds the
// client assertion to POST requests sent to the token endpoint. It returns ctx
// unchanged when no client assertion is configured.
//
// A transport is used, rather than extra oauth2.AuthCodeOption values, so that
// the refresh grant, which accepts no options, is covered as well.
func (p *Provider) withClientAssertion(ctx context.Context, oa *oauth2.Config) (context.Context, error) {
	if p.clientAssertionFile == "" {
		return ctx, nil
	}
	client, err := p.clientAssertionClient(ctx, oa.Endpoint.TokenURL)
	if err != nil {
		return nil, err
	}
	return context.WithValue(ctx, oauth2.HTTPClient, client), nil
}

// revokeWithClientAssertion sends an RFC 7009 revocation request
// authenticated with the client assertion.
func (p *Provider) revokeWithClientAssertion(ctx context.Context, params url.Values) error {
	client, err := p.clientAssertionClient(ctx, p.RevocationURL)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.RevocationURL, strings.NewReader(params.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", version.UserAgent())
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("identity/oidc: revoke failed: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("identity/oidc: revoke failed: %s", resp.Status)
	}
	return nil
}

type clientAssertionTransport struct {
	base     http.RoundTripper
	endpoint *url.URL
	path     string
}

func (t *clientAssertionTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method != http.MethodPost || !sameEndpoint(req.URL, t.endpoint) {
		return t.base.RoundTrip(req)
	}

	closeBody := func() {
		if req.Body != nil {
			_ = req.Body.Close()
		}
	}

	// Read the file for each request: device flow polling sends several
	// requests through one client, and the token may rotate in between.
	assertion, err := ReadClientAssertion(t.path)
	if err != nil {
		closeBody()
		return nil, err
	}

	form := url.Values{}
	if req.Body != nil {
		bs, err := io.ReadAll(req.Body)
		closeBody()
		if err != nil {
			return nil, fmt.Errorf("identity/oidc: failed to read token request: %w", err)
		}
		form, err = url.ParseQuery(string(bs))
		if err != nil {
			return nil, fmt.Errorf("identity/oidc: failed to parse token request: %w", err)
		}
	}

	// Client authentication must use exactly one method (RFC 6749 §2.3).
	form.Del("client_secret")
	form.Set("client_assertion_type", ClientAssertionTypeJWTBearer)
	form.Set("client_assertion", assertion)
	body := []byte(form.Encode())

	req = req.Clone(req.Context())
	req.Header.Del("Authorization")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Content-Length", strconv.Itoa(len(body)))
	req.ContentLength = int64(len(body))
	req.Body = io.NopCloser(bytes.NewReader(body))
	req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(body)), nil
	}
	return t.base.RoundTrip(req)
}

// sameEndpoint compares scheme, host, path and query: a query parameter can
// select a tenant.
func sameEndpoint(a, b *url.URL) bool {
	return strings.EqualFold(a.Scheme, b.Scheme) &&
		strings.EqualFold(a.Host, b.Host) &&
		a.EscapedPath() == b.EscapedPath() &&
		a.RawQuery == b.RawQuery
}
