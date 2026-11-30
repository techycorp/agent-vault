package mitm

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/Infisical/agent-vault/internal/brokercore"
)

func TestPlainActionFor(t *testing.T) {
	cases := []struct {
		loopback bool
		port     int
		want     plainAction
	}{
		{true, 80, plainKeep},
		{true, 3000, plainKeep},
		{false, 80, plainUpgrade},
		{false, 8080, plainRefuse},
		{false, 443, plainRefuse},
	}
	for _, c := range cases {
		if got := plainActionFor(c.loopback, c.port); got != c.want {
			t.Errorf("plainActionFor(%v, %d) = %v, want %v", c.loopback, c.port, got, c.want)
		}
	}
}

func TestCarriesCredential(t *testing.T) {
	cases := []struct {
		name   string
		inject *brokercore.InjectResult
		want   bool
	}{
		{"nil", nil, false},
		{"headers", &brokercore.InjectResult{Headers: map[string]string{"Authorization": "x"}}, true},
		{"substitutions", &brokercore.InjectResult{Substitutions: []brokercore.ResolvedSubstitution{{}}}, true},
		{"passthrough service", &brokercore.InjectResult{MatchedName: "auth"}, false},
		{"unmatched passthrough", &brokercore.InjectResult{Passthrough: true, Headers: map[string]string{"A": "b"}}, false},
	}
	for _, c := range cases {
		if got := carriesCredential(c.inject); got != c.want {
			t.Errorf("%s: carriesCredential = %v, want %v", c.name, got, c.want)
		}
	}
}

func lookupOf(m map[string][]string) lookupFunc {
	return func(_ context.Context, host string) ([]netip.Addr, error) {
		raw, ok := m[host]
		if !ok {
			return nil, errors.New("no such host")
		}
		out := make([]netip.Addr, 0, len(raw))
		for _, r := range raw {
			out = append(out, netip.MustParseAddr(r))
		}
		return out, nil
	}
}

func TestLoopbackAddr(t *testing.T) {
	lookup := lookupOf(map[string][]string{
		"local.test":  {"127.0.0.1", "::1"},
		"mixed.test":  {"127.0.0.1", "203.0.113.7"},
		"public.test": {"203.0.113.7"},
		"mapped.test": {"::ffff:127.0.0.1"},
	})
	cases := []struct {
		host string
		want string // "" = not loopback
	}{
		{"127.0.0.1", "127.0.0.1"},
		{"[::1]", "::1"},
		{"::1", "::1"},
		{"203.0.113.7", ""},
		{"local.test", "127.0.0.1"},
		{"mapped.test", "127.0.0.1"},
		{"mixed.test", ""},
		{"public.test", ""},
		{"unknown.test", ""},
	}
	for _, c := range cases {
		addr, ok := loopbackAddr(context.Background(), c.host, lookup)
		got := ""
		if ok {
			got = addr.String()
		}
		if got != c.want {
			t.Errorf("loopbackAddr(%q) = %q, want %q", c.host, got, c.want)
		}
	}
}

// syncBuffer is a log sink safe for the proxy's goroutines.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// plainProxy is a proxy whose vault adds a bearer for example.com and
// local.test (and nothing for open.example.com), resolving names with
// lookup, dialing through dial, logging into the returned buffer.
func plainProxy(t *testing.T, lookup lookupFunc, dial func(ctx context.Context, network, addr string) (net.Conn, error)) (*http.Client, *Proxy, *syncBuffer) {
	t.Helper()
	sr := validTokenResolver("av_sess_ok",
		&brokercore.ProxyScope{VaultID: "v1", VaultName: "default", VaultRole: "proxy"})
	bearer := fakeInjectResult{result: &brokercore.InjectResult{
		MatchedName: "plan",
		Headers:     map[string]string{"Authorization": "Bearer injected-secret"},
	}}
	cp := &fakeCredProvider{byHost: map[string]fakeInjectResult{
		"example.com":      bearer,
		"local.test":       bearer,
		"open.example.com": {result: &brokercore.InjectResult{MatchedName: "open"}},
	}}
	logs := &syncBuffer{}
	proxyURL, roots, p := setupProxy(t, sr, cp, func(o *Options) {
		o.Logger = slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelInfo}))
	})
	p.lookup = lookup
	p.upstream.DialContext = dial
	return newTrustingClient(proxyURL, url.User("av_sess_ok"), roots), p, logs
}

// dialer maps each "host:port" to a real address and records every dial.
type dialer struct {
	mu     sync.Mutex
	routes map[string]string
	dialed []string
}

func (d *dialer) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.dialed = append(d.dialed, addr)
	to, ok := d.routes[addr]
	d.mu.Unlock()
	if !ok {
		return nil, errors.New("test dialer: no route to " + addr)
	}
	var nd net.Dialer
	return nd.DialContext(ctx, network, to)
}

func (d *dialer) seen() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.dialed...)
}

// TestMITMForwardUpgradesAPlainCredentialRequestToHTTPS: a plain-HTTP
// request to port 80 that would carry the vault's credential is sent to
// the host's port 443 over TLS, the response says so, and it is logged.
func TestMITMForwardUpgradesAPlainCredentialRequestToHTTPS(t *testing.T) {
	var sawAuth, sawHost string
	var sawTLS bool
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAuth = r.Header.Get("Authorization")
		sawHost = r.Host
		sawTLS = r.TLS != nil
		_, _ = io.WriteString(w, "over-tls")
	}))
	defer upstream.Close()
	d := &dialer{routes: map[string]string{"example.com:443": upstream.Listener.Addr().String()}}
	client, p, logs := plainProxy(t, lookupOf(map[string][]string{"example.com": {"203.0.113.7"}}), d.dial)
	roots := x509.NewCertPool()
	roots.AddCert(upstream.Certificate())
	p.upstream.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}

	resp, err := client.Get("http://example.com/v1/models")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "over-tls" {
		t.Fatalf("status %d body %q", resp.StatusCode, body)
	}
	if got := resp.Header.Get(UpgradedHeader); got != "https" {
		t.Errorf("%s = %q, want https", UpgradedHeader, got)
	}
	if !sawTLS || sawAuth != "Bearer injected-secret" || sawHost != "example.com" {
		t.Errorf("upstream saw tls=%v auth=%q host=%q", sawTLS, sawAuth, sawHost)
	}
	if got := d.seen(); len(got) != 1 || got[0] != "example.com:443" {
		t.Errorf("dialed %v, want [example.com:443]", got)
	}
	log := logs.String()
	for _, want := range []string{"sent upstream as https", "service=plan", "target=example.com:80", "vault_name=default", "sent_to=https://example.com:443"} {
		if !strings.Contains(log, want) {
			t.Errorf("log lacks %q:\n%s", want, log)
		}
	}
}

// TestMITMForwardRefusesAPlainCredentialRequestToAnotherPort: on a port
// other than 80, a non-loopback request that would carry the credential is
// refused with why, logged, and never dialed.
func TestMITMForwardRefusesAPlainCredentialRequestToAnotherPort(t *testing.T) {
	d := &dialer{routes: map[string]string{}}
	client, _, logs := plainProxy(t, lookupOf(map[string][]string{"example.com": {"203.0.113.7"}}), d.dial)

	resp, err := client.Get("http://example.com:8080/v1/models")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	var body struct{ Error, Message string }
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body.Error != PlainHTTPRefused {
		t.Errorf("error = %q, want %q", body.Error, PlainHTTPRefused)
	}
	if !strings.Contains(body.Message, `won't send the "plan" credential over plain HTTP to example.com:8080`) {
		t.Errorf("message = %q", body.Message)
	}
	if got := resp.Header.Get(brokercore.ProxyErrorHeader); got != "true" {
		t.Errorf("%s = %q, want true", brokercore.ProxyErrorHeader, got)
	}
	if got := d.seen(); len(got) != 0 {
		t.Errorf("dialed %v; a refused request must not reach upstream", got)
	}
	log := logs.String()
	for _, want := range []string{"refused", "service=plan", "target=example.com:8080"} {
		if !strings.Contains(log, want) {
			t.Errorf("log lacks %q:\n%s", want, log)
		}
	}
}

// TestMITMForwardKeepsAPlainCredentialRequestToALoopbackNamePinned: a name
// that resolves only to loopback stays plain HTTP (it never leaves the
// machine), dialed at the address it resolved to, with its own Host.
func TestMITMForwardKeepsAPlainCredentialRequestToALoopbackNamePinned(t *testing.T) {
	var sawAuth, sawHost string
	var sawTLS bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAuth = r.Header.Get("Authorization")
		sawHost = r.Host
		sawTLS = r.TLS != nil
		_, _ = io.WriteString(w, "plain-local")
	}))
	defer upstream.Close()
	_, port, _ := net.SplitHostPort(upstream.Listener.Addr().String())
	pinned := net.JoinHostPort("127.0.0.1", port)
	d := &dialer{routes: map[string]string{pinned: pinned}}
	client, _, logs := plainProxy(t, lookupOf(map[string][]string{"local.test": {"127.0.0.1"}}), d.dial)

	resp, err := client.Get("http://local.test:" + port + "/account")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "plain-local" {
		t.Fatalf("status %d body %q", resp.StatusCode, body)
	}
	if sawTLS || sawAuth != "Bearer injected-secret" || sawHost != "local.test:"+port {
		t.Errorf("upstream saw tls=%v auth=%q host=%q", sawTLS, sawAuth, sawHost)
	}
	if got := d.seen(); len(got) != 1 || got[0] != pinned {
		t.Errorf("dialed %v, want [%s]", got, pinned)
	}
	if got := resp.Header.Get(UpgradedHeader); got != "" {
		t.Errorf("%s = %q on a kept request", UpgradedHeader, got)
	}
	if strings.Contains(logs.String(), "plain HTTP request carrying a credential") {
		t.Errorf("a kept request was logged as upgraded or refused:\n%s", logs.String())
	}
}

// TestMITMForwardLeavesAPlainRequestWithNoCredentialAlone: a service that
// adds nothing (passthrough) is forwarded plain to the port asked, as
// before.
func TestMITMForwardLeavesAPlainRequestWithNoCredentialAlone(t *testing.T) {
	var sawTLS bool
	var sawAuth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawTLS = r.TLS != nil
		sawAuth = r.Header.Get("Authorization")
		_, _ = io.WriteString(w, "open")
	}))
	defer upstream.Close()
	d := &dialer{routes: map[string]string{"open.example.com:8080": upstream.Listener.Addr().String()}}
	client, _, logs := plainProxy(t, lookupOf(nil), d.dial)

	resp, err := client.Get("http://open.example.com:8080/")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "open" {
		t.Fatalf("status %d body %q", resp.StatusCode, body)
	}
	if sawTLS || sawAuth != "" {
		t.Errorf("upstream saw tls=%v auth=%q", sawTLS, sawAuth)
	}
	if got := d.seen(); len(got) != 1 || got[0] != "open.example.com:8080" {
		t.Errorf("dialed %v", got)
	}
	if resp.Header.Get(UpgradedHeader) != "" || strings.Contains(logs.String(), "plain HTTP request carrying a credential") {
		t.Errorf("a request with no credential was upgraded or refused")
	}
}

// TestMITMForwardAnswersADestinations407As502: a 407 from the destination
// never reaches the client as a 407 (a client would take it for Agent
// Vault refusing its session); it gets a 502 naming the destination, and
// the proxy logs it. Control: the same destination's 200 goes through.
func TestMITMForwardAnswersADestinations407As502(t *testing.T) {
	status := http.StatusProxyAuthRequired
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Proxy-Authenticate", `Basic realm="not-agent-vault"`)
		w.WriteHeader(status)
		_, _ = io.WriteString(w, "from the destination")
	}))
	defer upstream.Close()
	d := &dialer{routes: map[string]string{"open.example.com:8080": upstream.Listener.Addr().String()}}
	client, _, logs := plainProxy(t, lookupOf(nil), d.dial)

	resp, err := client.Get("http://open.example.com:8080/")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	var body struct{ Error, Message string }
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway || body.Error != "upstream_proxy_auth" {
		t.Fatalf("status %d error %q, want 502 upstream_proxy_auth", resp.StatusCode, body.Error)
	}
	if resp.Header.Get("Proxy-Authenticate") != "" {
		t.Errorf("the destination's Proxy-Authenticate reached the client")
	}
	if !strings.Contains(body.Message, "open.example.com:8080 answered 407") {
		t.Errorf("message %q doesn't name the destination", body.Message)
	}
	log := logs.String()
	for _, want := range []string{"upstream answered 407; sent on as 502", "target=open.example.com:8080", "vault_name=default"} {
		if !strings.Contains(log, want) {
			t.Errorf("log lacks %q:\n%s", want, log)
		}
	}

	status = http.StatusOK
	ok, err := client.Get("http://open.example.com:8080/")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	ok.Body.Close()
	if ok.StatusCode != http.StatusOK {
		t.Fatalf("control: status %d, want 200", ok.StatusCode)
	}
}
