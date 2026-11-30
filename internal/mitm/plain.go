package mitm

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/Infisical/agent-vault/internal/brokercore"
)

// A credential never crosses a network in the clear. On the plain-HTTP
// forward path, a request the matched service would add a credential to
// stays plain only when its target is this machine's loopback; to port 80
// it is sent as https to port 443 (the client is told by a header); to any
// other port it is refused, saying why. Both are logged.

// UpgradedHeader is set on the response to a plain-HTTP request Agent
// Vault sent upstream as https.
const UpgradedHeader = "X-Agent-Vault-Upgraded"

// PlainHTTPRefused is the error code of a refused plain-HTTP request.
const PlainHTTPRefused = "plain_http_credential_refused"

type plainAction int

const (
	plainKeep plainAction = iota
	plainUpgrade
	plainRefuse
)

// plainActionFor decides a plain-HTTP request that would carry a
// credential, given whether its target is loopback and its port.
func plainActionFor(loopback bool, port int) plainAction {
	switch {
	case loopback:
		return plainKeep
	case port == 80:
		return plainUpgrade
	default:
		return plainRefuse
	}
}

// carriesCredential reports whether inject adds anything secret: headers
// or substitutions. A passthrough service, or an unmatched host forwarded
// as-is, adds none.
func carriesCredential(inject *brokercore.InjectResult) bool {
	return inject != nil && !inject.Passthrough &&
		(len(inject.Headers) > 0 || len(inject.Substitutions) > 0)
}

// lookupFunc resolves a host name to addresses (net.Resolver.LookupNetIP's
// shape), injected so tests needn't touch DNS.
type lookupFunc func(ctx context.Context, host string) ([]netip.Addr, error)

func defaultLookup(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// loopbackAddr is host's loopback address when host is one (a literal, or a
// name every address of which is loopback): the address to dial, so the
// request can't be steered off the machine by a second lookup. ok is false
// for anything else, a name that doesn't resolve included.
func loopbackAddr(ctx context.Context, host string, lookup lookupFunc) (addr netip.Addr, ok bool) {
	if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return ip, ip.IsLoopback()
	}
	addrs, err := lookup(ctx, host)
	if err != nil || len(addrs) == 0 {
		return netip.Addr{}, false
	}
	for _, a := range addrs {
		if !a.Unmap().IsLoopback() {
			return netip.Addr{}, false
		}
	}
	return addrs[0].Unmap(), true
}

// plainRoute is where a plain-HTTP request that carries a credential goes:
// its scheme, the host:port to dial, and whether it was upgraded; or
// refused.
type plainRoute struct {
	scheme   string
	dial     string
	upgraded bool
	refused  bool
}

// routePlainHTTP applies the rule above to a request for host:port whose
// service is inject's, logging every upgrade and refusal.
func (p *Proxy) routePlainHTTP(
	ctx context.Context,
	host string,
	port int,
	inject *brokercore.InjectResult,
	scope *brokercore.ProxyScope,
) plainRoute {
	target := net.JoinHostPort(host, strconv.Itoa(port))
	if !carriesCredential(inject) {
		return plainRoute{scheme: "http", dial: target}
	}
	loopback, isLoopback := loopbackAddr(ctx, host, p.lookup)
	attrs := []any{
		slog.String("vault_id", scope.VaultID),
		slog.String("vault_name", scope.VaultName),
		slog.String("service", inject.MatchedName),
		slog.String("target", target),
	}
	switch plainActionFor(isLoopback, port) {
	case plainKeep:
		return plainRoute{scheme: "http", dial: net.JoinHostPort(loopback.String(), strconv.Itoa(port))}
	case plainUpgrade:
		upgraded := net.JoinHostPort(host, "443")
		p.logger.Warn("plain HTTP request carrying a credential sent upstream as https",
			append(attrs, slog.String("sent_to", "https://"+upgraded))...)
		return plainRoute{scheme: "https", dial: upgraded, upgraded: true}
	default:
		p.logger.Warn("plain HTTP request carrying a credential refused", attrs...)
		return plainRoute{refused: true}
	}
}

// writePlainRefusal answers a refused plain-HTTP request with why.
func writePlainRefusal(w http.ResponseWriter, service, target string) {
	name := service
	if name == "" {
		name = "matched service's"
	} else {
		name = fmt.Sprintf("%q", name)
	}
	brokercore.WriteProxyError(w, http.StatusForbidden, PlainHTTPRefused,
		fmt.Sprintf("Agent Vault won't send the %s credential over plain HTTP to %s (not this machine's loopback, not port 80): use https://", name, target))
}
