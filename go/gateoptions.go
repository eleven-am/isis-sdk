package isis

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
)

// GateOption turns on an optional check of a Gate.
type GateOption func(*gateChecks) error

type gateChecks struct {
	prefix  string
	proxies []netip.Prefix
	origins []string
}

// WithPublicPathPrefix restores a fixed prefix stripped by a trusted proxy.
// Use /apps/books for a public /apps/books/library served internally as /library.
// Use nonempty unreserved ASCII segments without a trailing slash or dot segments.
// The incoming path / maps to the prefix itself. Relative paths and paths with
// literal or escaped dot segments fail with ErrInvalidToken. Standard profiles
// ignore the prefix when verifying assertions.
func WithPublicPathPrefix(prefix string) GateOption {
	return func(checks *gateChecks) error {
		path, ok := strings.CutPrefix(prefix, "/")
		if !ok {
			return errors.New("isis: public path prefix must start with /")
		}
		for segment := range strings.SplitSeq(path, "/") {
			if segment == "" || segment == "." || segment == ".." {
				return errors.New("isis: empty or dot segment in public path prefix")
			}
			for i := range len(segment) {
				if !isUnreserved(segment[i]) {
					return errors.New("isis: invalid character in public path prefix")
				}
			}
		}
		checks.prefix = prefix
		return nil
	}
}

// WithTrustedProxies makes the gate accept a request only when its peer address (RemoteAddr) lies
// inside one of prefixes; any other request fails with ErrUntrustedSource. It is an error to list no
// prefix. Behind a load balancer the peer is the balancer, so list it as well as the gate. A
// prefix must be valid and must not be an IPv4-mapped IPv6 prefix: list IPv4 prefixes as IPv4. A peer
// that is an IPv4-mapped IPv6 address, or carries an IPv6 zone, is compared without the mapping or zone.
func WithTrustedProxies(prefixes ...netip.Prefix) GateOption {
	return func(checks *gateChecks) error {
		if len(prefixes) == 0 {
			return errors.New("isis: WithTrustedProxies needs at least one prefix")
		}
		for _, prefix := range prefixes {
			if !prefix.IsValid() || prefix.Addr().Is4In6() {
				return fmt.Errorf("isis: WithTrustedProxies prefix %v is invalid or IPv4-mapped; list IPv4 prefixes as IPv4", prefix)
			}
		}
		checks.proxies = slices.Clone(prefixes)
		return nil
	}
}

// WithSessionOrigins makes the gate refuse, with ErrCrossOrigin, a request whose verified credential
// is a session and whose Origin header is present but is not one of origins, compared after
// CanonicalOrigin. Each origin must be an absolute http or https origin without path, query or
// fragment (one trailing slash is allowed), or the literal "null". Callers using a bearer token or a
// key are not checked, because the gate reads those only from the Authorization header. It is an
// error to list no origin or an invalid one.
func WithSessionOrigins(origins ...string) GateOption {
	return func(checks *gateChecks) error {
		if len(origins) == 0 {
			return errors.New("isis: WithSessionOrigins needs at least one origin")
		}
		checks.origins = make([]string, len(origins))
		for position, origin := range origins {
			if err := checkOriginEntry(origin); err != nil {
				return err
			}
			checks.origins[position] = CanonicalOrigin(origin)
		}
		return nil
	}
}

func (checks gateChecks) checkPeer(request *http.Request) error {
	if checks.proxies == nil {
		return nil
	}
	peer, ok := peerAddress(request.RemoteAddr)
	if ok && slices.ContainsFunc(checks.proxies, func(prefix netip.Prefix) bool { return prefix.Contains(peer) }) {
		return nil
	}
	return ErrUntrustedSource
}

func (checks gateChecks) checkOrigin(request *http.Request, caller Caller) error {
	origin := request.Header.Get("Origin")
	if checks.origins == nil || caller.Credential != CredentialSession || origin == "" {
		return nil
	}
	if slices.Contains(checks.origins, CanonicalOrigin(origin)) {
		return nil
	}
	return ErrCrossOrigin
}

func peerAddress(remote string) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	address, err := netip.ParseAddr(host)
	return address.WithZone("").Unmap(), err == nil
}
