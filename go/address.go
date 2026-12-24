package isis

import (
	"net/url"
	"strings"
)

func canonicalAddress(location *url.URL) string {
	return originOf(location) + location.EscapedPath()
}

func originOf(location *url.URL) string {
	return strings.ToLower(location.Scheme) + "://" + canonicalAuthority(location)
}

func canonicalAuthority(location *url.URL) string {
	host := strings.ToLower(location.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port := location.Port(); port != "" && port != defaultPort(location.Scheme) {
		host += ":" + port
	}
	return host
}

func defaultPort(scheme string) string {
	if strings.EqualFold(scheme, "http") {
		return "80"
	}
	return "443"
}

// CanonicalOrigin returns raw in the form isis compares origins and addresses: scheme and host
// lower-cased, the default port dropped, the path kept as written and a trailing slash removed. A
// value that is not an absolute URL comes back with only its trailing slashes removed.
func CanonicalOrigin(raw string) string {
	location, err := url.Parse(strings.TrimRight(raw, "/"))
	if err != nil || location.Scheme == "" || location.Host == "" {
		return strings.TrimRight(raw, "/")
	}
	return canonicalAddress(location)
}
