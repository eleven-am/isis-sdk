package isis

import (
	"fmt"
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

// CanonicalOrigin returns raw as the origin isis compares: scheme://host[:port] with scheme and host
// lower-cased, the default port dropped and no path. A value that is not an absolute URL, such as the
// "null" origin, comes back with only its trailing slashes removed.
func CanonicalOrigin(raw string) string {
	location, err := url.Parse(strings.TrimRight(raw, "/"))
	if err != nil || location.Scheme == "" || location.Host == "" {
		return strings.TrimRight(raw, "/")
	}
	return originOf(location)
}

func canonicalAddressOf(raw string) string {
	location, err := url.Parse(strings.TrimRight(raw, "/"))
	if err != nil || location.Scheme == "" || location.Host == "" {
		return strings.TrimRight(raw, "/")
	}
	return canonicalAddress(location)
}

// checkOriginEntry returns an error unless raw is "null" or an absolute http(s) origin: no user
// information, path, query or fragment, apart from one trailing slash.
func checkOriginEntry(raw string) error {
	if raw == "null" {
		return nil
	}
	location, err := url.Parse(strings.TrimSuffix(raw, "/"))
	scheme := ""
	if err == nil {
		scheme = strings.ToLower(location.Scheme)
	}
	if err != nil || (scheme != "http" && scheme != "https") || location.Hostname() == "" ||
		location.User != nil || location.Path != "" || location.RawQuery != "" || location.Fragment != "" || location.ForceQuery {
		return fmt.Errorf("isis: WithSessionOrigins entry %q is not an origin such as https://app.example.com", raw)
	}
	return nil
}
