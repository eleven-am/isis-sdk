package isis

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

const unreservedPunctuation = "-._~"
const pathPunctuation = "!$&'()*+,;=:@/"

var targetParts = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.-]*)://([^/?#]*)([^?#]*)`)
var originPrefix = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://[^/?#]*`)

func normalizedTarget(raw string) string {
	parts := targetParts.FindStringSubmatch(raw)
	if parts == nil {
		return ""
	}
	scheme := asciiLower(parts[1])
	authority, authorityOK := normalizedAuthority(scheme, parts[2])
	path, pathOK := normalizedPath(parts[3])
	if !authorityOK || !pathOK {
		return ""
	}
	return scheme + "://" + authority + path
}

func requestPath(requestURI string) string {
	target := originPrefix.ReplaceAllString(requestURI, "")
	if cut := strings.IndexAny(target, "?#"); cut >= 0 {
		return target[:cut]
	}
	return target
}

func normalizedAuthority(scheme string, authority string) (string, bool) {
	hostPort := authority[strings.LastIndexByte(authority, '@')+1:]
	portStart := portSeparator(hostPort)
	host, port := hostPort, ""
	if portStart >= 0 {
		host, port = hostPort[:portStart], hostPort[portStart+1:]
	}
	host = asciiLower(host)
	if host == "" || strings.ContainsRune(host, '%') || hasNonASCII(host) {
		return "", false
	}
	defaultPort := "443"
	if scheme == "http" {
		defaultPort = "80"
	}
	if port == "" || port == defaultPort {
		return host, true
	}
	return host + ":" + port, true
}

func portSeparator(hostPort string) int {
	if !strings.HasPrefix(hostPort, "[") {
		return strings.LastIndexByte(hostPort, ':')
	}
	searchFrom := max(strings.IndexByte(hostPort, ']'), 0)
	separator := strings.IndexByte(hostPort[searchFrom:], ':')
	if separator < 0 {
		return -1
	}
	return searchFrom + separator
}

func asciiLower(text string) string {
	lowered := []byte(text)
	for index, character := range lowered {
		if character >= 'A' && character <= 'Z' {
			lowered[index] = character + ('a' - 'A')
		}
	}
	return string(lowered)
}

func hasNonASCII(text string) bool {
	for index := 0; index < len(text); index++ {
		if text[index] >= 0x80 {
			return true
		}
	}
	return false
}

// mountedPath restores a stripped mount only after checking the decoded segments.
func mountedPath(prefix, path string) (string, bool) {
	if path == "/" {
		return prefix, true
	}
	escaped, ok := normalizedEscapes(path)
	if !ok || !strings.HasPrefix(escaped, "/") {
		return "", false
	}
	for part := range strings.SplitSeq(escaped, "/") {
		if part == "." || part == ".." {
			return "", false
		}
	}
	return prefix + escaped, true
}

func normalizedPath(raw string) (string, bool) {
	escaped, ok := normalizedEscapes(raw)
	if !ok {
		return "", false
	}
	path := removeDotSegments(escaped)
	if path == "" {
		return "/", true
	}
	return path, true
}

func normalizedEscapes(path string) (string, bool) {
	var normalized strings.Builder
	for index := 0; index < len(path); index++ {
		character := path[index]
		if character != '%' {
			writePathByte(&normalized, character, false)
			continue
		}
		if index+2 >= len(path) || !isHex(path[index+1]) || !isHex(path[index+2]) {
			return "", false
		}
		decoded, _ := strconv.ParseUint(path[index+1:index+3], 16, 8)
		writePathByte(&normalized, byte(decoded), true)
		index += 2
	}
	return normalized.String(), true
}

func writePathByte(normalized *strings.Builder, character byte, wasEscaped bool) {
	switch {
	case isUnreserved(character):
		normalized.WriteByte(character)
	case !wasEscaped && strings.IndexByte(pathPunctuation, character) >= 0:
		normalized.WriteByte(character)
	default:
		fmt.Fprintf(normalized, "%%%02X", character)
	}
}

func isUnreserved(character byte) bool {
	return character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' || strings.IndexByte(unreservedPunctuation, character) >= 0
}

func isHex(character byte) bool {
	return character >= '0' && character <= '9' || character >= 'a' && character <= 'f' || character >= 'A' && character <= 'F'
}

func removeDotSegments(path string) string {
	if path == "" {
		return ""
	}
	segments := strings.Split(path, "/")[1:]
	resolved := make([]string, 0, len(segments))
	for index, segment := range segments {
		last := index == len(segments)-1
		switch segment {
		case ".":
		case "..":
			if len(resolved) > 0 {
				resolved = resolved[:len(resolved)-1]
			}
		default:
			resolved = append(resolved, segment)
			continue
		}
		if last {
			resolved = append(resolved, "")
		}
	}
	return "/" + strings.Join(resolved, "/")
}
