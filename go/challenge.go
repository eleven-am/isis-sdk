package isis

import (
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	schemeBearer = "Bearer"
	schemeDPoP   = "DPoP"

	codeInvalidToken         = "invalid_token"
	codeInvalidDPoPProof     = "invalid_dpop_proof"
	codeInsufficientScope    = "insufficient_scope"
	codeInsufficientUserAuth = "insufficient_user_authentication"
	codeUseDPoPNonce         = "use_dpop_nonce"
	headerWWWAuthenticate    = "WWW-Authenticate"
)

type challengeParameter struct {
	name  string
	value string
}

func formatChallenge(scheme string, parameters ...challengeParameter) string {
	var challenge strings.Builder
	challenge.WriteString(scheme)
	separator := " "
	for _, parameter := range parameters {
		if parameter.value == "" {
			continue
		}
		challenge.WriteString(separator)
		challenge.WriteString(parameter.name)
		challenge.WriteString(`="`)
		challenge.WriteString(strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(parameter.value))
		challenge.WriteString(`"`)
		separator = ", "
	}
	return challenge.String()
}

func ParseChallenge(header http.Header) *OAuthError {
	for _, line := range header.Values(headerWWWAuthenticate) {
		scheme, parameters := splitChallenge(line)
		code := parameters["error"]
		if code == "" || (!strings.EqualFold(scheme, schemeBearer) && !strings.EqualFold(scheme, schemeDPoP)) {
			continue
		}
		failure := &OAuthError{Code: code, Description: parameters["error_description"]}
		if seconds, err := strconv.ParseInt(parameters["max_age"], 10, 64); err == nil && seconds >= 0 {
			failure.MaxAge = time.Duration(seconds) * time.Second
		}
		failure.ACRValues = strings.Fields(parameters["acr_values"])
		return failure
	}
	return nil
}

func splitChallenge(line string) (string, map[string]string) {
	scheme, rest, _ := strings.Cut(strings.TrimSpace(line), " ")
	parameters := map[string]string{}
	for rest = strings.TrimSpace(rest); rest != ""; rest = strings.TrimLeft(rest, ", ") {
		name, remainder, found := strings.Cut(rest, "=")
		if !found {
			break
		}
		value, remainder := readParameterValue(remainder)
		parameters[strings.ToLower(strings.TrimSpace(name))] = value
		rest = remainder
	}
	return scheme, parameters
}

func readParameterValue(text string) (string, string) {
	if !strings.HasPrefix(text, `"`) {
		value, remainder, _ := strings.Cut(text, ",")
		return strings.TrimSpace(value), remainder
	}
	var value strings.Builder
	for index := 1; index < len(text); index++ {
		switch character := text[index]; {
		case character == '\\' && index+1 < len(text):
			index++
			value.WriteByte(text[index])
		case character == '"':
			return value.String(), text[index+1:]
		default:
			value.WriteByte(character)
		}
	}
	return value.String(), ""
}
