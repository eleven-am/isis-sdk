package isis

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"unicode/utf8"
)

const maxProofJSONDepth = 16

func decodeCanonicalBase64URL(text string) ([]byte, bool) {
	decoded, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil || base64.RawURLEncoding.EncodeToString(decoded) != text {
		return nil, false
	}
	return decoded, true
}

func parseStrictObject(raw []byte) (map[string]json.RawMessage, bool) {
	if !utf8.Valid(raw) || !json.Valid(raw) || hasLoneSurrogateEscape(raw) || violatesStructure(raw) {
		return nil, false
	}
	var members map[string]json.RawMessage
	if json.Unmarshal(raw, &members) != nil || members == nil {
		return nil, false
	}
	return members, true
}

type memberScope struct {
	names      map[string]struct{}
	expectName bool
}

func violatesStructure(raw []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var scopes []*memberScope
	completeValue := func() {
		if len(scopes) > 0 && scopes[len(scopes)-1].names != nil {
			scopes[len(scopes)-1].expectName = true
		}
	}
	for {
		token, err := decoder.Token()
		if err != nil {
			return false
		}
		switch value := token.(type) {
		case json.Delim:
			if (value == '{' || value == '[') && len(scopes) >= maxProofJSONDepth {
				return true
			}
			switch value {
			case '{':
				scopes = append(scopes, &memberScope{names: map[string]struct{}{}, expectName: true})
			case '[':
				scopes = append(scopes, &memberScope{})
			default:
				scopes = scopes[:len(scopes)-1]
				completeValue()
			}
		case string:
			if len(scopes) == 0 || scopes[len(scopes)-1].names == nil || !scopes[len(scopes)-1].expectName {
				completeValue()
				continue
			}
			scope := scopes[len(scopes)-1]
			if _, repeated := scope.names[value]; repeated {
				return true
			}
			scope.names[value] = struct{}{}
			scope.expectName = false
		case json.Number:
			if _, err := strconv.ParseFloat(value.String(), 64); err != nil {
				return true
			}
			completeValue()
		default:
			completeValue()
		}
	}
}

func hasLoneSurrogateEscape(raw []byte) bool {
	for at := 0; at < len(raw); at++ {
		if raw[at] != '\\' {
			continue
		}
		unit, isUnicodeEscape := unicodeEscape(raw, at)
		if !isUnicodeEscape {
			at++
			continue
		}
		at += 5
		switch {
		case isLowSurrogate(unit):
			return true
		case isHighSurrogate(unit):
			next, paired := unicodeEscape(raw, at+1)
			if !paired || !isLowSurrogate(next) {
				return true
			}
			at += 6
		}
	}
	return false
}

func unicodeEscape(raw []byte, at int) (uint16, bool) {
	if at+6 > len(raw) || raw[at] != '\\' || raw[at+1] != 'u' {
		return 0, false
	}
	unit, err := strconv.ParseUint(string(raw[at+2:at+6]), 16, 16)
	return uint16(unit), err == nil
}

func isHighSurrogate(unit uint16) bool { return unit >= 0xD800 && unit <= 0xDBFF }

func isLowSurrogate(unit uint16) bool { return unit >= 0xDC00 && unit <= 0xDFFF }
