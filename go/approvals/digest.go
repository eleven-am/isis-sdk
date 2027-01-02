// Package approvals guards app operations with durable, one-use Isis approvals.
package approvals

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"regexp"
	"time"
	"unicode/utf8"
)

var (
	actionShape  = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,63}$`)
	versionShape = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	uuidShape    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

const maximumArguments = 1 << 20

// ActionDigest encodes a versioned action and exact application-supplied argument bytes.
// The caller owns the deterministic encoding of structured arguments.
func ActionDigest(actionType, version string, arguments []byte) (string, error) {
	if !actionShape.MatchString(actionType) || !versionShape.MatchString(version) || len(arguments) > maximumArguments {
		return "", errors.New("isis approvals: invalid action, version, or argument size")
	}
	return framedDigest("isis.approval.action.v1\x00", []byte(actionType), []byte(version), arguments), nil
}

func framedDigest(domain string, values ...[]byte) string {
	h := sha256.New()
	_, _ = h.Write([]byte(domain))
	for _, value := range values {
		_, _ = h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(value))))
		_, _ = h.Write(value)
	}
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

func validDisplay(value string) bool {
	return utf8.ValidString(value) && value != "" && utf8.RuneCountInString(value) <= maxDisplayRunes
}

func live(deadline, now time.Time) bool { return !deadline.IsZero() && now.Before(deadline) }

func pollDisposition(code string, interval time.Duration) (Status, time.Duration) {
	switch code {
	case "authorization_pending", "temporarily_unavailable":
		return Pending, interval
	case "slow_down":
		return Pending, min(interval+InitialPollSeconds*time.Second, MaxLifetimeSeconds*time.Second)
	case "access_denied":
		return Refused, interval
	case "expired_token":
		return Expired, interval
	default:
		return Unknown, interval
	}
}
