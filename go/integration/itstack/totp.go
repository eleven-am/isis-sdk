//go:build integration

package itstack

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"
)

type authenticator struct {
	key  []byte
	last string
}

func loadAuthenticator(totpFile string) (*authenticator, error) {
	raw, err := os.ReadFile(totpFile)
	if err != nil {
		return nil, fmt.Errorf("read the authenticator file: %w", err)
	}
	line, _, _ := strings.Cut(string(raw), "\n")
	parsed, err := url.Parse(strings.TrimSpace(line))
	if err != nil {
		return nil, fmt.Errorf("parse the authenticator URL: %w", err)
	}
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(parsed.Query().Get("secret")))
	if err != nil {
		return nil, fmt.Errorf("decode the authenticator secret: %w", err)
	}
	return &authenticator{key: key}, nil
}

func (auth *authenticator) nextCode() string {
	for {
		if code := auth.codeAt(time.Now()); code != auth.last {
			auth.last = code
			return code
		}
		time.Sleep(time.Second)
	}
}

func (auth *authenticator) codeAt(moment time.Time) string {
	counter := make([]byte, 8)
	binary.BigEndian.PutUint64(counter, uint64(moment.Unix()/30))
	mac := hmac.New(sha1.New, auth.key)
	mac.Write(counter)
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	value := (binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff) % 1_000_000
	return fmt.Sprintf("%06d", value)
}

func untilNextWindow() time.Duration {
	return time.Duration(30-time.Now().Unix()%30+1) * time.Second
}
