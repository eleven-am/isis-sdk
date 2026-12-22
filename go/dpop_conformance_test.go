package isis

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	updateVectorsVariable = "ISIS_UPDATE_VECTORS"
	vectorTarget          = "https://api.example.test/v1/things"
	vectorAccessToken     = "vector-access-token"
)

var vectorNow = time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

type proofVerification struct {
	Method      string    `json:"method"`
	URL         string    `json:"url"`
	AccessToken string    `json:"access_token"`
	Thumbprint  string    `json:"jkt"`
	At          time.Time `json:"at"`
}

type proofVector struct {
	Name          string            `json:"name"`
	Proof         string            `json:"proof"`
	Verify        proofVerification `json:"verify"`
	Presentations int               `json:"presentations"`
	Failure       string            `json:"failure"`
}

func proofVectorsPath() string {
	return filepath.Join("..", "spec", "dpop", "v1", "proofs.json")
}

func TestDPoPVectorsMatchTheVerifier(t *testing.T) {
	raw, err := os.ReadFile(proofVectorsPath())
	if err != nil {
		t.Fatal(err)
	}
	var vectors []proofVector
	if err := json.Unmarshal(raw, &vectors); err != nil || len(vectors) == 0 {
		t.Fatalf("unreadable vector file: %v", err)
	}
	for _, entry := range vectors {
		t.Run(entry.Name, func(t *testing.T) {
			clock := func() time.Time { return entry.Verify.At }
			verifier := newDPoPVerifier(clock, NewCappedReplayStore(maxRememberedProofs, clock))
			presentation := dpopPresentation{proof: entry.Proof, method: entry.Verify.Method, target: entry.Verify.URL, accessToken: entry.Verify.AccessToken, thumbprint: entry.Verify.Thumbprint}
			for range entry.Presentations - 1 {
				if err := verifier.verify(t.Context(), presentation); err != nil {
					t.Fatalf("an earlier presentation was refused: %v", err)
				}
			}
			err = verifier.verify(t.Context(), presentation)
			if entry.Failure == "" {
				if err != nil {
					t.Fatalf("a valid proof was refused: %v", err)
				}
				return
			}
			var failure *DPoPProofError
			if !errors.As(err, &failure) || !errors.Is(err, ErrDPoPProof) || !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("expected a DPoP proof failure for %s, got %v", entry.Failure, err)
			}
			if string(failure.ProofReason) != entry.Failure {
				t.Fatalf("expected the proof to fail as %s, got %s: %v", entry.Failure, failure.ProofReason, err)
			}
		})
	}
}

func TestDPoPVectorsHaveNotDriftedFromTheirSpecification(t *testing.T) {
	raw, err := os.ReadFile(proofVectorsPath())
	if err != nil {
		t.Fatal(err)
	}
	var onDisk []proofVector
	if err := json.Unmarshal(raw, &onDisk); err != nil {
		t.Fatal(err)
	}
	if got, want := vectorOutlines(onDisk), vectorOutlines(generateProofVectors(t)); !reflect.DeepEqual(got, want) {
		t.Fatalf("spec/dpop/v1/proofs.json no longer matches the vector specification; regenerate it with %s=1\n got  %v\n want %v", updateVectorsVariable, got, want)
	}
}

func TestWriteDPoPVectors(t *testing.T) {
	if os.Getenv(updateVectorsVariable) == "" {
		t.Skipf("set %s=1 to rewrite %s", updateVectorsVariable, proofVectorsPath())
	}
	var encoded bytes.Buffer
	encoder := json.NewEncoder(&encoded)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(generateProofVectors(t)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(proofVectorsPath(), encoded.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

type vectorOutline struct {
	Name          string
	Verify        proofVerification
	Presentations int
	Failure       string
}

func vectorOutlines(vectors []proofVector) []vectorOutline {
	outlines := make([]vectorOutline, len(vectors))
	for index, entry := range vectors {
		verify := entry.Verify
		verify.Thumbprint = ""
		outlines[index] = vectorOutline{Name: entry.Name, Verify: verify, Presentations: entry.Presentations, Failure: entry.Failure}
	}
	return outlines
}

type proofSigning struct {
	key        crypto.Signer
	claims     map[string]any
	typ        string
	keyMembers map[string]any
	header     map[string]any
}

func generateProofVectors(t *testing.T) []proofVector {
	t.Helper()
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	strong := rsaKey(t, 2048)
	weak := rsaKey(t, 1024)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	claims := func(change func(map[string]any)) map[string]any {
		base := map[string]any{"jti": "vector-proof", "htm": "GET", "htu": vectorTarget, "iat": vectorNow.Unix(), "ath": accessTokenHash(vectorAccessToken)}
		if change != nil {
			change(base)
		}
		return base
	}
	signed := func(key crypto.Signer, change func(map[string]any)) string {
		return signProof(t, proofSigning{key: key, claims: claims(change), typ: dpopProofType})
	}
	valid := func(name string, key crypto.Signer, change func(map[string]any)) proofVector {
		return vectorFor(t, name, signed(key, change), key, "", 1)
	}
	invalid := func(name string, reason ProofReason, key crypto.Signer, proof string) proofVector {
		return vectorFor(t, name, proof, key, string(reason), 1)
	}
	invalidClaims := func(name string, reason ProofReason, change func(map[string]any)) proofVector {
		return invalid(name, reason, ec, signed(ec, change))
	}
	validTarget := func(name string, verifyURL string, htu string) proofVector {
		accepted := valid(name, ec, func(claims map[string]any) { claims["htu"] = htu })
		accepted.Verify.URL = verifyURL
		return accepted
	}
	refusedTarget := func(name string, verifyURL string, htu string) proofVector {
		refused := invalidClaims(name, ProofWrongURL, func(claims map[string]any) { claims["htu"] = htu })
		refused.Verify.URL = verifyURL
		return refused
	}
	compact := strings.Split(signed(ec, nil), ".")
	unknownKeyType := rawProof(t, map[string]any{"typ": dpopProofType, "alg": "ES256", "jwk": map[string]any{"kty": "XYZ"}}, claims(nil), nil)

	replayed := vectorFor(t, "replayed", signed(ec, nil), ec, string(ProofReplayed), 2)
	wrongKey := vectorFor(t, "wrong_jkt", signed(ec, nil), other, string(ProofWrongKey), 1)
	badSignature := signed(ec, nil)
	badSignature = flipSignature(badSignature)
	withKeyMembers := func(members map[string]any) string {
		return signProof(t, proofSigning{key: ec, claims: claims(nil), typ: dpopProofType, keyMembers: members})
	}
	canonicalProof := func(name string, reason ProofReason, key crypto.Signer, change func(map[string]any)) proofVector {
		return invalid(name, reason, key, signedWithKeyText(t, key, jwkText(t, key, change)))
	}
	symbolKey := ecKeyWhere(t, func(x []byte) bool { return strings.ContainsAny(base64.RawURLEncoding.EncodeToString(x), "-_") })
	zeroLeadingKey := ecKeyWhere(t, func(x []byte) bool { return x[0] == 0 })
	oversizedModulus := make([]byte, 1025)
	_, _ = rand.Read(oversizedModulus)
	oversizedModulus[0], oversizedModulus[len(oversizedModulus)-1] = 0x80|oversizedModulus[0], 1|oversizedModulus[len(oversizedModulus)-1]
	strongModulus := strong.PublicKey.N.Bytes()
	duplicateName := func(name string, header string) proofVector {
		return invalid(name, ProofMalformed, ec, signedRawHeader(t, ec, []byte(header), claims(nil)))
	}
	jwkWith := jwkText(t, ec, nil)
	extraKid := func(kid string) []byte {
		return []byte(fmt.Sprintf(`{"alg":"ES256","jwk":%s,"kid":"%s","typ":"dpop+jwt"}`, jwkWith, kid))
	}
	standardHeader := fmt.Sprintf(`{"alg":"ES256","jwk":%s,"typ":"dpop+jwt"}`, jwkWith)
	nested := strings.Repeat("[", 40) + strings.Repeat("]", 40)
	withHeaderMember := func(member string) []byte {
		return []byte(fmt.Sprintf(`{"alg":"ES256","jwk":%s,"typ":"dpop+jwt",%s}`, jwkWith, member))
	}
	payloadWith := func(jti string, extra string) []byte {
		return []byte(fmt.Sprintf(`{"jti":"%s","htm":"GET","htu":"%s","iat":%d,"ath":"%s"%s}`, jti, vectorTarget, vectorNow.Unix(), accessTokenHash(vectorAccessToken), extra))
	}
	payloadProof := func(name string, reason ProofReason, payload []byte) proofVector {
		return invalid(name, reason, ec, signedRaw(t, ec, []byte(standardHeader), payload))
	}
	privateHeader := signProof(t, proofSigning{key: ec, claims: claims(nil), typ: dpopProofType}, "private")

	return []proofVector{
		valid("es256", ec, nil),
		valid("rs256", strong, nil),
		valid("eddsa", ed, nil),
		valid("query_ignored", ec, func(claims map[string]any) { claims["htu"] = vectorTarget + "?page=2#top" }),
		validTarget("htu_default_port", vectorTarget, "https://api.example.test:443/v1/things"),
		validTarget("htu_empty_path", "https://api.example.test", "https://api.example.test/"),
		validTarget("htu_dot_segments", vectorTarget, "https://api.example.test/v1/./other/../things"),
		validTarget("htu_case_host", vectorTarget, "HTTPS://API.Example.TEST/v1/things"),
		validTarget("htu_percent_encoding", vectorTarget, "https://api.example.test/v%31/%74hings"),
		validTarget("htu_reserved_escape", "https://api.example.test/a%2Fb/%C3%A9", "https://api.example.test/a%2Fb/é"),
		refusedTarget("htu_reserved_escape_decoded", "https://api.example.test/a/b/%C3%A9", "https://api.example.test/a%2Fb/é"),
		refusedTarget("htu_invalid_escape", vectorTarget, "https://api.example.test/v1/th%zzings"),
		refusedTarget("htu_non_ascii_host", "https://bücher.example.test/v1/things", "https://bücher.example.test/v1/things"),
		refusedTarget("htu_ipv6_zone", "https://[fe80::1%25eth0]/v1/things", "https://[fe80::1%25eth0]/v1/things"),
		invalidClaims("htu_backslash", ProofWrongURL, func(claims map[string]any) { claims["htu"] = "https://api.example.test/v1\\things" }),
		invalid("wrong_typ", ProofWrongType, ec, signProof(t, proofSigning{key: ec, claims: claims(nil), typ: "JWT"})),
		invalid("alg_none", ProofDisallowedAlgorithm, ec, rawProof(t, map[string]any{"typ": dpopProofType, "alg": "none", "jwk": publicJWK(ec)}, claims(nil), nil)),
		invalid("hs256", ProofDisallowedAlgorithm, ec, rawProof(t, map[string]any{"typ": dpopProofType, "alg": "HS256", "jwk": publicJWK(ec)}, claims(nil), bytes.Repeat([]byte{1}, 32))),
		invalid("private_jwk", ProofBadKey, ec, privateHeader),
		invalid("wrong_typ_before_private_jwk", ProofWrongType, ec, signProof(t, proofSigning{key: ec, claims: claims(nil), typ: "JWT"}, "private")),
		vectorFor(t, "jwk_with_use_sig_and_matching_alg", withKeyMembers(map[string]any{"use": "sig", "alg": "ES256", "key_ops": []string{"verify"}, "ext": true}), ec, "", 1),
		invalid("jwk_use_enc", ProofBadKey, ec, withKeyMembers(map[string]any{"use": "enc"})),
		invalid("jwk_alg_mismatch", ProofBadKey, ec, withKeyMembers(map[string]any{"alg": "RS256"})),
		invalid("jwk_key_ops_without_verify", ProofBadKey, ec, withKeyMembers(map[string]any{"key_ops": []string{"sign"}})),
		invalid("jwk_ext_not_boolean", ProofBadKey, ec, withKeyMembers(map[string]any{"ext": "true"})),
		invalid("jwk_ext_null", ProofBadKey, ec, withKeyMembers(map[string]any{"ext": nil})),
		invalid("jwk_key_ops_null_element", ProofBadKey, ec, withKeyMembers(map[string]any{"key_ops": []any{"verify", nil}})),
		invalid("jwk_kid_number", ProofBadKey, ec, withKeyMembers(map[string]any{"kid": 5})),
		invalid("jwk_x5c_member", ProofBadKey, ec, withKeyMembers(map[string]any{"x5c": []string{"AAAA"}})),
		invalid("jwk_x5t_member", ProofBadKey, ec, withKeyMembers(map[string]any{"x5t": "AAAA"})),
		invalid("jwk_unknown_member", ProofBadKey, ec, withKeyMembers(map[string]any{"foo": 1})),
		vectorFor(t, "jwk_with_kid_string", withKeyMembers(map[string]any{"kid": "key-1"}), ec, "", 1),
		invalid("header_x5c", ProofMalformed, ec, signProof(t, proofSigning{key: ec, claims: claims(nil), typ: dpopProofType, header: map[string]any{"x5c": []string{"AAAA"}}})),
		invalid("empty_proof", ProofMissing, ec, ""),
		invalid("unknown_kty", ProofBadKey, ec, unknownKeyType),
		invalid("two_segment_jws", ProofMalformed, ec, compact[0]+"."+compact[1]),
		invalid("payload_not_base64", ProofMalformed, ec, compact[0]+".!!!."+compact[2]),
		invalid("multiple_proofs_in_one_value", ProofTooMany, ec, signed(ec, nil)+","+signed(ec, nil)),
		invalid("weak_rsa", ProofWeakKey, weak, signed(weak, nil)),
		invalid("bad_signature", ProofBadSignature, ec, badSignature),
		invalidClaims("missing_jti", ProofMissingID, func(claims map[string]any) { delete(claims, "jti") }),
		invalidClaims("wrong_htm", ProofWrongMethod, func(claims map[string]any) { claims["htm"] = "POST" }),
		invalidClaims("wrong_htu", ProofWrongURL, func(claims map[string]any) { claims["htu"] = "https://api.example.test/v1/other" }),
		invalidClaims("stale_iat", ProofNotFresh, func(claims map[string]any) { claims["iat"] = vectorNow.Add(-2 * time.Minute).Unix() }),
		invalidClaims("future_iat", ProofNotFresh, func(claims map[string]any) { claims["iat"] = vectorNow.Add(2 * time.Minute).Unix() }),
		invalidClaims("wrong_ath", ProofWrongToken, func(claims map[string]any) { claims["ath"] = accessTokenHash("another-access-token") }),
		wrongKey,
		replayed,
		duplicateName("dup_header_alg", fmt.Sprintf(`{"alg":"ES256","alg":"ES256","jwk":%s,"typ":"dpop+jwt"}`, jwkWith)),
		duplicateName("dup_jwk_kty", fmt.Sprintf(`{"alg":"ES256","jwk":{"kty":"EC",%s,"typ":"dpop+jwt"}`, strings.TrimPrefix(jwkWith, "{"))),
		duplicateName("dup_jwk_ext", fmt.Sprintf(`{"alg":"ES256","jwk":{"ext":true,%s,"typ":"dpop+jwt"}`, strings.TrimPrefix(jwkText(t, ec, func(jwk map[string]any) { jwk["ext"] = true }), "{"))),
		canonicalProof("jwk_padded_x", ProofBadKey, ec, func(jwk map[string]any) { jwk["x"] = jwk["x"].(string) + "=" }),
		canonicalProof("jwk_std_base64_x", ProofBadKey, symbolKey, func(jwk map[string]any) {
			jwk["x"] = strings.NewReplacer("-", "+", "_", "/").Replace(jwk["x"].(string))
		}),
		canonicalProof("jwk_rsa_n_leading_zero", ProofBadKey, strong, func(jwk map[string]any) {
			jwk["n"] = base64.RawURLEncoding.EncodeToString(append([]byte{0}, strongModulus...))
		}),
		canonicalProof("jwk_rsa_e_leading_zero", ProofBadKey, strong, func(jwk map[string]any) { jwk["e"] = "AAEAAQ" }),
		canonicalProof("jwk_ec_x_short", ProofBadKey, zeroLeadingKey, func(jwk map[string]any) {
			jwk["x"] = base64.RawURLEncoding.EncodeToString(zeroLeadingKey.X.Bytes())
		}),
		invalid("jwk_rsa_too_large", ProofBadKey, strong, rawProof(t, map[string]any{"typ": dpopProofType, "alg": "RS256", "jwk": map[string]any{"kty": "RSA", "n": base64.RawURLEncoding.EncodeToString(oversizedModulus), "e": "AQAB"}}, claims(nil), bytes.Repeat([]byte{1}, 256))),
		canonicalProof("jwk_key_ops_duplicate", ProofBadKey, ec, func(jwk map[string]any) { jwk["key_ops"] = []string{"verify", "verify"} }),
		invalid("header_invalid_utf8_kid", ProofMalformed, ec, signedRawHeader(t, ec, extraKid("\xff"), claims(nil))),
		invalid("header_lone_surrogate_kid", ProofMalformed, ec, signedRawHeader(t, ec, extraKid(`\ud800`), claims(nil))),
		invalid("proof_too_large", ProofMalformed, ec, signedRawHeader(t, ec, extraKid(strings.Repeat("a", 9000)), claims(nil))),
		invalid("header_deep_nesting", ProofMalformed, ec, signedRawHeader(t, ec, withHeaderMember(`"deep":`+nested), claims(nil))),
		invalid("header_number_overflow", ProofMalformed, ec, signedRawHeader(t, ec, withHeaderMember(`"version":1e999`), claims(nil))),
		payloadProof("payload_deep_nesting", ProofMalformed, payloadWith("vector-proof", `,"deep":`+nested)),
		payloadProof("payload_duplicate_htu", ProofMalformed, payloadWith("vector-proof", fmt.Sprintf(`,"htu":"%s"`, vectorTarget))),
		payloadProof("payload_invalid_utf8_jti", ProofMalformed, payloadWith("\xff", "")),
	}
}

func ecKeyWhere(t *testing.T, accepts func(x []byte) bool) *ecdsa.PrivateKey {
	t.Helper()
	for {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if accepts(key.X.FillBytes(make([]byte, 32))) {
			return key
		}
	}
}

func jwkText(t *testing.T, key crypto.Signer, change func(map[string]any)) string {
	t.Helper()
	jwk := publicKeyWith(t, key, nil)
	if change != nil {
		change(jwk)
	}
	encoded, err := json.Marshal(jwk)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

func signedWithKeyText(t *testing.T, key crypto.Signer, jwk string) string {
	t.Helper()
	algorithm, err := algorithmOf(key)
	if err != nil {
		t.Fatal(err)
	}
	claimsText := map[string]any{"jti": "vector-proof", "htm": "GET", "htu": vectorTarget, "iat": vectorNow.Unix(), "ath": accessTokenHash(vectorAccessToken)}
	header := fmt.Sprintf(`{"alg":"%s","jwk":%s,"typ":"dpop+jwt"}`, algorithm, jwk)
	return signedRawHeader(t, key, []byte(header), claimsText)
}

func signedRawHeader(t *testing.T, key crypto.Signer, header []byte, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return signedRaw(t, key, header, payload)
}

func signedRaw(t *testing.T, key crypto.Signer, header []byte, payload []byte) string {
	t.Helper()
	var err error
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(input))
	var signature []byte
	switch private := key.(type) {
	case *ecdsa.PrivateKey:
		r, s, err := ecdsa.Sign(rand.Reader, private, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		signature = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	case *rsa.PrivateKey:
		signature, err = rsa.SignPKCS1v15(rand.Reader, private, crypto.SHA256, digest[:])
		if err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatalf("unsupported vector key %T", key)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func vectorFor(t *testing.T, name string, proof string, bound crypto.Signer, failure string, presentations int) proofVector {
	t.Helper()
	return proofVector{
		Name:  name,
		Proof: proof,
		Verify: proofVerification{
			Method: "GET", URL: vectorTarget, AccessToken: vectorAccessToken, Thumbprint: thumbprintOfKey(t, bound), At: vectorNow,
		},
		Presentations: presentations,
		Failure:       failure,
	}
}

func rsaKey(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func thumbprintOfKey(t *testing.T, key crypto.Signer) string {
	t.Helper()
	digest, err := (&jose.JSONWebKey{Key: key.Public()}).Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(digest)
}

func publicJWK(key crypto.Signer) jose.JSONWebKey {
	return jose.JSONWebKey{Key: key.Public()}
}

func signProof(t *testing.T, spec proofSigning, variant ...string) string {
	t.Helper()
	algorithm, err := algorithmOf(spec.key)
	if err != nil {
		t.Fatal(err)
	}
	embedded := len(variant) == 0 && spec.keyMembers == nil
	options := (&jose.SignerOptions{EmbedJWK: embedded}).WithType(jose.ContentType(spec.typ))
	if spec.keyMembers != nil {
		options = options.WithHeader("jwk", publicKeyWith(t, spec.key, spec.keyMembers))
	}
	for name, value := range spec.header {
		options = options.WithHeader(jose.HeaderKey(name), value)
	}
	if len(variant) > 0 {
		options = options.WithHeader("jwk", jose.JSONWebKey{Key: spec.key})
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: algorithm, Key: spec.key}, options)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := jwt.Signed(signer).Claims(spec.claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return proof
}

func publicKeyWith(t *testing.T, key crypto.Signer, members map[string]any) map[string]any {
	t.Helper()
	encoded, err := json.Marshal(publicJWK(key))
	if err != nil {
		t.Fatal(err)
	}
	var jwk map[string]any
	if err := json.Unmarshal(encoded, &jwk); err != nil {
		t.Fatal(err)
	}
	for name, value := range members {
		jwk[name] = value
	}
	return jwk
}

func rawProof(t *testing.T, header map[string]any, claims map[string]any, signature []byte) string {
	t.Helper()
	encode := func(value any) string {
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(encoded)
	}
	return encode(header) + "." + encode(claims) + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func flipSignature(proof string) string {
	last := bytes.LastIndexByte([]byte(proof), '.')
	flipped := []byte(proof)
	if flipped[last+1] == 'A' {
		flipped[last+1] = 'B'
	} else {
		flipped[last+1] = 'A'
	}
	return string(flipped)
}
