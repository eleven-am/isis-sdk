package isis

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"math/bits"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	dpopProofType   = "dpop+jwt"
	headerDPoP      = "DPoP"
	headerDPoPNonce = "DPoP-Nonce"

	dpopProofWindow       = 60 * time.Second
	dpopReplayLifetime    = 2 * dpopProofWindow
	dpopMinimumRSABits    = 2048
	dpopMaximumRSABits    = 8192
	dpopCoordinateSize    = 32
	dpopMaximumProofBytes = 8192
)

var dpopAlgorithms = []jose.SignatureAlgorithm{jose.ES256, jose.RS256, jose.EdDSA}

type dpopProver struct {
	signer     *tokenSigner
	nonces     sync.Map
	thumbprint string
}

func newDPoPProver(key crypto.Signer) (*dpopProver, error) {
	signer, err := newTokenSigner(key, "", dpopAlgorithms, dpopProofType, true)
	if err != nil {
		return nil, err
	}
	thumb, err := (&jose.JSONWebKey{Key: key.Public()}).Thumbprint(crypto.SHA256)
	if err != nil {
		return nil, err
	}
	return &dpopProver{signer: signer, thumbprint: base64.RawURLEncoding.EncodeToString(thumb)}, nil
}

type dpopClaims struct {
	ID          string          `json:"jti"`
	Method      string          `json:"htm"`
	URL         string          `json:"htu"`
	IssuedAt    jwt.NumericDate `json:"iat"`
	Nonce       string          `json:"nonce,omitempty"`
	AccessToken string          `json:"ath,omitempty"`
}

func (prover *dpopProver) proof(method string, target *url.URL, accessToken string, issuedAt time.Time) (string, error) {
	identifier, err := randomToken()
	if err != nil {
		return "", err
	}
	claims := dpopClaims{
		ID:       identifier,
		Method:   method,
		URL:      proofTarget(target),
		IssuedAt: jwt.NumericDate(issuedAt.Unix()),
		Nonce:    prover.nonce(target),
	}
	if accessToken != "" {
		claims.AccessToken = accessTokenHash(accessToken)
	}
	return prover.signer.sign(claims)
}

func proofTarget(target *url.URL) string {
	stripped := *target
	stripped.RawQuery, stripped.Fragment, stripped.User = "", "", nil
	return stripped.String()
}

func accessTokenHash(token string) string {
	digest := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func (prover *dpopProver) nonce(target *url.URL) string {
	nonce, _ := prover.nonces.Load(target.Scheme + "://" + target.Host)
	text, _ := nonce.(string)
	return text
}

func (prover *dpopProver) remember(target *url.URL, nonce string) {
	if nonce != "" {
		prover.nonces.Store(target.Scheme+"://"+target.Host, nonce)
	}
}

type dpopPresentation struct {
	proof       string
	method      string
	target      string
	accessToken string
	thumbprint  string
}

type dpopVerifier struct {
	replays ReplayStore
	now     func() time.Time
}

func newDPoPVerifier(now func() time.Time, replays ReplayStore) *dpopVerifier {
	return &dpopVerifier{replays: replays, now: now}
}

type proofClaims struct {
	id          string
	method      string
	target      string
	issuedAt    float64
	accessToken string
}

func (verifier *dpopVerifier) verify(ctx context.Context, presentation dpopPresentation) error {
	key, claims, err := parseDPoPProof(presentation.proof)
	if err != nil {
		return err
	}
	if err := verifier.checkBinding(claims, presentation); err != nil {
		return err
	}
	thumbprint, err := key.Thumbprint(crypto.SHA256)
	if err != nil {
		return proofFailure(ProofBadKey, "the proof key cannot be identified")
	}
	encoded := base64.RawURLEncoding.EncodeToString(thumbprint)
	if encoded != presentation.thumbprint {
		return proofFailure(ProofWrongKey, "the proof key is not the key the access token is bound to")
	}
	expiresAt := time.UnixMilli(int64((claims.issuedAt + dpopReplayLifetime.Seconds()) * 1000))
	fresh, err := verifier.replays.Remember(ctx, encoded+"."+claims.id, expiresAt)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrReplayUnavailable, err)
	}
	if !fresh {
		return proofFailure(ProofReplayed, "the proof has been used before")
	}
	return nil
}

func proofFailure(reason ProofReason, detail string) error {
	return &DPoPProofError{ProofReason: reason, Detail: detail}
}

var dpopKeyFamilies = map[jose.SignatureAlgorithm]struct{ keyType, curve string }{
	jose.ES256: {"EC", "P-256"},
	jose.RS256: {"RSA", ""},
	jose.EdDSA: {"OKP", "Ed25519"},
}

func parseDPoPProof(proof string) (*jose.JSONWebKey, proofClaims, error) {
	if proof == "" {
		return nil, proofClaims{}, proofFailure(ProofMissing, "the request carries no DPoP proof")
	}
	if len(proof) > dpopMaximumProofBytes {
		return nil, proofClaims{}, proofFailure(ProofMalformed, "the proof is too large")
	}
	if strings.Contains(proof, ",") {
		return nil, proofClaims{}, proofFailure(ProofTooMany, "the request carries more than one DPoP proof")
	}
	header, err := parseProofHeader(proof)
	if err != nil {
		return nil, proofClaims{}, err
	}
	key, err := header.publicKey()
	if err != nil {
		return nil, proofClaims{}, err
	}
	if weakRSAKey(key) {
		return nil, proofClaims{}, proofFailure(ProofWeakKey, "the proof key is too small")
	}
	signed, err := jose.ParseSignedCompact(proof, dpopAlgorithms)
	if err != nil {
		return nil, proofClaims{}, proofFailure(ProofBadSignature, "the proof signature does not verify")
	}
	payload, err := signed.Verify(key)
	if err != nil {
		return nil, proofClaims{}, proofFailure(ProofBadSignature, "the proof signature does not verify")
	}
	claims, err := parseProofClaims(payload)
	if err != nil {
		return nil, proofClaims{}, err
	}
	return key, claims, nil
}

type proofHeader struct {
	algorithm jose.SignatureAlgorithm
	key       json.RawMessage
}

func parseProofHeader(proof string) (proofHeader, error) {
	segments := strings.Split(proof, ".")
	if len(segments) != 3 {
		return proofHeader{}, proofFailure(ProofMalformed, "the proof is not a signed JWT")
	}
	decoded := make([][]byte, len(segments))
	for index, segment := range segments {
		octets, canonical := decodeCanonicalBase64URL(segment)
		if !canonical {
			return proofHeader{}, proofFailure(ProofMalformed, "the proof is not a signed JWT")
		}
		decoded[index] = octets
	}
	members, strict := parseStrictObject(decoded[0])
	if !strict {
		return proofHeader{}, proofFailure(ProofMalformed, "the proof is not a signed JWT")
	}
	algorithm, _ := stringMember(members["alg"])
	header := proofHeader{algorithm: jose.SignatureAlgorithm(algorithm), key: members["jwk"]}
	if _, accepted := dpopKeyFamilies[header.algorithm]; !accepted {
		return proofHeader{}, proofFailure(ProofDisallowedAlgorithm, "the proof algorithm is not accepted")
	}
	if proofType, _ := stringMember(members["typ"]); proofType != dpopProofType {
		return proofHeader{}, proofFailure(ProofWrongType, "the proof type must be dpop+jwt")
	}
	for _, member := range foreignKeySourceMembers {
		if _, present := members[member]; present {
			return proofHeader{}, proofFailure(ProofMalformed, "the proof key must be carried in jwk")
		}
	}
	return header, nil
}

var foreignKeySourceMembers = []string{"x5c", "x5u", "jku"}

var dpopKeyParameters = map[jose.SignatureAlgorithm][]string{
	jose.ES256: {"kty", "crv", "x", "y"},
	jose.RS256: {"kty", "n", "e"},
	jose.EdDSA: {"kty", "crv", "x"},
}

var dpopBinaryParameters = map[jose.SignatureAlgorithm][]string{
	jose.ES256: {"x", "y"},
	jose.RS256: {"n", "e"},
	jose.EdDSA: {"x"},
}

var dpopOptionalKeyMembers = []string{"use", "alg", "key_ops", "ext", "kid"}

func (header proofHeader) publicKey() (*jose.JSONWebKey, error) {
	unusable := proofFailure(ProofBadKey, "the proof must carry its public key")
	var members map[string]json.RawMessage
	if json.Unmarshal(header.key, &members) != nil || members == nil || !header.keyMembersAllowed(members) || !header.keyParametersCanonical(members) {
		return nil, unusable
	}
	family := dpopKeyFamilies[header.algorithm]
	keyType, _ := stringMember(members["kty"])
	curve, _ := stringMember(members["crv"])
	if keyType != family.keyType || family.curve != "" && curve != family.curve {
		return nil, unusable
	}
	var key jose.JSONWebKey
	if key.UnmarshalJSON(header.key) != nil || !key.Valid() || !key.IsPublic() {
		return nil, unusable
	}
	return &key, nil
}

func (header proofHeader) keyMembersAllowed(members map[string]json.RawMessage) bool {
	parameters := dpopKeyParameters[header.algorithm]
	for name, raw := range members {
		allowed := false
		switch {
		case slices.Contains(parameters, name):
			text, isText := stringMember(raw)
			allowed = isText && text != ""
		case slices.Contains(dpopOptionalKeyMembers, name):
			allowed = header.optionalMemberAllowed(name, raw)
		}
		if !allowed {
			return false
		}
	}
	for _, name := range parameters {
		if _, present := members[name]; !present {
			return false
		}
	}
	return true
}

func (header proofHeader) keyParametersCanonical(members map[string]json.RawMessage) bool {
	octets := map[string][]byte{}
	for _, name := range dpopBinaryParameters[header.algorithm] {
		text, _ := stringMember(members[name])
		decoded, canonical := decodeCanonicalBase64URL(text)
		if !canonical {
			return false
		}
		octets[name] = decoded
	}
	if header.algorithm == jose.RS256 {
		return minimalInteger(octets["n"]) && minimalInteger(octets["e"]) && bitLength(octets["n"]) <= dpopMaximumRSABits
	}
	for _, coordinate := range octets {
		if len(coordinate) != dpopCoordinateSize {
			return false
		}
	}
	return true
}

func minimalInteger(octets []byte) bool {
	return len(octets) > 0 && octets[0] != 0
}

func bitLength(octets []byte) int {
	return (len(octets)-1)*8 + bits.Len8(octets[0])
}

func (header proofHeader) optionalMemberAllowed(name string, raw json.RawMessage) bool {
	switch name {
	case "use":
		text, isText := stringMember(raw)
		return isText && text == "sig"
	case "alg":
		text, isText := stringMember(raw)
		return isText && text == string(header.algorithm)
	case "key_ops":
		return permitsVerify(raw)
	case "ext":
		var flag bool
		return string(raw) != "null" && json.Unmarshal(raw, &flag) == nil
	default:
		_, isText := stringMember(raw)
		return isText
	}
}

func permitsVerify(raw json.RawMessage) bool {
	var operations []any
	if json.Unmarshal(raw, &operations) != nil {
		return false
	}
	verifies := false
	listed := map[string]struct{}{}
	for _, operation := range operations {
		text, isText := operation.(string)
		if _, repeated := listed[text]; !isText || repeated {
			return false
		}
		listed[text] = struct{}{}
		verifies = verifies || text == "verify"
	}
	return verifies
}

func stringMember(raw json.RawMessage) (string, bool) {
	var value any
	if json.Unmarshal(raw, &value) != nil {
		return "", false
	}
	text, isText := value.(string)
	return text, isText
}

func weakRSAKey(key *jose.JSONWebKey) bool {
	public, isRSA := key.Key.(*rsa.PublicKey)
	return isRSA && public.N.BitLen() < dpopMinimumRSABits
}

func parseProofClaims(payload []byte) (proofClaims, error) {
	members, strict := parseStrictObject(payload)
	if !strict {
		return proofClaims{}, proofFailure(ProofMalformed, "the proof claims are malformed")
	}
	var issuedAt float64
	_ = json.Unmarshal(members["iat"], &issuedAt)
	id, _ := stringMember(members["jti"])
	method, _ := stringMember(members["htm"])
	target, _ := stringMember(members["htu"])
	accessToken, _ := stringMember(members["ath"])
	return proofClaims{id: id, method: method, target: target, issuedAt: issuedAt, accessToken: accessToken}, nil
}

func (verifier *dpopVerifier) checkBinding(claims proofClaims, presentation dpopPresentation) error {
	claimedTarget := normalizedTarget(claims.target)
	ageSeconds := float64(verifier.now().UnixMilli())/1000 - claims.issuedAt
	switch {
	case claims.id == "":
		return proofFailure(ProofMissingID, "the proof needs a jti")
	case claims.method != presentation.method:
		return proofFailure(ProofWrongMethod, "the proof is for another method")
	case claimedTarget == "" || claimedTarget != normalizedTarget(presentation.target):
		return proofFailure(ProofWrongURL, "the proof is for another URL")
	case claims.issuedAt == 0 || math.Abs(ageSeconds) > dpopProofWindow.Seconds():
		return proofFailure(ProofNotFresh, "the proof is not fresh")
	case claims.accessToken != accessTokenHash(presentation.accessToken):
		return proofFailure(ProofWrongToken, "the proof does not match the access token")
	}
	return nil
}

func dpopAlgorithmNames() string {
	names := make([]string, len(dpopAlgorithms))
	for index, algorithm := range dpopAlgorithms {
		names[index] = string(algorithm)
	}
	return strings.Join(names, " ")
}
