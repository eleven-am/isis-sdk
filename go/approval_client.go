package isis

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/eleven-am/isis-sdk/go/approvals"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	approvalTokenPath    = "/oauth2/token"
	approvalTokenPrefix  = "isis_approval_"
	approvalPasskeyACR   = "phr"
	approvalDecision     = "approved"
	approvalStartPath    = "/oauth2/backchannel-authentication"
	approvalConsumePath  = "/oauth2/approvals/consume"
	approvalEvidenceType = "isis-approval-evidence+jwt"
	approvalDetailsType  = "isis_action_approval"
	cibaGrant            = "urn:openid:params:grant-type:ciba"
)

// ApprovalClientOptions controls the required assurance for this client's requests.
type ApprovalClientOptions struct {
	// RequirePasskey asks Isis for a passkey decision and refuses code approvals at poll.
	RequirePasskey bool
}

// ApprovalClient uses one confidential resource client and persistent DPoP key at all three endpoints.
type ApprovalClient struct {
	issuer                *Issuer
	clientID              string
	thumbprint            string
	options               ApprovalClientOptions
	start, token, consume endpoint
}

// Approvals binds CIBA to the existing confidential resource API client and a persistent DPoP key.
// With zero-value options it accepts any supported verified decision method.
func (service *ServiceClient) Approvals(options ApprovalClientOptions) (*ApprovalClient, error) {
	issuer := service.issuer
	root := strings.TrimSuffix(issuer.url, "/")
	if issuer.profile.isStandard() || service.prover == nil ||
		issuer.metadata.BackchannelAuthenticationEndpoint != root+approvalStartPath ||
		issuer.metadata.TokenEndpoint != root+approvalTokenPath || !slices.Contains(issuer.metadata.BackchannelDeliveryModes, "poll") {
		return nil, approvals.ErrInvalidState
	}
	targets := *service.endpoint
	targets.postSecret = true
	targets.assertionAudience = targets.url
	start, consume := targets, targets
	start.url, start.assertionAudience = root+approvalStartPath, root+approvalStartPath
	consume.url, consume.assertionAudience = root+approvalConsumePath, root+approvalConsumePath
	return &ApprovalClient{issuer: issuer, clientID: service.endpoint.clientID,
		thumbprint: service.prover.thumbprint, options: options, start: start, token: targets, consume: consume}, nil
}

// ApprovalNow reads the issuer clock used to check approval artifacts.
func (client *ApprovalClient) ApprovalNow() time.Time { return client.issuer.now() }

// ProofKeyID returns the public thumbprint saved with an intent to prevent proof-key substitution.
func (client *ApprovalClient) ProofKeyID() string { return client.thumbprint }

// ApprovalGrant pairs a verified original grant binding with its short-lived or single-use proof.
type ApprovalGrant struct {
	Binding  approvals.Binding
	Evidence string
}

type approvalEvidenceClaims struct {
	jwt.Claims
	AssistantID string `json:"client_id"`
	GrantID     string `json:"grant_id"`
}

// ApprovalGrant verifies the evidence inside the admitted caller's signed gate assertion.
// Calls without per-request approval evidence cannot originate or collect an approval.
func (client *ApprovalClient) ApprovalGrant(ctx context.Context, caller Caller) (ApprovalGrant, error) {
	var outer struct {
		Issuer           string `json:"iss"`
		Subject          string `json:"sub"`
		Evidence         string `json:"approval_evidence"`
		ActionNotEnabled bool   `json:"approval_action_not_enabled"`
	}
	if !caller.isisGateVerified || caller.Claims(&outer) != nil || outer.Issuer != client.issuer.url {
		return ApprovalGrant{}, approvals.ErrUnavailable
	}
	if outer.Evidence == "" {
		if outer.ActionNotEnabled {
			return ApprovalGrant{}, approvals.ErrActionNotEnabled
		}
		return ApprovalGrant{}, approvals.ErrOwnerRequired
	}
	binding, err := client.verifyEvidence(ctx, outer.Evidence)
	if err != nil || binding.OwnerID != outer.Subject {
		return ApprovalGrant{}, approvals.ErrUnavailable
	}
	return ApprovalGrant{Binding: binding, Evidence: outer.Evidence}, nil
}

func (client *ApprovalClient) verifyEvidence(ctx context.Context, raw string) (approvals.Binding, error) {
	payload, err := client.issuer.typedVerifier(client.clientID, approvalEvidenceType).verify(ctx, raw)
	if err != nil {
		return approvals.Binding{}, approvals.ErrUnavailable
	}
	var evidence approvalEvidenceClaims
	if json.Unmarshal(payload, &evidence) != nil || evidence.Subject == "" || evidence.AssistantID == "" || evidence.GrantID == "" ||
		len(evidence.Audience) != 1 || evidence.Expiry == nil || !client.issuer.now().Before(evidence.Expiry.Time()) {
		return approvals.Binding{}, approvals.ErrUnavailable
	}
	return approvals.Binding{Issuer: evidence.Issuer, ResourceClientID: client.clientID,
		OwnerID: evidence.Subject, AssistantID: evidence.AssistantID, GrantID: evidence.GrantID}, nil
}

type approvalDetails struct {
	Type          string                   `json:"type"`
	ActionType    string                   `json:"action_type"`
	OperationID   string                   `json:"operation_id"`
	Digest        string                   `json:"action_digest"`
	What          string                   `json:"what"`
	Why           string                   `json:"why"`
	Preview       string                   `json:"preview,omitempty"`
	MinimumMethod approvals.DecisionMethod `json:"minimum_method,omitempty"`
}

// Request presents original-call evidence and the frozen display contents to the approval endpoint.
func (client *ApprovalClient) Request(ctx context.Context, record approvals.Record, evidence string) (approvals.Acknowledgment, error) {
	binding, err := client.verifyEvidence(ctx, evidence)
	if err != nil || binding != record.Intent.Initiator || record.ProofKeyID != client.thumbprint {
		return approvals.Acknowledgment{}, approvals.ErrUnavailable
	}
	details, err := json.Marshal([]approvalDetails{client.actionDetails(record)})
	if err != nil {
		return approvals.Acknowledgment{}, approvals.ErrInvalidState
	}
	reply, err := client.start.post(ctx, url.Values{"scope": {"openid"}, "login_hint": {binding.OwnerID},
		"approval_evidence": {evidence}, "authorization_details": {string(details)}})
	if err != nil {
		return approvals.Acknowledgment{}, err
	}
	if reply.status != http.StatusOK {
		return approvals.Acknowledgment{}, approvalFailure(reply)
	}
	var ack struct {
		ID       string `json:"auth_req_id"`
		Expiry   int    `json:"expires_in"`
		Interval int    `json:"interval"`
	}
	if json.Unmarshal(reply.body, &ack) != nil || ack.Expiry < approvals.MinLifetimeSeconds || ack.Expiry > approvals.MaxLifetimeSeconds || ack.Interval < approvals.InitialPollSeconds || ack.Interval > approvals.MaxLifetimeSeconds {
		return approvals.Acknowledgment{}, approvals.ErrInvalidState
	}
	return approvals.Acknowledgment{AuthRequestID: ack.ID, ExpiresIn: time.Duration(ack.Expiry) * time.Second, Interval: time.Duration(ack.Interval) * time.Second}, nil
}

func (client *ApprovalClient) actionDetails(record approvals.Record) approvalDetails {
	details := approvalDetails{Type: approvalDetailsType, ActionType: record.ActionType,
		OperationID: record.Intent.OperationID, Digest: record.Digest, What: record.Intent.What, Why: record.Intent.Why, Preview: record.Intent.Preview}
	if client.options.RequirePasskey {
		details.MinimumMethod = approvals.Passkey
	}
	return details
}

// Poll checks CIBA status and verifies the returned identity token before admitting a consume token.
func (client *ApprovalClient) Poll(ctx context.Context, record approvals.Record) (approvals.PollReply, error) {
	if record.ProofKeyID != client.thumbprint {
		return approvals.PollReply{}, approvals.ErrUnavailable
	}
	response, err := client.token.post(ctx, url.Values{"grant_type": {cibaGrant}, "auth_req_id": {record.AuthRequestID}})
	if err != nil {
		return approvals.PollReply{}, err
	}
	if response.status != http.StatusOK {
		code := approvalOAuthCode(response)
		var retry time.Duration
		if code == "temporarily_unavailable" && response.status == http.StatusServiceUnavailable {
			retry = approvals.RetryAfter(response.header.Get("Retry-After"), client.ApprovalNow())
		}
		return approvals.PollReply{Code: code, RetryAfter: retry}, nil
	}
	var reply struct {
		tokenResponse
		Refresh json.RawMessage `json:"refresh_token"`
	}
	if json.Unmarshal(response.body, &reply) != nil || reply.Refresh != nil || reply.TokenType != schemeDPoP ||
		!strings.HasPrefix(reply.AccessToken, approvalTokenPrefix) || reply.ExpiresIn < approvals.MinLifetimeSeconds || reply.ExpiresIn > approvals.MaxLifetimeSeconds {
		return approvals.PollReply{}, approvals.ErrInvalidState
	}
	method, err := client.verifyApprovalToken(ctx, reply.IDToken, record)
	if err != nil {
		return approvals.PollReply{}, err
	}
	return approvals.PollReply{ConsumeToken: reply.AccessToken, Method: method}, nil
}

func (client *ApprovalClient) verifyApprovalToken(ctx context.Context, raw string, record approvals.Record) (approvals.DecisionMethod, error) {
	payload, err := client.issuer.typedVerifier(client.clientID, typeJWT).verify(ctx, raw)
	if err != nil {
		return "", err
	}
	var claims struct {
		jwt.Claims
		ACR      string          `json:"acr"`
		AMR      json.RawMessage `json:"amr"`
		AuthTime int64           `json:"auth_time"`
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(payload, &claims) != nil || json.Unmarshal(payload, &fields) != nil ||
		len(claims.Audience) != 1 || claims.Subject != record.Intent.Initiator.OwnerID ||
		claims.AuthTime <= 0 || claims.Expiry == nil || !client.issuer.now().Before(claims.Expiry.Time()) {
		return "", approvals.ErrInvalidState
	}
	var binding struct {
		ID       string                   `json:"request_id"`
		Digest   string                   `json:"action_digest"`
		Decision string                   `json:"decision"`
		Method   approvals.DecisionMethod `json:"method"`
	}
	if json.Unmarshal(fields[client.issuer.url+"/claims/action-approval"], &binding) != nil ||
		binding.ID != record.AuthRequestID || binding.Digest != record.Digest || binding.Decision != approvalDecision ||
		!acceptsDecisionMethod(client.options, binding.Method, claims.ACR, claims.AMR) {
		return "", approvals.ErrInvalidState
	}
	return binding.Method, nil
}

func acceptsDecisionMethod(options ApprovalClientOptions, method approvals.DecisionMethod, acr string, amr json.RawMessage) bool {
	var methods []string
	if json.Unmarshal(amr, &methods) != nil {
		return false
	}
	switch method {
	case approvals.Passkey:
		return acr == approvalPasskeyACR && slices.Equal(methods, []string{"pop", "mfa"})
	case approvals.TOTP, approvals.EmailCode:
		return !options.RequirePasskey && acr == "0" && slices.Equal(methods, []string{"otp"})
	default:
		return false
	}
}

// Consume allocates or recovers one execution ID using the draft's durable operation ID as nonce.
func (client *ApprovalClient) Consume(ctx context.Context, record approvals.Record) (approvals.Execution, error) {
	if record.ProofKeyID != client.thumbprint || record.ConsumeToken == "" {
		return approvals.Execution{}, approvals.ErrUnavailable
	}
	reply, err := client.consume.postBound(ctx, url.Values{"action_digest": {record.Digest}, "execution_nonce": {record.Intent.OperationID}}, record.ConsumeToken)
	if err != nil {
		return approvals.Execution{}, err
	}
	if reply.status != http.StatusOK {
		return approvals.Execution{}, approvalFailure(reply)
	}
	var decoded struct {
		ID        string    `json:"execution_id"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if json.Unmarshal(reply.body, &decoded) != nil || decoded.ExpiresAt.IsZero() {
		return approvals.Execution{}, approvals.ErrInvalidState
	}
	if !client.ApprovalNow().Before(decoded.ExpiresAt) {
		return approvals.Execution{}, &approvals.IssuerError{Code: "expired_token", HTTPStatus: http.StatusBadRequest}
	}
	return approvals.Execution{ID: decoded.ID, ExpiresAt: decoded.ExpiresAt}, nil
}

func approvalOAuthCode(reply endpointResponse) string {
	code := reply.failure().Code
	if code == "invalid_response" {
		if challenge := ParseChallenge(reply.header); challenge != nil {
			code = challenge.Code
		}
	}
	return code
}

func approvalFailure(reply endpointResponse) error {
	code := approvalOAuthCode(reply)
	switch code {
	case "approval_operation_conflict":
		return approvals.ErrConflict
	case "approval_action_not_enabled":
		return approvals.ErrActionNotEnabled
	case "owner_required":
		return approvals.ErrOwnerRequired
	default:
		return &approvals.IssuerError{Code: code, HTTPStatus: reply.status}
	}
}
