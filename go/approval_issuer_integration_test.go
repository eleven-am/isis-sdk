package isis

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/eleven-am/isis-sdk/go/approvals"
)

func TestApprovalGuardAgainstLocalIssuer(t *testing.T) {
	if os.Getenv("ISIS_SDK_APPROVAL_FIXTURE") != "1" {
		t.Skip("requires the local Isis approval fixture")
	}
	var fixture struct{ Transport, Issuer, Origin, ClientID, Secret string }
	if json.NewDecoder(os.Stdin).Decode(&fixture) != nil {
		t.Fatal("invalid issuer fixture")
	}
	destination, err := url.Parse(fixture.Transport)
	if err != nil || destination.Scheme != "http" || destination.Hostname() != "127.0.0.1" {
		t.Fatal("issuer fixture must use loopback")
	}
	httpClient := &http.Client{Transport: fixtureIssuerTransport{fixture.Issuer, destination}, Timeout: 15 * time.Second}
	issuer, err := Discover(t.Context(), fixture.Issuer, WithHTTPClient(httpClient))
	if err != nil {
		t.Fatalf("discover fixture: %v", err)
	}
	gate, err := issuer.Gate(fixture.Origin)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	service, err := issuer.Service(ServiceConfig{ClientID: fixture.ClientID, Auth: ClientSecret(fixture.Secret), DPoPKey: proof})
	if err != nil {
		t.Fatal(err)
	}
	client, err := service.Approvals(ApprovalClientOptions{RequirePasskey: true})
	if err != nil {
		t.Fatal(err)
	}

	db := filepath.Join(t.TempDir(), "intent.json")
	config := approvals.Config{ActionType: "profile.open", Version: "1", Store: fixtureIntentStore{db}, Issuer: client}
	effects := 0
	effect := func(_ context.Context, execution approvals.Execution, frozen []byte) (approvals.EffectResult, error) {
		if string(frozen) != "shopping" || execution.ID == "" {
			return approvals.EffectResult{}, errors.New("effect received the wrong operation")
		}
		effects++
		return approvals.EffectResult{Status: approvals.Completed}, nil
	}
	guard, err := approvals.NewGuard(config, effect)
	if err != nil {
		t.Fatal(err)
	}

	var requestID string
	mcp := gate.Middleware(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		var call struct {
			JSONRPC string
			ID      int
			Method  string
			Params  struct {
				Name      string
				Arguments struct {
					RequestID string `json:"request_id"`
				}
			}
		}
		if json.NewDecoder(request.Body).Decode(&call) != nil || call.JSONRPC != "2.0" || call.Method != "tools/call" {
			response.WriteHeader(http.StatusBadRequest)
			return
		}
		caller, ok := CallerFrom(request.Context())
		if !ok {
			response.WriteHeader(http.StatusUnauthorized)
			return
		}
		grant, err := client.ApprovalGrant(request.Context(), caller)
		if err != nil {
			t.Errorf("synthetic tool grant: %v", err)
			response.WriteHeader(http.StatusForbidden)
			return
		}
		var outcome approvals.Outcome
		switch call.Params.Name {
		case "open_profile":
			outcome, err = guard.Request(request.Context(), approvals.Intent{
				Initiator: grant.Binding, OperationID: "c4cd1515-ace7-4281-80fd-e245467af305",
				Arguments: []byte("shopping"), What: "Open Shopping", Why: "Read a receipt",
			}, grant.Evidence)
		case "collect_approval":
			outcome, err = guard.Outcome(request.Context(), call.Params.Arguments.RequestID, grant.Binding)
		default:
			err = errors.New("unknown fixture tool")
		}
		if err != nil {
			t.Errorf("synthetic tool %s: %v", call.Params.Name, err)
			response.WriteHeader(http.StatusBadRequest)
			return
		}
		result := fixtureMCPResult{
			JSONRPC: "2.0", ID: call.ID,
			Result: fixtureMCPContent{
				Structured: outcome,
				Content:    []fixtureMCPText{{Type: "text", Text: string(outcome.Status)}},
			},
		}
		_ = json.NewEncoder(response).Encode(result)
	}))
	call := func(tool string) (approvals.Outcome, error) {
		raw, err := json.Marshal(map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{"name": tool, "arguments": map[string]string{"request_id": requestID}},
		})
		if err != nil {
			return approvals.Outcome{}, err
		}
		request := httptest.NewRequest(http.MethodPost, fixture.Origin+"/mcp", bytes.NewReader(raw))
		request.Header.Set("X-Isis-Assertion", fixtureCall(t, fixture.Transport+"/fixture/assertion"))
		response := httptest.NewRecorder()
		mcp.ServeHTTP(response, request)
		var reply fixtureMCPResult
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &reply) != nil ||
			reply.JSONRPC != "2.0" || reply.ID != 1 || reply.Result.IsError || len(reply.Result.Content) != 1 {
			return approvals.Outcome{}, errors.New("invalid synthetic MCP tool response")
		}
		return reply.Result.Structured, nil
	}

	outcome, err := call("open_profile")
	if err != nil || outcome.Status != approvals.Pending || outcome.ExpiresAt == nil || outcome.RetryAfterSeconds == nil || effects != 0 {
		t.Fatalf("submit synthetic tool: status %s, error %v", outcome.Status, err)
	}
	requestID = outcome.RequestID
	fixtureCall(t, fixture.Transport+"/fixture/approve")
	time.Sleep(time.Duration(*outcome.RetryAfterSeconds+1) * time.Second)
	for _, stage := range []approvals.Stage{approvals.Issued, approvals.Ready} {
		if _, err = guard.Step(t.Context(), requestID); err != nil {
			t.Fatal(err)
		}
		row, err := (fixtureIntentStore{db}).load()
		if err != nil || row.Stage != stage {
			t.Fatalf("worker stage %s: got %s, error %v", stage, row.Stage, err)
		}
	}
	guard, err = approvals.NewGuard(config, effect)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := guard.Step(t.Context(), requestID); err != nil {
			t.Fatal(err)
		}
	}
	outcome, err = call("collect_approval")
	if err != nil || outcome.Status != approvals.Completed || effects != 1 {
		t.Fatalf("collect synthetic tool: status %s, effects %d, error %v", outcome.Status, effects, err)
	}
}

type fixtureMCPText struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type fixtureMCPContent struct {
	Structured approvals.Outcome `json:"structuredContent"`
	Content    []fixtureMCPText  `json:"content"`
	IsError    bool              `json:"isError,omitempty"`
}

type fixtureMCPResult struct {
	JSONRPC string            `json:"jsonrpc"`
	ID      int               `json:"id"`
	Result  fixtureMCPContent `json:"result"`
}

func fixtureCall(t *testing.T, address string) string {
	t.Helper()
	r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, address, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := (&http.Client{Timeout: 15 * time.Second}).Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("issuer fixture returned %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 16384))
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

type fixtureIssuerTransport struct {
	issuer string
	peer   *url.URL
}

func (transport fixtureIssuerTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Scheme+"://"+request.URL.Host != transport.issuer {
		return nil, errors.New("unexpected fixture issuer destination")
	}
	r := request.Clone(request.Context())
	r.URL.Scheme = transport.peer.Scheme
	r.URL.Host = transport.peer.Host
	return http.DefaultTransport.RoundTrip(r)
}

type fixtureIntentStore struct{ filename string }

func (store fixtureIntentStore) Create(_ context.Context, record approvals.Record) (approvals.Record, error) {
	existing, err := store.load()
	if errors.Is(err, os.ErrNotExist) {
		return record, store.save(record)
	}
	if err != nil {
		return approvals.Record{}, err
	}
	if existing.OperationKey != record.OperationKey {
		return approvals.Record{}, approvals.ErrInvalidState
	}
	return existing, nil
}

func (store fixtureIntentStore) Read(_ context.Context, id string) (approvals.Record, error) {
	record, err := store.load()
	if err != nil {
		return approvals.Record{}, err
	}
	if record.RequestID != id {
		return approvals.Record{}, approvals.ErrUnavailable
	}
	return record, nil
}

func (store fixtureIntentStore) CompareAndSwap(ctx context.Context, version uint64, next approvals.Record) (bool, error) {
	current, err := store.Read(ctx, next.RequestID)
	if err != nil || current.Version != version {
		return false, err
	}
	err = store.save(next)
	return err == nil, err
}

func (store fixtureIntentStore) load() (approvals.Record, error) {
	raw, err := os.ReadFile(store.filename)
	if err != nil {
		return approvals.Record{}, err
	}
	var record approvals.Record
	err = json.Unmarshal(raw, &record)
	return record, err
}

func (store fixtureIntentStore) save(record approvals.Record) error {
	raw, err := json.Marshal(record)
	if err != nil {
		return err
	}
	if err := os.WriteFile(store.filename+".tmp", raw, 0600); err != nil {
		return err
	}
	return os.Rename(store.filename+".tmp", store.filename)
}
