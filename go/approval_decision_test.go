package isis

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/eleven-am/isis-sdk/go/approvals"
)

func TestApprovalDecisionMethods(t *testing.T) {
	raw, err := os.ReadFile("../spec/vectors/v1/approval_decision_methods.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Name           string
		Method         approvals.DecisionMethod
		ACR            string
		AMR            json.RawMessage
		RequirePasskey bool `json:"require_passkey"`
		Default        bool `json:"default"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	for _, vector := range vectors {
		t.Run(vector.Name, func(t *testing.T) {
			if got := acceptsDecisionMethod(ApprovalClientOptions{RequirePasskey: true}, vector.Method, vector.ACR, vector.AMR); got != vector.RequirePasskey {
				t.Errorf("require_passkey accepts = %v, want %v", got, vector.RequirePasskey)
			}
			if got := acceptsDecisionMethod(ApprovalClientOptions{}, vector.Method, vector.ACR, vector.AMR); got != vector.Default {
				t.Errorf("default accepts = %v, want %v", got, vector.Default)
			}
		})
	}
}

func TestApprovalDetailsAddsMinimumMethodOnlyWhenRequired(t *testing.T) {
	for _, options := range []ApprovalClientOptions{{}, {RequirePasskey: true}} {
		client := &ApprovalClient{options: options}
		raw, err := json.Marshal(client.actionDetails(approvals.Record{}))
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]any
		if err := json.Unmarshal(raw, &fields); err != nil {
			t.Fatal(err)
		}
		method, present := fields["minimum_method"]
		if present != options.RequirePasskey || (present && method != "passkey") {
			t.Fatalf("options %+v sent minimum_method = %v, present %t", options, method, present)
		}
	}
}
