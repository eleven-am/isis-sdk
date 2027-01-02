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
		Name        string
		Method      approvals.DecisionMethod
		ACR         string
		AMR         json.RawMessage
		PasskeyOnly bool `json:"passkey_only"`
		AllowCodes  bool `json:"allow_codes"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	for _, vector := range vectors {
		t.Run(vector.Name, func(t *testing.T) {
			if got := acceptsDecisionMethod(approvals.PasskeyOnly, vector.Method, vector.ACR, vector.AMR); got != vector.PasskeyOnly {
				t.Errorf("passkey-only accepts = %v, want %v", got, vector.PasskeyOnly)
			}
			if got := acceptsDecisionMethod(approvals.AllowCodes, vector.Method, vector.ACR, vector.AMR); got != vector.AllowCodes {
				t.Errorf("allow-codes accepts = %v, want %v", got, vector.AllowCodes)
			}
		})
	}
}
