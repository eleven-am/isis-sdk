package approvals_test

import (
	"testing"

	"github.com/eleven-am/isis-sdk/go/approvals"
	"github.com/eleven-am/isis-sdk/go/approvals/storetest"
)

func TestApprovalStoreConformance(t *testing.T) {
	storetest.Run(t, func(*testing.T) approvals.Store { return approvals.NewTestApprovalStore() })
}
