package approvals

// NewTestApprovalStore creates the in-memory fixture for external conformance tests.
func NewTestApprovalStore() Store {
	return &testApprovalStore{rows: map[string]Record{}}
}
