package main

type groupsExpectation struct {
	Groups *[]string `json:"groups,omitempty"`
	Stated *bool     `json:"stated,omitempty"`
	Error  string    `json:"error,omitempty"`
}

type groupsCase struct {
	Name     string            `json:"name"`
	ClaimSet string            `json:"claimSet"`
	Claims   map[string]any    `json:"claims"`
	Path     []string          `json:"path"`
	Expected groupsExpectation `json:"expected"`
}

func groupsOf(members ...string) groupsExpectation {
	if members == nil {
		members = []string{}
	}
	stated := true
	return groupsExpectation{Groups: &members, Stated: &stated}
}

func unstatedGroups() groupsExpectation {
	stated := false
	return groupsExpectation{Groups: &[]string{}, Stated: &stated}
}

func groupsCases() []groupsCase {
	malformed := groupsExpectation{Error: errorMalformed}
	return []groupsCase{
		{"top_level_array", "isis", map[string]any{"groups": []string{"a", "b"}}, []string{"groups"}, groupsOf("a", "b")},
		{"order_is_preserved", "isis", map[string]any{"groups": []string{"b", "a"}}, []string{"groups"}, groupsOf("b", "a")},
		{"nested_array", "isis", map[string]any{"realm_access": map[string]any{"roles": []string{"admin"}}}, []string{"realm_access", "roles"}, groupsOf("admin")},
		{"empty_array", "isis", map[string]any{"groups": []string{}}, []string{"groups"}, groupsOf()},
		{"missing_claim", "isis", map[string]any{"sub": "user-1"}, []string{"groups"}, unstatedGroups()},
		{"missing_nested_claim", "isis", map[string]any{"realm_access": map[string]any{}}, []string{"realm_access", "roles"}, unstatedGroups()},
		{"missing_parent_claim", "isis", map[string]any{"sub": "user-1"}, []string{"realm_access", "roles"}, unstatedGroups()},
		{"other_claims_ignored", "isis", map[string]any{"groups": []string{"a"}, "roles": []string{"b"}}, []string{"roles"}, groupsOf("b")},
		{"null_claim", "isis", map[string]any{"groups": nil}, []string{"groups"}, unstatedGroups()},
		{"null_parent_claim", "isis", map[string]any{"realm_access": nil}, []string{"realm_access", "roles"}, unstatedGroups()},
		{"scalar_in_the_middle", "isis", map[string]any{"realm_access": "admin"}, []string{"realm_access", "roles"}, malformed},
		{"array_in_the_middle", "isis", map[string]any{"realm_access": []string{"admin"}}, []string{"realm_access", "roles"}, malformed},
		{"string_at_the_end", "isis", map[string]any{"groups": "a"}, []string{"groups"}, malformed},
		{"delimited_string_at_the_end", "isis", map[string]any{"groups": "a,b"}, []string{"groups"}, malformed},
		{"object_at_the_end", "isis", map[string]any{"groups": map[string]any{"a": true}}, []string{"groups"}, malformed},
		{"non_string_member", "isis", map[string]any{"groups": []any{"a", 7}}, []string{"groups"}, malformed},
		{"null_member", "isis", map[string]any{"groups": []any{"a", nil}}, []string{"groups"}, malformed},
		{"standard_array", "standard", map[string]any{"groups": []string{"a", "b"}}, []string{"groups"}, groupsOf("a", "b")},
		{"standard_single_string", "standard", map[string]any{"groups": "a"}, []string{"groups"}, groupsOf("a")},
		{"standard_delimited_string_is_one_name", "standard", map[string]any{"groups": "a,b"}, []string{"groups"}, groupsOf("a,b")},
		{"standard_nested_single_string", "standard", map[string]any{"realm_access": map[string]any{"roles": "admin"}}, []string{"realm_access", "roles"}, groupsOf("admin")},
		{"standard_empty_array", "standard", map[string]any{"groups": []string{}}, []string{"groups"}, groupsOf()},
		{"standard_missing_claim", "standard", map[string]any{"sub": "user-1"}, []string{"groups"}, unstatedGroups()},
		{"standard_null_claim", "standard", map[string]any{"groups": nil}, []string{"groups"}, unstatedGroups()},
		{"standard_number_at_the_end", "standard", map[string]any{"groups": 7}, []string{"groups"}, malformed},
		{"standard_object_at_the_end", "standard", map[string]any{"groups": map[string]any{"a": true}}, []string{"groups"}, malformed},
		{"standard_non_string_member", "standard", map[string]any{"groups": []any{"a", 7}}, []string{"groups"}, malformed},
		{"standard_scalar_in_the_middle", "standard", map[string]any{"realm_access": "admin"}, []string{"realm_access", "roles"}, malformed},
	}
}
