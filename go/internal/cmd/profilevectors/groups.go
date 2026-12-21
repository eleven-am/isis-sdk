package main

type groupsExpectation struct {
	Groups *[]string `json:"groups,omitempty"`
	Error  string    `json:"error,omitempty"`
}

type groupsCase struct {
	Name     string            `json:"name"`
	Claims   map[string]any    `json:"claims"`
	Path     []string          `json:"path"`
	Expected groupsExpectation `json:"expected"`
}

func groupsOf(members ...string) groupsExpectation {
	if members == nil {
		members = []string{}
	}
	return groupsExpectation{Groups: &members}
}

func groupsCases() []groupsCase {
	malformed := groupsExpectation{Error: errorMalformed}
	return []groupsCase{
		{"top_level_array", map[string]any{"groups": []string{"a", "b"}}, []string{"groups"}, groupsOf("a", "b")},
		{"order_is_preserved", map[string]any{"groups": []string{"b", "a"}}, []string{"groups"}, groupsOf("b", "a")},
		{"nested_array", map[string]any{"realm_access": map[string]any{"roles": []string{"admin"}}}, []string{"realm_access", "roles"}, groupsOf("admin")},
		{"empty_array", map[string]any{"groups": []string{}}, []string{"groups"}, groupsOf()},
		{"missing_claim", map[string]any{"sub": "user-1"}, []string{"groups"}, groupsOf()},
		{"missing_nested_claim", map[string]any{"realm_access": map[string]any{}}, []string{"realm_access", "roles"}, groupsOf()},
		{"missing_parent_claim", map[string]any{"sub": "user-1"}, []string{"realm_access", "roles"}, groupsOf()},
		{"other_claims_ignored", map[string]any{"groups": []string{"a"}, "roles": []string{"b"}}, []string{"roles"}, groupsOf("b")},
		{"scalar_in_the_middle", map[string]any{"realm_access": "admin"}, []string{"realm_access", "roles"}, malformed},
		{"array_in_the_middle", map[string]any{"realm_access": []string{"admin"}}, []string{"realm_access", "roles"}, malformed},
		{"string_at_the_end", map[string]any{"groups": "a"}, []string{"groups"}, malformed},
		{"delimited_string_at_the_end", map[string]any{"groups": "a,b"}, []string{"groups"}, malformed},
		{"object_at_the_end", map[string]any{"groups": map[string]any{"a": true}}, []string{"groups"}, malformed},
		{"non_string_member", map[string]any{"groups": []any{"a", 7}}, []string{"groups"}, malformed},
		{"null_member", map[string]any{"groups": []any{"a", nil}}, []string{"groups"}, malformed},
	}
}
