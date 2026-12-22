package isis

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
)

func groupsAt(payload []byte, path []string, acceptsSingle bool) ([]string, bool, error) {
	current := json.RawMessage(payload)
	for _, name := range path {
		if isAbsent(current) {
			return []string{}, false, nil
		}
		var object map[string]json.RawMessage
		if err := json.Unmarshal(current, &object); err != nil {
			return nil, false, fmt.Errorf("%w: groups claim %q is not reachable through an object", ErrMalformed, name)
		}
		current = object[name]
	}
	if isAbsent(current) {
		return []string{}, false, nil
	}
	if acceptsSingle {
		var single string
		if json.Unmarshal(current, &single) == nil {
			return []string{single}, true, nil
		}
	}
	var members []*string
	if err := json.Unmarshal(current, &members); err != nil || slices.Contains(members, nil) {
		return nil, false, fmt.Errorf("%w: the groups claim is not a list of names", ErrMalformed)
	}
	groups := make([]string, len(members))
	for position, member := range members {
		groups[position] = *member
	}
	return groups, true, nil
}

func isAbsent(value json.RawMessage) bool {
	return len(value) == 0 || bytes.Equal(bytes.TrimSpace(value), []byte("null"))
}
