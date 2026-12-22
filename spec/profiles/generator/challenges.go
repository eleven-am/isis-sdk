package main

import "net/http"

type challengeExpectation struct {
	Status int    `json:"status"`
	Scope  string `json:"scope"`
}

type challengeCase struct {
	Name         string               `json:"name"`
	Requirements [][]string           `json:"requirements"`
	Granted      []string             `json:"granted"`
	Expected     challengeExpectation `json:"expected"`
}

func challengeCases() []challengeCase {
	allowed := challengeExpectation{Status: http.StatusOK}
	refused := func(scope string) challengeExpectation {
		return challengeExpectation{Status: http.StatusForbidden, Scope: scope}
	}
	return []challengeCase{
		{"every_scope_is_granted", [][]string{{"read", "write"}}, []string{"write", "read"}, allowed},
		{"one_missing_scope_names_the_whole_requirement", [][]string{{"read", "write"}}, []string{"read"}, refused("read write")},
		{"no_scope_granted", [][]string{{"read", "write"}}, []string{}, refused("read write")},
		{"only_the_failing_requirement_is_named", [][]string{{"read"}, {"write", "admin"}}, []string{"read", "write"}, refused("write admin")},
		{"the_first_failing_requirement_wins", [][]string{{"read", "list"}, {"write"}}, []string{"list"}, refused("read list")},
		{"several_requirements_are_all_met", [][]string{{"read"}, {"write"}}, []string{"read", "write"}, allowed},
	}
}
