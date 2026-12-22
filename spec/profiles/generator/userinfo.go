package main

import "net/http"

type userInfoExpectation struct {
	Subject      string      `json:"subject,omitempty"`
	Person       *personJSON `json:"person,omitempty"`
	Groups       *[]string   `json:"groups,omitempty"`
	GroupsStated *bool       `json:"groupsStated,omitempty"`
	Error        string      `json:"error,omitempty"`
}

type userInfoCase struct {
	Name            string              `json:"name"`
	Profile         string              `json:"profile"`
	ExpectedSubject string              `json:"expectedSubject"`
	Status          int                 `json:"status"`
	ContentType     string              `json:"contentType"`
	WWWAuthenticate string              `json:"wwwAuthenticate,omitempty"`
	Body            string              `json:"body"`
	Expected        userInfoExpectation `json:"expected"`
}

const (
	errorSubjectMismatch = "subject_mismatch"
	errorInvalidToken    = "invalid_token"
	contentJSON          = "application/json"
)

func userInfoCases() []userInfoCase {
	found := func(person *personJSON, stated bool, groups ...string) userInfoExpectation {
		members := append([]string{}, groups...)
		return userInfoExpectation{Subject: "user-1", Person: person, Groups: &members, GroupsStated: &stated}
	}
	answer := func(name, profile string, claims map[string]any, expected userInfoExpectation) userInfoCase {
		return userInfoCase{Name: name, Profile: profile, ExpectedSubject: "user-1", Status: http.StatusOK, ContentType: contentJSON, Body: string(mustJSON(claims)), Expected: expected}
	}
	failed := func(code string) userInfoExpectation {
		return userInfoExpectation{Error: code}
	}
	person := &personJSON{Email: "ada@example.test", EmailVerified: true, Name: "Ada Lovelace", GivenName: "Ada", FamilyName: "Lovelace", Picture: "https://img.example.test/ada.png"}
	full := map[string]any{
		"sub": "user-1", "email": "ada@example.test", "email_verified": true, "name": "Ada Lovelace",
		"given_name": "Ada", "family_name": "Lovelace", "picture": "https://img.example.test/ada.png",
	}
	withGroups := func(groups any) map[string]any {
		claims := map[string]any{"groups": groups}
		for name, value := range full {
			claims[name] = value
		}
		return claims
	}
	charset := answer("content_type_with_a_charset", profileIsis, map[string]any{"sub": "user-1"}, found(nil, false))
	charset.ContentType = contentJSON + "; charset=utf-8"
	signed := answer("signed_response_is_refused", profileKeycloak, map[string]any{"sub": "user-1"}, failed(outcomeInvalidResponse))
	signed.ContentType, signed.Body = "application/jwt", "header.payload.signature"
	denied := answer("rejected_access_token", profileKeycloak, map[string]any{"error": errorInvalidToken}, failed(errorInvalidToken))
	denied.Status, denied.WWWAuthenticate = http.StatusUnauthorized, `Bearer error="invalid_token", error_description="the token expired"`
	broken := answer("failure_without_a_challenge", profileKeycloak, map[string]any{}, failed(outcomeInvalidResponse))
	broken.Status, broken.ContentType, broken.Body = http.StatusInternalServerError, "text/plain", "boom"
	return []userInfoCase{
		answer("person_and_groups", profileIsis, withGroups([]string{"family"}), found(person, true, "family")),
		answer("empty_groups_are_stated", profileIsis, withGroups([]string{}), found(person, true)),
		answer("absent_groups_are_not_stated", profileIsis, full, found(person, false)),
		answer("groups_along_the_claim_path", profileKeycloak, map[string]any{"sub": "user-1", "realm_access": map[string]any{"roles": []string{"admin"}}}, found(nil, true, "admin")),
		answer("standard_single_string_group", profileKeycloak, map[string]any{"sub": "user-1", "realm_access": map[string]any{"roles": "admin"}}, found(nil, true, "admin")),
		answer("standard_display_name_from_preferred_username", profileKeycloak, map[string]any{"sub": "user-1", "preferred_username": "ada"}, found(&personJSON{Name: "ada"}, false)),
		answer("isis_ignores_preferred_username", profileIsis, map[string]any{"sub": "user-1", "preferred_username": "ada"}, found(nil, false)),
		charset,
		answer("another_subject", profileKeycloak, map[string]any{"sub": "user-2", "email": "eve@example.test"}, failed(errorSubjectMismatch)),
		answer("without_subject", profileKeycloak, map[string]any{"email": "ada@example.test"}, failed(outcomeInvalidResponse)),
		signed,
		denied,
		broken,
	}
}
