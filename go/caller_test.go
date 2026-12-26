package isis_test

import (
	"errors"
	"testing"
	"time"

	isis "github.com/eleven-am/isis-sdk/go"
	"github.com/eleven-am/isis-sdk/go/isistest"
)

type absentClaim struct{}

func assertionWithCredentialExp(w world, claim any) string {
	claims := w.fake.StandardClaims(origin, time.Minute)
	claims["htm"], claims["htu"] = "GET", origin+"/"
	claims["sub"], claims["credential"], claims["subject_type"] = "user-1", "session", "user"
	if _, absent := claim.(absentClaim); !absent {
		claims["credential_exp"] = claim
	}
	return w.fake.Sign(isistest.TypeAssertion, claims)
}

func TestGateReadsCredentialExpiresFromTheAssertion(t *testing.T) {
	w := newWorld(t)
	deadline := time.Now().Add(10 * time.Minute).Truncate(time.Second)
	caller, err := gateOf(t, w.issuer, origin).Verify(gateRequest(assertionWithCredentialExp(w, deadline.Unix())))
	if err != nil {
		t.Fatal(err)
	}
	if !caller.CredentialExpires.Equal(deadline) {
		t.Fatalf("CredentialExpires %v, want %v", caller.CredentialExpires, deadline)
	}
}

func TestGateLeavesCredentialExpiresZeroWithoutTheClaim(t *testing.T) {
	w := newWorld(t)
	caller, err := gateOf(t, w.issuer, origin).Verify(gateRequest(assertionWithCredentialExp(w, absentClaim{})))
	if err != nil {
		t.Fatal(err)
	}
	if !caller.CredentialExpires.IsZero() {
		t.Fatalf("CredentialExpires %v, want zero", caller.CredentialExpires)
	}
}

func TestCredentialExpiresTruncatesAFloatToSeconds(t *testing.T) {
	w := newWorld(t)
	caller, err := gateOf(t, w.issuer, origin).Verify(gateRequest(assertionWithCredentialExp(w, 1893456000.75)))
	if err != nil {
		t.Fatal(err)
	}
	if !caller.CredentialExpires.Equal(time.Unix(1893456000, 0)) {
		t.Fatalf("CredentialExpires %v", caller.CredentialExpires)
	}
}

func TestCredentialExpiresBelowOneSecondIsUnknown(t *testing.T) {
	w := newWorld(t)
	for _, claim := range []float64{0.5, -0.5} {
		caller, err := gateOf(t, w.issuer, origin).Verify(gateRequest(assertionWithCredentialExp(w, claim)))
		if err != nil || !caller.CredentialExpires.IsZero() {
			t.Errorf("%v: err %v, CredentialExpires %v", claim, err, caller.CredentialExpires)
		}
	}
}

func TestIsisProfileRefusesAnOutOfRangeCredentialExpires(t *testing.T) {
	w := newWorld(t)
	for name, claim := range map[string]any{"beyond year 9999": 253402300800.0, "beyond int64": 1e30, "far negative": -1e30} {
		_, err := gateOf(t, w.issuer, origin).Verify(gateRequest(assertionWithCredentialExp(w, claim)))
		if !errors.Is(err, isis.ErrMalformed) {
			t.Errorf("%s: err %v, want ErrMalformed", name, err)
		}
	}
}

func TestIsisProfileRefusesANonNumericCredentialExpires(t *testing.T) {
	w := newWorld(t)
	for name, claim := range map[string]any{"string": "soon", "numeric string": "1893456000", "null": nil} {
		_, err := gateOf(t, w.issuer, origin).Verify(gateRequest(assertionWithCredentialExp(w, claim)))
		if !errors.Is(err, isis.ErrMalformed) {
			t.Errorf("%s: err %v, want ErrMalformed", name, err)
		}
	}
}

func TestStandardProfileIgnoresCredentialExpires(t *testing.T) {
	w := newWorldWith(t, nil, isis.WithProfile(pomeriumProfile(t)))
	for name, claim := range map[string]any{"number": 1893456000, "string": "soon", "null": nil} {
		assertion := w.fake.StandardAssertion("", "app.example.com", map[string]any{"sub": "user-1", "credential_exp": claim})
		request := gateRequest("")
		request.Header.Set(pomeriumHeader, assertion)
		caller, err := gateOf(t, w.issuer, "app.example.com").Verify(request)
		if err != nil || !caller.CredentialExpires.IsZero() {
			t.Errorf("%s: err %v, CredentialExpires %v", name, err, caller.CredentialExpires)
		}
	}
}

func TestCallerHasGroup(t *testing.T) {
	caller := isis.Caller{Groups: []string{"staff", "ops"}}
	if !caller.HasGroup("ops") || caller.HasGroup("admin") || (isis.Caller{}).HasGroup("") {
		t.Fatalf("HasGroup wrong for %+v", caller)
	}
}
