package attestix

import (
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"
)

func findVector(t *testing.T, vs vectorSet, id string) vector {
	t.Helper()
	for _, v := range vs.Vectors {
		if v.ID == id {
			return v
		}
	}
	t.Fatalf("vector %s not found", id)
	return vector{}
}

// A not-before time up to 60 s ahead of the verifier clock is accepted;
// further ahead is rejected.
func TestNbfClockTolerance(t *testing.T) {
	vs := loadVectors(t)
	pub, err := hex.DecodeString(vs.IssuerPubkeyHex)
	if err != nil {
		t.Fatal(err)
	}
	var in struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(findVector(t, vs, "ucan-chain-valid-001").Input, &in); err != nil {
		t.Fatal(err)
	}
	const nbf = 1767225600
	for _, c := range []struct {
		ahead int64
		want  bool
	}{{30, true}, {120, false}} {
		got, err := VerifyChainFull(in.Token, pub, time.Unix(nbf-c.ahead, 0))
		if err != nil {
			t.Fatalf("nbf %ds ahead: %v", c.ahead, err)
		}
		if got != c.want {
			t.Errorf("nbf %ds ahead: got %v want %v", c.ahead, got, c.want)
		}
	}
}

func TestIssuanceDateClockTolerance(t *testing.T) {
	vs := loadVectors(t)
	vc := findVector(t, vs, "vc-valid-001").Input
	issued := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		ahead time.Duration
		want  bool
	}{{30 * time.Second, true}, {120 * time.Second, false}} {
		res, err := VerifyCredentialAt(vc, issued.Add(-c.ahead))
		if err != nil {
			t.Fatalf("issuanceDate %v ahead: %v", c.ahead, err)
		}
		if res.NotBefore != c.want || res.Verify() != c.want {
			t.Errorf("issuanceDate %v ahead: NotBefore %v Verify %v, want %v", c.ahead, res.NotBefore, res.Verify(), c.want)
		}
	}
}

func TestValidFromClockTolerance(t *testing.T) {
	vs := loadVectors(t)
	var doc map[string]any
	if err := json.Unmarshal(findVector(t, vs, "vc-valid-001").Input, &doc); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		ahead time.Duration
		want  bool
	}{{30 * time.Second, true}, {120 * time.Second, false}} {
		doc["validFrom"] = now.Add(c.ahead).Format(time.RFC3339)
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		// The added field breaks the signature; only NotBefore is asserted.
		res, err := VerifyCredentialAt(raw, now)
		if err != nil {
			t.Fatalf("validFrom %v ahead: %v", c.ahead, err)
		}
		if res.NotBefore != c.want {
			t.Errorf("validFrom %v ahead: NotBefore %v want %v", c.ahead, res.NotBefore, c.want)
		}
	}
}
