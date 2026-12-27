package attestix

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func TestDelegationChainLinks(t *testing.T) {
	raw, err := os.ReadFile("testdata/chain-links.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Pub   string `json:"pubkey_raw_hex"`
		Now   int64  `json:"now"`
		Cases []struct {
			Name   string   `json:"name"`
			Chain  []string `json:"chain"`
			Reason *string  `json:"reason"`
		} `json:"cases"`
		Malformed []struct {
			Name   string   `json:"name"`
			Chain  []string `json:"chain"`
			Valid  bool     `json:"valid"`
			Expiry bool     `json:"expiry"`
		} `json:"malformed"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	pub, err := hex.DecodeString(doc.Pub)
	if err != nil {
		t.Fatal(err)
	}
	check := func(t *testing.T, ok bool, err error, reason *string) {
		t.Helper()
		if ok != (reason == nil) {
			t.Fatalf("verified = %v, want %v (err: %v)", ok, reason == nil, err)
		}
		if reason != nil && (err == nil || !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(*reason))) {
			t.Fatalf("err = %v, want %q", err, *reason)
		}
	}
	for _, c := range doc.Cases {
		child, parent := c.Chain[len(c.Chain)-1], c.Chain[len(c.Chain)-2]
		t.Run("pair/"+c.Name, func(t *testing.T) {
			res, err := VerifyDelegationChain(child, parent, nil, nil, pub)
			check(t, res.Verify(), err, c.Reason)
		})
		// VerifyChainFull takes the leaf only, so no separate parent can be unlinked.
		if c.Reason != nil && strings.Contains(*c.Reason, "listed parent") {
			continue
		}
		t.Run("full/"+c.Name, func(t *testing.T) {
			ok, err := VerifyChainFull(child, pub, time.Unix(doc.Now, 0))
			check(t, ok, err, c.Reason)
		})
	}
	for _, c := range doc.Malformed {
		child, parent := c.Chain[len(c.Chain)-1], c.Chain[len(c.Chain)-2]
		t.Run("malformed/"+c.Name, func(t *testing.T) {
			if ok, err := VerifyChainFull(child, pub, time.Unix(doc.Now, 0)); ok != c.Valid {
				t.Errorf("VerifyChainFull = %v, want %v (err: %v)", ok, c.Valid, err)
			}
			// VerifyDelegationChain checks no time claim (exp or nbf).
			if res, err := VerifyDelegationChain(child, parent, nil, nil, pub); res.Verify() != (c.Valid || c.Expiry) {
				t.Errorf("VerifyDelegationChain = %v (err: %v)", res.Verify(), err)
			}
		})
	}
}

func TestDelegationKeyLength(t *testing.T) {
	if _, ok, err := VerifyToken("a.b.c", make([]byte, 31)); ok || err == nil || !strings.Contains(err.Error(), "32 bytes") {
		t.Fatalf("ok = %v, err = %v", ok, err)
	}
}

func TestRepeatedCredentialKeyRejected(t *testing.T) {
	raw := string(signedTestCredential(t, false, nil, false))
	repeated := strings.Replace(raw, "{", `{"type":["VerifiableCredential"],`, 1)
	if _, err := VerifyCredentialAt([]byte(repeated), time.Now()); err == nil || !strings.Contains(err.Error(), "repeated JSON key") {
		t.Fatalf("err = %v", err)
	}
}
