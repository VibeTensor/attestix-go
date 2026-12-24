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
}
