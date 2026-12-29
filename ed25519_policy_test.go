package attestix

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// TestEd25519PolicyVectors runs the shared Ed25519 key and signature policy
// vectors, copied verbatim from the foundation repo at
// VibeTensor/attestix:spec/verify/ed25519-policy/ (see testdata/ed25519-policy/README.md).
func TestEd25519PolicyVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/ed25519-policy/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var set struct {
		NowReference string `json:"now_reference"`
		VectorCount  int    `json:"vector_count"`
		Vectors      []struct {
			ID       string          `json:"id"`
			Kind     string          `json:"kind"`
			Input    json.RawMessage `json:"input"`
			Expected map[string]any  `json:"expected"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &set); err != nil {
		t.Fatal(err)
	}
	if len(set.Vectors) != set.VectorCount {
		t.Fatalf("got %d vectors, want %d", len(set.Vectors), set.VectorCount)
	}
	now, err := time.Parse(time.RFC3339, set.NowReference)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range set.Vectors {
		t.Run(v.ID, func(t *testing.T) {
			var in map[string]string
			if v.Kind != "verify_credential" {
				if err := json.Unmarshal(v.Input, &in); err != nil {
					t.Fatal(err)
				}
			}
			switch v.Kind {
			case "verify_credential":
				// A refused issuer did:key is an error: the signature is not valid.
				res, err := VerifyCredentialAt(v.Input, now)
				if got := err == nil && res.SignatureValid; got != v.Expected["signature_valid"] {
					t.Fatalf("signature_valid = %v (err %v), want %v", got, err, v.Expected["signature_valid"])
				}
				if got := err == nil && res.Verify(); got != v.Expected["verify"] {
					t.Fatalf("verify = %v, want %v", got, v.Expected["verify"])
				}
			case "did_key_refused":
				_, err := DecodeDidKey(in["did"])
				if err == nil || !strings.Contains(err.Error(), v.Expected["reason"].(string)) {
					t.Fatalf("DecodeDidKey(%s) err = %v, want %v", in["did"], err, v.Expected["reason"])
				}
			case "did_key_decode":
				pub, err := DecodeDidKey(in["did"])
				want, _ := hex.DecodeString(v.Expected["pubkey_raw_hex"].(string))
				if err != nil || !bytes.Equal(pub, want) {
					t.Fatalf("DecodeDidKey = %x, %v; want %x", pub, err, want)
				}
			case "ed25519_verify":
				pk, _ := hex.DecodeString(in["pubkey_hex"])
				msg, _ := hex.DecodeString(in["msg_hex"])
				sig, _ := hex.DecodeString(in["sig_hex"])
				if got := verifyEd25519(pk, msg, sig); got != v.Expected["valid"] {
					t.Fatalf("verify = %v, want %v", got, v.Expected["valid"])
				}
			default:
				t.Fatalf("unknown vector kind %q", v.Kind)
			}
		})
	}
}
