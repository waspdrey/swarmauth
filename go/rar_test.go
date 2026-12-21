package swarmauth

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"math/big"
	"os"
	"testing"
	"time"
)

type rarVectors struct {
	Type            string `json:"type"`
	ProjectionCases []struct {
		Name    string          `json:"name"`
		Token   string          `json:"token"`
		Options map[string]any  `json:"options"`
		Expect  json.RawMessage `json:"expected"`
	} `json:"projection_cases"`
	ParseCases []struct {
		Name      string          `json:"name"`
		Input     json.RawMessage `json:"input"`
		Valid     bool            `json:"valid"`
		Roundtrip json.RawMessage `json:"roundtrip"`
		ErrorCode string          `json:"error_code"`
	} `json:"parse_cases"`
	AmountCases []struct {
		Value json.Number `json:"value"`
		Text  string      `json:"text"`
	} `json:"amount_cases"`
	CeilingCases []struct {
		Name    string          `json:"name"`
		Token   string          `json:"token"`
		Ceiling json.RawMessage `json:"ceiling"`
		Expect  string          `json:"expect"`
	} `json:"ceiling_cases"`
}

func loadRARVectors(t *testing.T) rarVectors {
	t.Helper()
	raw, err := os.ReadFile("../spec/test-vectors/rar-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var vectors rarVectors
	if err := decoder.Decode(&vectors); err != nil {
		t.Fatal(err)
	}
	return vectors
}

// decodeJSON reads raw JSON with json.Number so equalJSON compares numbers exactly.
func decodeJSON(t *testing.T, raw []byte) any {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		t.Fatal(err)
	}
	return value
}

func sameJSON(t *testing.T, got map[string]any, want json.RawMessage) {
	t.Helper()
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if !equalJSON(decodeJSON(t, want), decodeJSON(t, encoded)) {
		t.Fatalf("got %s\nwant %s", encoded, want)
	}
}

func TestRARVectors(t *testing.T) {
	vectors := loadRARVectors(t)
	if vectors.Type != RARType {
		t.Fatalf("type %q", vectors.Type)
	}
	for _, c := range vectors.ProjectionCases {
		t.Run("projection/"+c.Name, func(t *testing.T) {
			p, err := parse(c.Token)
			if err != nil {
				t.Fatal(err)
			}
			options := ProjectionOptions{}
			if value, ok := c.Options["approval_call_hash"].(string); ok {
				options.ApprovalCallHash = value
			}
			if value, ok := c.Options["purpose"].(string); ok {
				options.Purpose = value
			}
			if value, ok := c.Options["accountable_owner"].(string); ok {
				options.AccountableOwner = value
			}
			if values, ok := c.Options["exclusions"].([]any); ok {
				for _, value := range values {
					options.Exclusions = append(options.Exclusions, value.(string))
				}
			}
			got, err := ToAuthorizationDetails(p.claims, options)
			if err != nil {
				t.Fatal(err)
			}
			sameJSON(t, got, c.Expect)
			grant, err := ParseAuthorizationDetails(c.Expect)
			if err != nil {
				t.Fatal(err)
			}
			back, err := GrantToAuthorizationDetails(grant)
			if err != nil {
				t.Fatal(err)
			}
			sameJSON(t, back, c.Expect)
		})
	}
	for _, c := range vectors.ParseCases {
		t.Run("parse/"+c.Name, func(t *testing.T) {
			grant, err := ParseAuthorizationDetails(c.Input)
			if !c.Valid {
				requireCode(t, err, c.ErrorCode)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			back, err := GrantToAuthorizationDetails(grant)
			if err != nil {
				t.Fatal(err)
			}
			sameJSON(t, back, c.Roundtrip)
		})
	}
	for _, c := range vectors.AmountCases {
		value, ok := rational(c.Value)
		if !ok {
			t.Fatalf("amount %s", c.Value)
		}
		text, err := FormatAmount(value)
		if err != nil || text != c.Text {
			t.Fatalf("FormatAmount(%s) = %q, %v; want %q", c.Value, text, err, c.Text)
		}
		parsed, err := ParseAmount(c.Text)
		if err != nil {
			t.Fatal(err)
		}
		want, _ := value.Float64()
		if got, _ := parsed.Float64(); got != want {
			t.Fatalf("ParseAmount(%q) = %v, want %v", c.Text, got, want)
		}
	}
	for _, c := range vectors.CeilingCases {
		t.Run("ceiling/"+c.Name, func(t *testing.T) {
			p, err := parse(c.Token)
			if err != nil {
				t.Fatal(err)
			}
			ceiling, err := ParseAuthorizationDetails(c.Ceiling)
			if err != nil {
				t.Fatal(err)
			}
			err = CheckCeiling(p.claims, ceiling)
			if c.Expect == "within" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			requireCode(t, err, c.Expect)
		})
	}
}

func TestVerifyEnforcesRegisteredCeiling(t *testing.T) {
	_, rootKey, _ := ed25519.GenerateKey(rand.Reader)
	_, workerKey, _ := ed25519.GenerateKey(rand.Reader)
	registry := NewRegistry()
	if err := registry.Register("agent:buyer", rootKey.Public().(ed25519.PublicKey), false, false); err != nil {
		t.Fatal(err)
	}
	if err := registry.Register("agent:worker", workerKey.Public().(ed25519.PublicKey), true, false); err != nil {
		t.Fatal(err)
	}
	ceiling, err := ParseAuthorizationDetails([]byte(`{"type":"` + RARType + `","locations":["tool:payments"],"actions":["payment:*"],` +
		`"limits":{"max_amount":{"currency":"USD","amount":"100.0"}},"delegation":{"may_delegate_to":"agent:worker"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.SetCeiling("agent:buyer", ceiling); err != nil {
		t.Fatal(err)
	}
	holderCeiling, _ := ParseAuthorizationDetails([]byte(`{"type":"` + RARType + `","actions":["payment:send"]}`))
	if err := registry.SetCeiling("agent:worker", holderCeiling); err != nil {
		t.Fatal(err)
	}

	now := time.Now().Unix()
	root := func(sub string, capabilities []string, amount float64, extra map[string]any) string {
		claims := map[string]any{"iss": "agent:buyer", "sub": sub, "capabilities": capabilities, "iat": now, "exp": now + 30,
			"jti": "root-" + sub + capabilities[0], "constraints": map[string]any{"max_amount_usd": amount}}
		for key, value := range extra {
			claims[key] = value
		}
		return signed(t, rootKey, claims)
	}
	if _, err := Verify(root("tool:payments", []string{"payment:send"}, 50, nil), VerifyOptions{Registry: registry}); err != nil {
		t.Fatal(err)
	}
	_, err = Verify(root("tool:payments", []string{"payment:send"}, 500, nil), VerifyOptions{Registry: registry})
	requireCode(t, err, "POLICY_VIOLATION")
	_, err = Verify(root("tool:payroll", []string{"payment:send"}, 5, nil), VerifyOptions{Registry: registry})
	requireCode(t, err, "POLICY_VIOLATION")

	parent := root("tool:payments", []string{"payment:*"}, 50, map[string]any{"dlg": "agent:worker"})
	child := func(capability string) string {
		return signed(t, workerKey, map[string]any{"iss": "agent:worker", "sub": "tool:payments", "capabilities": []string{capability},
			"iat": now, "exp": now + 20, "jti": "child-" + capability, "prf": parent, "constraints": map[string]any{"max_amount_usd": 10.0}})
	}
	verified, err := Verify(child("payment:send"), VerifyOptions{Registry: registry})
	if err != nil {
		t.Fatal(err)
	}
	detail, err := ToAuthorizationDetails(verified.Claims, ProjectionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if ref := detail["parent"].(map[string]any); ref["iss"] != "agent:buyer" || ref["token_hash"] != ParentTokenHash(parent) {
		t.Fatalf("parent ref %v", ref)
	}
	_, err = Verify(child("payment:refund"), VerifyOptions{Registry: registry})
	requireCode(t, err, "POLICY_VIOLATION")

	if err := registry.Register("agent:buyer", rootKey.Public().(ed25519.PublicKey), false, true); err != nil || registry.Ceiling("agent:buyer") == nil {
		t.Fatal("rotation must keep the ceiling")
	}
	registry.RevokeIssuer("agent:buyer")
	if registry.Ceiling("agent:buyer") != nil {
		t.Fatal("RevokeIssuer must drop the ceiling")
	}
	bad := &RARGrant{Actions: []string{"x:y"}, ApprovalCallHash: "0000000000000000000000000000000000000000000000000000000000000000"}
	requireCode(t, registry.SetCeiling("agent:x", bad), "INVALID_AUTHORIZATION_DETAILS")
	if _, err := FormatAmount(big.NewRat(-1, 1)); err == nil {
		t.Fatal("negative amount must be refused")
	}
}
