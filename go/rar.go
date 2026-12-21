package swarmauth

// OAuth 2.0 Rich Authorization Requests (RFC 9396) profile, SPEC.md §14.
// Same behavior as swarmauth/rar.py, ts/src/rar.ts and js/src/index.js,
// checked against spec/test-vectors/rar-vectors.json.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"math"
	"math/big"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// RARType is the RFC 9396 type of SwarmAuth's authorization_details object.
const RARType = "https://waspdrey.github.io/swarmauth/rar/capability/v1"

// AmountCurrency is the only currency a SwarmAuth amount limit carries.
const AmountCurrency = "USD"

var (
	amountText = regexp.MustCompile(`^(0|[1-9][0-9]*)(\.[0-9]+)?$`)
	hexSHA256  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ParentRef points a delegated child's object at the parent JCT it narrows.
type ParentRef struct{ Iss, JTI, TokenHash string }

// RARGrant is one parsed SwarmAuth authorization_details object. Empty
// Locations means no audience is named: valid for a ceiling, never produced
// by a projection.
type RARGrant struct {
	Locations, Actions []string
	Constraints        Constraints
	Delegate           string
	Parent             *ParentRef
	ApprovalRequired   bool
	ApprovalCallHash   string
	Purpose            string
	AccountableOwner   string
	Exclusions         []string
}

// ProjectionOptions carry fields the JCT itself does not hold.
type ProjectionOptions struct {
	// ApprovalCallHash is the SHA-256 hex of the exact call a human approved
	// (RFC 9396 §7.1 enrichment).
	ApprovalCallHash, Purpose, AccountableOwner string
	Exclusions                                  []string
}

func rarFailure(message string) error { return failure("INVALID_AUTHORIZATION_DETAILS", message) }

// FormatAmount renders an amount as a decimal string: shortest round-trip
// digits of the IEEE-754 double, positional, at least one digit after the
// point ("1000.0", "0.00001").
func FormatAmount(amount *big.Rat) (string, error) {
	if amount == nil || amount.Sign() < 0 {
		return "", rarFailure("amount must be a finite, non-negative number")
	}
	value, _ := amount.Float64()
	if math.IsInf(value, 0) || math.IsNaN(value) {
		return "", rarFailure("amount is out of range")
	}
	text := strconv.FormatFloat(value, 'f', -1, 64)
	if !strings.Contains(text, ".") {
		text += ".0"
	}
	return text, nil
}

// ParseAmount is the inverse of FormatAmount; it rejects exponents, signs
// and leading zeros.
func ParseAmount(value any) (*big.Rat, error) {
	text, ok := value.(string)
	if !ok || !amountText.MatchString(text) {
		return nil, rarFailure("limits.max_amount.amount must be a plain decimal string")
	}
	floating, err := strconv.ParseFloat(text, 64)
	if err != nil || math.IsInf(floating, 0) {
		return nil, rarFailure("limits.max_amount.amount is out of range")
	}
	return new(big.Rat).SetFloat64(floating), nil
}

// ParentTokenHash is the SHA-256 hex of a parent JCT's compact serialization.
func ParentTokenHash(parent string) string {
	sum := sha256.Sum256([]byte(parent))
	return hex.EncodeToString(sum[:])
}

// GrantToAuthorizationDetails serializes a grant to its wire object.
func GrantToAuthorizationDetails(g *RARGrant) (map[string]any, error) {
	out := map[string]any{"type": RARType}
	if len(g.Locations) > 0 {
		out["locations"] = append([]string(nil), g.Locations...)
	}
	out["actions"] = append([]string(nil), g.Actions...)
	limits := map[string]any{}
	if g.Constraints.MaxCalls != nil {
		limits["max_calls"] = *g.Constraints.MaxCalls
	}
	if g.Constraints.MaxAmountUSD != nil {
		amount, err := FormatAmount(g.Constraints.MaxAmountUSD)
		if err != nil {
			return nil, err
		}
		limits["max_amount"] = map[string]any{"currency": AmountCurrency, "amount": amount}
	}
	if g.Constraints.RateLimitPerMin != nil {
		limits["rate_limit_per_min"] = *g.Constraints.RateLimitPerMin
	}
	if len(limits) > 0 {
		out["limits"] = limits
	}
	if len(g.Constraints.AllowedParams) > 0 {
		params := map[string]any{}
		for key, value := range g.Constraints.AllowedParams {
			params[key] = value
		}
		out["params"] = params
	}
	if g.Delegate != "" {
		out["delegation"] = map[string]any{"may_delegate_to": g.Delegate}
	}
	if g.Parent != nil {
		out["parent"] = map[string]any{"iss": g.Parent.Iss, "jti": g.Parent.JTI, "token_hash": g.Parent.TokenHash}
	}
	if g.ApprovalRequired || g.ApprovalCallHash != "" {
		approval := map[string]any{"required": true}
		if g.ApprovalCallHash != "" {
			approval["call_hash"] = g.ApprovalCallHash
		}
		out["approval"] = approval
	}
	if g.Purpose != "" {
		out["purpose"] = g.Purpose
	}
	if g.AccountableOwner != "" {
		out["accountable_owner"] = g.AccountableOwner
	}
	if len(g.Exclusions) > 0 {
		out["exclusions"] = append([]string(nil), g.Exclusions...)
	}
	return out, nil
}

// ToAuthorizationDetails projects verified claims into one SwarmAuth
// authorization_details object. Pass claims returned by Verify.
func ToAuthorizationDetails(claims *Claims, options ProjectionOptions) (map[string]any, error) {
	if options.ApprovalCallHash != "" && !hexSHA256.MatchString(options.ApprovalCallHash) {
		return nil, rarFailure("ApprovalCallHash must be 64 lowercase hex characters")
	}
	grant := &RARGrant{
		Locations:        []string{claims.Sub},
		Actions:          append([]string(nil), claims.Capabilities...),
		Constraints:      claims.Constraints,
		Delegate:         claims.Delegate,
		ApprovalRequired: options.ApprovalCallHash != "",
		ApprovalCallHash: options.ApprovalCallHash,
		Purpose:          options.Purpose,
		AccountableOwner: options.AccountableOwner,
	}
	if len(options.Exclusions) > 0 {
		exclusions, err := rarStrings(toAny(options.Exclusions), "exclusions")
		if err != nil {
			return nil, err
		}
		grant.Exclusions = exclusions
	}
	if claims.Parent != "" {
		parent, err := parse(claims.Parent)
		if err != nil {
			return nil, err
		}
		grant.Parent = &ParentRef{parent.claims.Iss, parent.claims.JTI, ParentTokenHash(claims.Parent)}
	}
	return GrantToAuthorizationDetails(grant)
}

func toAny(values []string) []any {
	out := make([]any, len(values))
	for i, value := range values {
		out[i] = value
	}
	return out
}

func rarStrings(value any, name string) ([]string, error) {
	items, ok := value.([]any)
	if !ok || len(items) == 0 {
		return nil, rarFailure(name + " must be a non-empty array of strings")
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(items))
	for _, item := range items {
		entry, ok := text(item)
		if !ok {
			return nil, rarFailure(name + " must contain only non-empty strings")
		}
		if seen[entry] {
			return nil, rarFailure(name + " must not contain duplicates")
		}
		seen[entry] = true
		out = append(out, entry)
	}
	return out, nil
}

func rarText(value any, name string) (string, error) {
	result, ok := text(value)
	if !ok {
		return "", rarFailure(name + " must be a non-empty string")
	}
	return result, nil
}

func exactly(object map[string]any, names ...string) bool {
	if len(object) != len(names) {
		return false
	}
	for _, name := range names {
		if _, present := object[name]; !present {
			return false
		}
	}
	return true
}

// ParseAuthorizationDetails decodes JSON (an object or an array) and parses it.
func ParseAuthorizationDetails(data []byte) (*RARGrant, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, rarFailure("authorization_details is not valid JSON")
	}
	if decoder.Decode(new(any)) != io.EOF {
		return nil, rarFailure("trailing JSON data")
	}
	return FromAuthorizationDetails(value)
}

// FromAuthorizationDetails parses one SwarmAuth object, or picks the one
// SwarmAuth object out of an authorization_details array (objects of other
// types are ignored). Numbers must be json.Number (decode with UseNumber).
// Unknown fields anywhere reject the whole object.
func FromAuthorizationDetails(value any) (*RARGrant, error) {
	switch item := value.(type) {
	case []any:
		var ours []map[string]any
		for _, entry := range item {
			object, ok := entry.(map[string]any)
			if !ok {
				return nil, rarFailure("every authorization_details entry must be an object with a string type")
			}
			kind, ok := object["type"].(string)
			if !ok {
				return nil, rarFailure("every authorization_details entry must be an object with a string type")
			}
			if kind == RARType {
				ours = append(ours, object)
			}
		}
		if len(ours) != 1 {
			return nil, rarFailure("expected exactly one authorization_details object of type " + RARType + ", found " + strconv.Itoa(len(ours)))
		}
		return parseRAR(ours[0])
	case map[string]any:
		return parseRAR(item)
	}
	return nil, rarFailure("authorization_details must be an object or an array of objects")
}

func parseRAR(value map[string]any) (*RARGrant, error) {
	if value["type"] != RARType {
		return nil, rarFailure("authorization_details type must be " + RARType)
	}
	if !fields(value, "type,locations,actions,limits,params,delegation,parent,approval,purpose,accountable_owner,exclusions") {
		var unknown []string
		for key := range value {
			if !fields(map[string]any{key: nil}, "type,locations,actions,limits,params,delegation,parent,approval,purpose,accountable_owner,exclusions") {
				unknown = append(unknown, key)
			}
		}
		sort.Strings(unknown)
		return nil, rarFailure("unknown authorization_details fields: " + strings.Join(unknown, ", "))
	}
	grant := &RARGrant{}
	var err error
	if raw, present := value["locations"]; present {
		if grant.Locations, err = rarStrings(raw, "locations"); err != nil {
			return nil, err
		}
	}
	raw, present := value["actions"]
	if !present {
		return nil, rarFailure("authorization_details requires actions")
	}
	if grant.Actions, err = rarStrings(raw, "actions"); err != nil {
		return nil, err
	}
	grant.Constraints.AllowedParams = map[string]any{}
	if raw, present := value["limits"]; present {
		limits, ok := raw.(map[string]any)
		if !ok || len(limits) == 0 {
			return nil, rarFailure("limits must be a non-empty object when present")
		}
		if !fields(limits, "max_calls,max_amount,rate_limit_per_min") {
			return nil, rarFailure("unknown limits fields")
		}
		for name, target := range map[string]**int64{"max_calls": &grant.Constraints.MaxCalls, "rate_limit_per_min": &grant.Constraints.RateLimitPerMin} {
			if raw, present := limits[name]; present {
				number, ok := integer(raw)
				if !ok || number < 1 {
					return nil, rarFailure("limits." + name + " must be an integer >= 1")
				}
				*target = &number
			}
		}
		if raw, present := limits["max_amount"]; present {
			amount, ok := raw.(map[string]any)
			if !ok || !exactly(amount, "currency", "amount") {
				return nil, rarFailure("limits.max_amount must have exactly currency and amount")
			}
			if amount["currency"] != AmountCurrency {
				return nil, rarFailure("limits.max_amount.currency must be " + AmountCurrency)
			}
			if grant.Constraints.MaxAmountUSD, err = ParseAmount(amount["amount"]); err != nil {
				return nil, err
			}
		}
	}
	if raw, present := value["params"]; present {
		params, ok := raw.(map[string]any)
		if !ok || len(params) == 0 || !validJSON(params) {
			return nil, rarFailure("params must be a non-empty object of JSON values when present")
		}
		grant.Constraints.AllowedParams = params
	}
	if raw, present := value["delegation"]; present {
		delegation, ok := raw.(map[string]any)
		if !ok || !exactly(delegation, "may_delegate_to") {
			return nil, rarFailure("delegation must have exactly may_delegate_to")
		}
		if grant.Delegate, err = rarText(delegation["may_delegate_to"], "delegation.may_delegate_to"); err != nil {
			return nil, err
		}
	}
	if raw, present := value["parent"]; present {
		parent, ok := raw.(map[string]any)
		if !ok || !exactly(parent, "iss", "jti", "token_hash") {
			return nil, rarFailure("parent must have exactly iss, jti and token_hash")
		}
		hash, ok := parent["token_hash"].(string)
		if !ok || !hexSHA256.MatchString(hash) {
			return nil, rarFailure("parent.token_hash must be 64 lowercase hex characters")
		}
		ref := &ParentRef{TokenHash: hash}
		if ref.Iss, err = rarText(parent["iss"], "parent.iss"); err != nil {
			return nil, err
		}
		if ref.JTI, err = rarText(parent["jti"], "parent.jti"); err != nil {
			return nil, err
		}
		grant.Parent = ref
	}
	if grant.Delegate != "" && grant.Parent != nil {
		return nil, rarFailure("a delegated child cannot itself carry delegation")
	}
	if raw, present := value["approval"]; present {
		approval, ok := raw.(map[string]any)
		if _, hasRequired := approval["required"]; !ok || !hasRequired || !fields(approval, "required,call_hash") {
			return nil, rarFailure("approval must have required and optionally call_hash")
		}
		if approval["required"] != true {
			return nil, rarFailure("approval.required must be true when approval is present")
		}
		grant.ApprovalRequired = true
		if raw, present := approval["call_hash"]; present {
			hash, ok := raw.(string)
			if !ok || !hexSHA256.MatchString(hash) {
				return nil, rarFailure("approval.call_hash must be 64 lowercase hex characters")
			}
			grant.ApprovalCallHash = hash
		}
	}
	if raw, present := value["purpose"]; present {
		if grant.Purpose, err = rarText(raw, "purpose"); err != nil {
			return nil, err
		}
	}
	if raw, present := value["accountable_owner"]; present {
		if grant.AccountableOwner, err = rarText(raw, "accountable_owner"); err != nil {
			return nil, err
		}
	}
	if raw, present := value["exclusions"]; present {
		if grant.Exclusions, err = rarStrings(raw, "exclusions"); err != nil {
			return nil, err
		}
	}
	return grant, nil
}

// ValidateCeiling rejects grants that cannot be a standing ceiling: a
// parent pointer and an approval call hash describe one token or one call.
func ValidateCeiling(ceiling *RARGrant) error {
	if ceiling == nil || len(ceiling.Actions) == 0 {
		return rarFailure("ceiling must be a parsed grant with actions")
	}
	if ceiling.Parent != nil || ceiling.ApprovalCallHash != "" {
		return rarFailure("a ceiling cannot carry parent or approval.call_hash")
	}
	return nil
}

// amountWider compares as IEEE-754 doubles, like the other SDKs.
func amountWider(child, parent *big.Rat) bool {
	if parent == nil {
		return false
	}
	if child == nil {
		return true
	}
	x, _ := child.Float64()
	y, _ := parent.Float64()
	return x > y
}

// CheckCeiling returns POLICY_VIOLATION unless the token fits inside the
// ceiling: the attenuation rules of SPEC.md §12 applied to the issuer's
// registered ceiling instead of a parent token (§14.6).
func CheckCeiling(claims *Claims, ceiling *RARGrant) error {
	deny := func(message string) error { return failure("POLICY_VIOLATION", message+" for '"+claims.Iss+"'") }
	if len(ceiling.Locations) > 0 && !Covered(claims.Sub, ceiling.Locations) {
		return deny("Audience '" + claims.Sub + "' is outside the ceiling registered")
	}
	for _, capability := range claims.Capabilities {
		if !Covered(capability, ceiling.Actions) {
			return deny("Capability '" + capability + "' is outside the ceiling registered")
		}
		for _, excluded := range ceiling.Exclusions {
			if Covered(capability, []string{excluded}) || Covered(excluded, []string{capability}) {
				return deny("Capability '" + capability + "' is excluded by the ceiling registered")
			}
		}
	}
	if wider(claims.Constraints.MaxCalls, ceiling.Constraints.MaxCalls) {
		return deny("max_calls is outside the ceiling registered")
	}
	if amountWider(claims.Constraints.MaxAmountUSD, ceiling.Constraints.MaxAmountUSD) {
		return deny("max_amount_usd is outside the ceiling registered")
	}
	if wider(claims.Constraints.RateLimitPerMin, ceiling.Constraints.RateLimitPerMin) {
		return deny("rate_limit_per_min is outside the ceiling registered")
	}
	for key, expected := range ceiling.Constraints.AllowedParams {
		actual, present := claims.Constraints.AllowedParams[key]
		if !present || !equalJSON(expected, actual) {
			return deny("Token does not pin '" + key + "' as the ceiling requires")
		}
	}
	if claims.Delegate != "" && claims.Delegate != ceiling.Delegate {
		return deny("Delegation to '" + claims.Delegate + "' is outside the ceiling registered")
	}
	return nil
}

// SetCeiling registers the most an issuer may ever authorize. With one set,
// Verify rejects any token for that issuer (root or holder) that does not
// fit inside it, with POLICY_VIOLATION. A nil ceiling removes it. Register
// and key rotation leave the ceiling in place; RevokeIssuer drops it.
func (r *Registry) SetCeiling(issuer string, ceiling *RARGrant) error {
	if ceiling != nil {
		if err := ValidateCeiling(ceiling); err != nil {
			return err
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if ceiling == nil {
		delete(r.ceilings, issuer)
		return nil
	}
	if r.ceilings == nil {
		r.ceilings = map[string]*RARGrant{}
	}
	r.ceilings[issuer] = ceiling
	return nil
}

// Ceiling returns the ceiling registered for an issuer, or nil.
func (r *Registry) Ceiling(issuer string) *RARGrant {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.ceilings[issuer]
}
