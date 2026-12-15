package models

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// AccessPolicyMatchAll requires both any configured identity allow-list
// (AllowedUsers, AllowedTeams, or AllowedGroups) and all RequiredClaims to
// succeed.
const AccessPolicyMatchAll = "all"

// AccessPolicyMatchAny permits access when either any configured identity
// allow-list matches or RequiredClaims succeeds.
const AccessPolicyMatchAny = "any"

var (
	// ErrInvalidScope indicates that a client requested a scope outside the
	// application's configured Scopes allow-list.
	ErrInvalidScope = errors.New("requested scope is not authorized for this application")

	// ErrAccessDenied indicates that an authenticated user does not satisfy
	// the application's AccessPolicy.
	ErrAccessDenied = errors.New("user is not authorized to access this application")
)

// AccessPolicy restricts which authenticated users may obtain tokens for an
// Application.
//
// When nil or disabled, any user who authenticates through one of the app's
// AllowedIDPs is permitted. When active:
//   - Identity allow-lists (AllowedUsers, AllowedTeams, AllowedGroups) match if
//     the user appears in at least one configured list (OR across lists).
//   - RequiredClaims matches if every configured claim key contains at least
//     one of its allowed values (AND across keys, OR within a key's values).
//   - MatchMode controls how the identity allow-lists combine with
//     RequiredClaims: "" or "all" (default) requires both when both are set;
//     "any" allows access when either matches.
//   - If Enabled is explicitly true and all rule lists are empty, access is
//     denied to everyone (fail-closed lockdown).
type AccessPolicy struct {
	// Enabled controls whether the policy is enforced. When nil, the policy is
	// automatically active if any rule is configured (preventing silent fail-open
	// when a caller omits "enabled": true). Setting Enabled to false explicitly
	// disables enforcement while preserving configured rules.
	Enabled *bool `json:"enabled,omitempty"`

	// AllowedUsers matches against verified email (case-insensitive) or
	// namespaced subject (e.g. "google_12345").
	AllowedUsers []string `json:"allowed_users,omitempty"`

	// AllowedTeams matches against Auth Pole organization team IDs (via active
	// AdminUser memberships) or upstream mapped "teams" claims.
	AllowedTeams []string `json:"allowed_teams,omitempty"`

	// AllowedGroups matches against upstream mapped "groups" claims.
	AllowedGroups []string `json:"allowed_groups,omitempty"`

	// RequiredClaims maps a claim name (from ClaimMapping.Custom or standard
	// normalized claims like "roles", "groups", "teams", "email", "original_idp")
	// to a list of accepted values.
	RequiredClaims map[string][]string `json:"required_claims,omitempty"`

	// MatchMode is "" / "all" (default) or "any".
	MatchMode string `json:"match_mode,omitempty"`
}

// Normalize trims whitespace, removes empty items, and deduplicates policy
// lists in place.
func (p *AccessPolicy) Normalize() {
	if p == nil {
		return
	}
	p.AllowedUsers = cleanStringList(p.AllowedUsers)
	p.AllowedTeams = cleanStringList(p.AllowedTeams)
	p.AllowedGroups = cleanStringList(p.AllowedGroups)
	p.MatchMode = strings.ToLower(strings.TrimSpace(p.MatchMode))

	if len(p.RequiredClaims) > 0 {
		cleaned := make(map[string][]string, len(p.RequiredClaims))
		for rawKey, rawVals := range p.RequiredClaims {
			key := strings.TrimSpace(rawKey)
			vals := cleanStringList(rawVals)
			if key == "" && len(vals) == 0 {
				continue
			}
			cleaned[key] = vals
		}
		if len(cleaned) == 0 {
			p.RequiredClaims = nil
		} else {
			p.RequiredClaims = cleaned
		}
	}
}

// Validate checks that the policy configuration is well-formed.
func (p *AccessPolicy) Validate() error {
	if p == nil {
		return nil
	}
	mode := strings.ToLower(strings.TrimSpace(p.MatchMode))
	if mode != "" && mode != AccessPolicyMatchAll && mode != AccessPolicyMatchAny {
		return fmt.Errorf("access_policy.match_mode must be %q or %q, got %q", AccessPolicyMatchAll, AccessPolicyMatchAny, p.MatchMode)
	}
	for k, vals := range p.RequiredClaims {
		if strings.TrimSpace(k) == "" {
			return fmt.Errorf("access_policy.required_claims keys must not be empty")
		}
		if len(cleanStringList(vals)) == 0 {
			return fmt.Errorf("access_policy.required_claims[%q] must contain at least one allowed value", k)
		}
	}
	return nil
}

// HasRules reports whether any user, team, group, or claim rule is configured.
func (p *AccessPolicy) HasRules() bool {
	if p == nil {
		return false
	}
	return len(p.AllowedUsers) > 0 ||
		len(p.AllowedTeams) > 0 ||
		len(p.AllowedGroups) > 0 ||
		len(p.RequiredClaims) > 0
}

// IsActive reports whether the policy should be enforced.
func (p *AccessPolicy) IsActive() bool {
	if p == nil {
		return false
	}
	if p.Enabled != nil {
		return *p.Enabled
	}
	return p.HasRules()
}

// Evaluate checks whether a user with the given normalized claims and active
// organization team memberships is permitted to access the application.
func (p *AccessPolicy) Evaluate(claims *AuthClaims, orgTeamIDs []string) error {
	if !p.IsActive() {
		return nil
	}
	if claims == nil {
		return fmt.Errorf("%w: missing user claims", ErrAccessDenied)
	}
	if !p.HasRules() {
		return fmt.Errorf("%w: access policy is enabled with no allow-list rules", ErrAccessDenied)
	}

	hasIdentityRules := len(p.AllowedUsers) > 0 || len(p.AllowedTeams) > 0 || len(p.AllowedGroups) > 0
	hasClaimRules := len(p.RequiredClaims) > 0

	identityMatched := false
	if hasIdentityRules {
		identityMatched = matchesUser(p.AllowedUsers, claims) ||
			matchesAny(p.AllowedTeams, claims.Teams) ||
			matchesAny(p.AllowedTeams, orgTeamIDs) ||
			matchesAny(p.AllowedGroups, claims.Groups)
	}

	claimsMatched := false
	if hasClaimRules {
		claimsMatched = matchesRequiredClaims(p.RequiredClaims, claims)
	}

	mode := strings.ToLower(strings.TrimSpace(p.MatchMode))
	if mode == AccessPolicyMatchAny {
		if (hasIdentityRules && identityMatched) || (hasClaimRules && claimsMatched) {
			return nil
		}
		return ErrAccessDenied
	}

	if (!hasIdentityRules || identityMatched) && (!hasClaimRules || claimsMatched) {
		return nil
	}
	return ErrAccessDenied
}

func matchesUser(allowed []string, claims *AuthClaims) bool {
	for _, entry := range allowed {
		if entry == "" {
			continue
		}
		if claims.Subject != "" && claims.Subject == entry {
			return true
		}
		if claims.Email != "" && strings.EqualFold(claims.Email, entry) {
			return true
		}
	}
	return false
}

func matchesAny(allowed, actual []string) bool {
	if len(allowed) == 0 || len(actual) == 0 {
		return false
	}
	for _, want := range allowed {
		for _, got := range actual {
			if want != "" && got == want {
				return true
			}
		}
	}
	return false
}

func matchesRequiredClaims(required map[string][]string, claims *AuthClaims) bool {
	keys := make([]string, 0, len(required))
	for k := range required {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		allowed := required[k]
		if len(allowed) == 0 {
			return false
		}
		actual := extractClaimValues(claims, k)
		if !matchesAny(allowed, actual) {
			return false
		}
	}
	return true
}

func extractClaimValues(claims *AuthClaims, key string) []string {
	if claims == nil || key == "" {
		return nil
	}
	if claims.CustomClaims != nil {
		if raw, ok := claims.CustomClaims[key]; ok {
			if vals := anyToStrings(raw); len(vals) > 0 {
				return vals
			}
		}
	}
	switch key {
	case "sub":
		return nonEmptySingle(claims.Subject)
	case "upstream_subject":
		return nonEmptySingle(claims.UpstreamSubject)
	case "email":
		return nonEmptySingle(claims.Email)
	case "name":
		return nonEmptySingle(claims.Name)
	case "preferred_username":
		return nonEmptySingle(claims.PreferredUser)
	case "original_idp":
		return nonEmptySingle(claims.OriginalIDP)
	case "organization_id":
		return nonEmptySingle(claims.OrganizationID)
	case "roles":
		return claims.Roles
	case "groups":
		return claims.Groups
	case "teams":
		return claims.Teams
	default:
		return nil
	}
}

func nonEmptySingle(v string) []string {
	if v == "" {
		return nil
	}
	return []string{v}
}

func anyToStrings(raw any) []string {
	if raw == nil {
		return nil
	}
	switch v := raw.(type) {
	case string:
		if v == "" {
			return nil
		}
		return []string{v}
	case bool:
		return []string{strconv.FormatBool(v)}
	case int:
		return []string{strconv.Itoa(v)}
	case int64:
		return []string{strconv.FormatInt(v, 10)}
	case float64:
		if v == float64(int64(v)) {
			return []string{strconv.FormatInt(int64(v), 10)}
		}
		return []string{strconv.FormatFloat(v, 'f', -1, 64)}
	case json.Number:
		return []string{v.String()}
	case []string:
		return cleanStringList(v)
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			out = append(out, anyToStrings(item)...)
		}
		return out
	default:
		s := strings.TrimSpace(fmt.Sprintf("%v", v))
		if s == "" {
			return nil
		}
		return []string{s}
	}
}

// cleanStringList trims whitespace, drops empty entries, and deduplicates
// strings while preserving their original order.
func cleanStringList(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(items))
	out := make([]string, 0, len(items))
	for _, raw := range items {
		s := strings.TrimSpace(raw)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
