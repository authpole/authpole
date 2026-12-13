package models

import (
	"fmt"
	"regexp"
	"time"
)

// Built-in token lifetimes, used for any app that has no TokenProfile attached.
//
// The access token is short on purpose: it is a bearer credential that cannot be
// revoked before it expires, so its lifetime IS its revocation window. Long
// sessions are meant to be carried by the refresh token, which is stored
// server-side, rotated on every use, and therefore revocable.
const (
	DefaultAccessTokenTTL  = 15 * time.Minute
	DefaultIDTokenTTL      = 15 * time.Minute
	DefaultRefreshTokenTTL = 14 * 24 * time.Hour
)

// Bounds an administrator may configure on a TokenProfile. They exist to stop a
// typo (seconds entered as minutes, an extra zero) from silently minting
// day-long bearer tokens or an effectively immortal session.
const (
	MinTokenTTL             = 1 * time.Minute
	MaxAccessTokenTTL       = 24 * time.Hour
	MaxIDTokenTTL           = 24 * time.Hour
	MinRefreshTokenTTL      = 5 * time.Minute
	MaxRefreshTokenTTL      = 365 * 24 * time.Hour
	MaxRefreshLifetime      = 365 * 24 * time.Hour
	DefaultTokenProfileName = "Built-in default"
)

// tokenProfileIDPattern keeps profile IDs safe to embed in a storage key. The
// first character must be alphanumeric so that underscore-prefixed names (such
// as BuiltinTokenProfileID) stay reserved.
var tokenProfileIDPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)

// BuiltinTokenProfileID is the read-only pseudo-ID under which the admin API
// exposes DefaultTokenProfile. It cannot be stored or attached to an app.
const BuiltinTokenProfileID = "_builtin"

// TokenProfile is a named, reusable bundle of token-lifetime and refresh-token
// settings. An administrator defines profiles per organization and attaches one
// to each Application via Application.TokenProfileID.
//
// Lifetimes are stored as whole seconds so the JSON is unambiguous to non-Go
// clients (a time.Duration would serialize as nanoseconds).
type TokenProfile struct {
	ID             string `json:"id"`
	OrganizationID string `json:"organization_id"`
	Name           string `json:"name"`
	Description    string `json:"description,omitempty"`

	// AccessTokenTTLSeconds is how long an issued access token is valid.
	AccessTokenTTLSeconds int `json:"access_token_ttl_seconds"`
	// IDTokenTTLSeconds is how long an issued ID token is valid.
	IDTokenTTLSeconds int `json:"id_token_ttl_seconds"`

	// RefreshTokenEnabled controls whether the token endpoint issues refresh
	// tokens to apps on this profile. Turning it off also stops already-issued
	// refresh tokens from being redeemed.
	RefreshTokenEnabled bool `json:"refresh_token_enabled"`
	// RefreshTokenTTLSeconds is the idle (sliding) lifetime of a refresh token:
	// each rotation issues a new token valid for this long. A client that does
	// not refresh within the window has to log in again.
	RefreshTokenTTLSeconds int `json:"refresh_token_ttl_seconds,omitempty"`
	// RefreshTokenMaxLifetimeSeconds caps the whole session, measured from the
	// original interactive login, regardless of how often it is refreshed. Zero
	// means no absolute cap (the session can slide indefinitely).
	RefreshTokenMaxLifetimeSeconds int `json:"refresh_token_max_lifetime_seconds,omitempty"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	Version   string    `json:"version"` // CAS version
}

// DefaultTokenProfile returns the settings applied to an app with no profile
// attached. It matches the lifetimes the server shipped with before profiles
// existed, so introducing profiles changes nothing for existing apps.
func DefaultTokenProfile() *TokenProfile {
	return &TokenProfile{
		ID:                     BuiltinTokenProfileID,
		Name:                   DefaultTokenProfileName,
		AccessTokenTTLSeconds:  int(DefaultAccessTokenTTL.Seconds()),
		IDTokenTTLSeconds:      int(DefaultIDTokenTTL.Seconds()),
		RefreshTokenEnabled:    true,
		RefreshTokenTTLSeconds: int(DefaultRefreshTokenTTL.Seconds()),
	}
}

// AccessTokenTTL returns the access-token lifetime.
func (p *TokenProfile) AccessTokenTTL() time.Duration {
	return time.Duration(p.AccessTokenTTLSeconds) * time.Second
}

// IDTokenTTL returns the ID-token lifetime.
func (p *TokenProfile) IDTokenTTL() time.Duration {
	return time.Duration(p.IDTokenTTLSeconds) * time.Second
}

// RefreshTokenTTL returns the idle (sliding) refresh-token lifetime.
func (p *TokenProfile) RefreshTokenTTL() time.Duration {
	return time.Duration(p.RefreshTokenTTLSeconds) * time.Second
}

// RefreshTokenMaxLifetime returns the absolute session cap, or zero for none.
func (p *TokenProfile) RefreshTokenMaxLifetime() time.Duration {
	return time.Duration(p.RefreshTokenMaxLifetimeSeconds) * time.Second
}

// Normalize fills unset lifetimes with the built-in defaults, so a profile that
// only overrides one setting does not have to restate the rest.
func (p *TokenProfile) Normalize() {
	def := DefaultTokenProfile()
	if p.AccessTokenTTLSeconds == 0 {
		p.AccessTokenTTLSeconds = def.AccessTokenTTLSeconds
	}
	if p.IDTokenTTLSeconds == 0 {
		p.IDTokenTTLSeconds = def.IDTokenTTLSeconds
	}
	if p.RefreshTokenEnabled && p.RefreshTokenTTLSeconds == 0 {
		p.RefreshTokenTTLSeconds = def.RefreshTokenTTLSeconds
	}
}

// Validate checks the profile against the configurable bounds. Call Normalize
// first if unset fields should fall back to defaults rather than fail.
func (p *TokenProfile) Validate() error {
	if !tokenProfileIDPattern.MatchString(p.ID) {
		return fmt.Errorf("token profile id %q must be 1-64 characters of letters, digits, '_' or '-', starting with a letter or digit", p.ID)
	}
	if err := checkTTL("access_token_ttl_seconds", p.AccessTokenTTL(), MinTokenTTL, MaxAccessTokenTTL); err != nil {
		return err
	}
	if err := checkTTL("id_token_ttl_seconds", p.IDTokenTTL(), MinTokenTTL, MaxIDTokenTTL); err != nil {
		return err
	}
	if !p.RefreshTokenEnabled {
		return nil
	}
	if err := checkTTL("refresh_token_ttl_seconds", p.RefreshTokenTTL(), MinRefreshTokenTTL, MaxRefreshTokenTTL); err != nil {
		return err
	}
	if p.RefreshTokenMaxLifetimeSeconds < 0 {
		return fmt.Errorf("refresh_token_max_lifetime_seconds must not be negative")
	}
	if max := p.RefreshTokenMaxLifetime(); max > 0 {
		if max < p.RefreshTokenTTL() {
			return fmt.Errorf("refresh_token_max_lifetime_seconds (%s) must be at least refresh_token_ttl_seconds (%s), or 0 for no cap", max, p.RefreshTokenTTL())
		}
		if max > MaxRefreshLifetime {
			return fmt.Errorf("refresh_token_max_lifetime_seconds must be at most %s", MaxRefreshLifetime)
		}
	}
	return nil
}

func checkTTL(field string, got, min, max time.Duration) error {
	if got < min || got > max {
		return fmt.Errorf("%s must be between %d and %d seconds (%s - %s), got %d", field, int(min.Seconds()), int(max.Seconds()), min, max, int(got.Seconds()))
	}
	return nil
}
