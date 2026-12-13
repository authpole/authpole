package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/authpole/authpole/pkg/models"
	"github.com/authpole/authpole/pkg/storage"
)

// tokenProfilesPath is the admin collection for token-lifetime profiles.
const tokenProfilesPath = "/api/v1/token-profiles"

// adminOrgID resolves the target organization of an admin request, using the
// same precedence as the other admin handlers.
func adminOrgID(r *http.Request) string {
	for _, v := range []string{
		r.Header.Get("X-Organization-ID"),
		r.Header.Get("X-Tenant-ID"),
		r.URL.Query().Get("organization"),
		r.URL.Query().Get("tenant"),
	} {
		if v != "" {
			return v
		}
	}
	return "default"
}

// HandleTokenProfiles manages per-organization token profiles:
//
//	GET    /api/v1/token-profiles            list the organization's profiles
//	GET    /api/v1/token-profiles/_builtin   the built-in defaults (read-only)
//	GET    /api/v1/token-profiles/{id}       one profile
//	POST   /api/v1/token-profiles            create or update (CAS via X-Expected-Version)
//	PUT    /api/v1/token-profiles/{id}       create or update
//	DELETE /api/v1/token-profiles/{id}       delete; refused while any app uses it
func (h *AdminHandler) HandleTokenProfiles(w http.ResponseWriter, r *http.Request) {
	if h.EnableCORS(w, r) {
		return
	}
	if err := h.AuthenticateAdmin(r); err != nil {
		h.renderError(w, err, http.StatusUnauthorized)
		return
	}

	orgID := adminOrgID(r)
	profileID := strings.Trim(strings.TrimPrefix(r.URL.Path, tokenProfilesPath), "/")

	switch r.Method {
	case http.MethodGet:
		if profileID == models.BuiltinTokenProfileID {
			h.renderJSON(w, models.DefaultTokenProfile(), "")
			return
		}
		if profileID == "" {
			profiles, err := h.listTokenProfiles(r, orgID)
			if err != nil {
				h.renderError(w, err, http.StatusInternalServerError)
				return
			}
			h.renderJSON(w, profiles, "")
			return
		}
		rec, err := h.storage.Get(r.Context(), storage.TokenProfileKey(orgID, profileID))
		if err != nil {
			h.renderError(w, err, http.StatusNotFound)
			return
		}
		var p models.TokenProfile
		if err := json.Unmarshal(rec.Data, &p); err != nil {
			h.renderError(w, err, http.StatusInternalServerError)
			return
		}
		p.Version = rec.Version
		h.renderJSON(w, p, rec.Version)

	case http.MethodPost, http.MethodPut:
		var p models.TokenProfile
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			h.renderError(w, err, http.StatusBadRequest)
			return
		}
		if p.ID == "" {
			p.ID = profileID
		} else if profileID != "" && p.ID != profileID {
			h.renderError(w, fmt.Errorf("token profile id %q in body does not match path %q", p.ID, profileID), http.StatusBadRequest)
			return
		}
		if p.OrganizationID == "" {
			p.OrganizationID = orgID
		} else if p.OrganizationID != orgID {
			h.renderError(w, fmt.Errorf("token profile organization_id %q does not match target organization %q", p.OrganizationID, orgID), http.StatusBadRequest)
			return
		}
		if strings.TrimSpace(p.Name) == "" {
			p.Name = p.ID
		}

		p.Normalize()
		if err := p.Validate(); err != nil {
			h.renderError(w, err, http.StatusBadRequest)
			return
		}

		expectedVersion := r.Header.Get("X-Expected-Version")
		if expectedVersion == "" {
			expectedVersion = p.Version
		}
		if expectedVersion == "" {
			// A request without a version is a create. Make it create-only so a
			// second admin picking the same ID cannot silently overwrite the
			// policy that is already governing other apps.
			expectedVersion = storage.MatchAnyVersion
		}

		now := time.Now()
		p.UpdatedAt = now
		if p.CreatedAt.IsZero() {
			p.CreatedAt = now
		}
		p.Version = ""

		data, _ := json.Marshal(p)
		newVer, err := h.storage.Put(r.Context(), storage.TokenProfileKey(orgID, p.ID), data, expectedVersion)
		if err != nil {
			if expectedVersion == storage.MatchAnyVersion && errors.Is(err, storage.ErrVersionMismatch) {
				h.renderError(w, fmt.Errorf("token profile %q already exists", p.ID), http.StatusBadRequest)
				return
			}
			h.renderError(w, err, http.StatusConflict)
			return
		}

		p.Version = newVer
		h.cache.InvalidateTokenProfile(orgID, p.ID)
		h.renderJSON(w, p, newVer)

	case http.MethodDelete:
		if profileID == "" || profileID == models.BuiltinTokenProfileID {
			h.renderError(w, fmt.Errorf("a token profile id is required"), http.StatusBadRequest)
			return
		}

		// Refuse to delete a profile that is still attached. Token issuance fails
		// closed on a dangling reference, so deleting an in-use profile would
		// lock every user of those apps out at their next login or refresh.
		users, err := h.appsUsingTokenProfile(r, orgID, profileID)
		if err != nil {
			h.renderError(w, err, http.StatusInternalServerError)
			return
		}
		if len(users) > 0 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnprocessableEntity)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"error":   "token_profile_in_use",
				"message": fmt.Sprintf("token profile %q is attached to %d application(s): %s; detach it first", profileID, len(users), strings.Join(users, ", ")),
				"apps":    users,
			})
			return
		}

		if err := h.storage.Delete(r.Context(), storage.TokenProfileKey(orgID, profileID), r.Header.Get("X-Expected-Version")); err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, storage.ErrNotFound) {
				status = http.StatusNotFound
			}
			h.renderError(w, err, status)
			return
		}
		h.cache.InvalidateTokenProfile(orgID, profileID)
		h.renderJSON(w, map[string]string{"deleted": profileID}, "")

	default:
		h.renderError(w, fmt.Errorf("method not allowed"), http.StatusMethodNotAllowed)
	}
}

func (h *AdminHandler) listTokenProfiles(r *http.Request, orgID string) ([]*models.TokenProfile, error) {
	list, err := h.storage.List(r.Context(), storage.TokenProfilePrefix(orgID))
	if err != nil {
		return nil, err
	}
	profiles := make([]*models.TokenProfile, 0, len(list))
	for _, rec := range list {
		var p models.TokenProfile
		if err := json.Unmarshal(rec.Data, &p); err != nil {
			continue
		}
		p.Version = rec.Version
		profiles = append(profiles, &p)
	}
	sort.Slice(profiles, func(i, j int) bool { return profiles[i].ID < profiles[j].ID })
	return profiles, nil
}

// appsUsingTokenProfile lists the IDs of apps in orgID attached to profileID.
func (h *AdminHandler) appsUsingTokenProfile(r *http.Request, orgID, profileID string) ([]string, error) {
	list, err := h.storage.List(r.Context(), fmt.Sprintf("organizations/%s/apps/", orgID))
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, rec := range list {
		var a models.Application
		if err := json.Unmarshal(rec.Data, &a); err != nil {
			continue
		}
		if a.TokenProfileID == profileID {
			ids = append(ids, a.ID)
		}
	}
	sort.Strings(ids)
	return ids, nil
}

// checkTokenProfileExists verifies an app's profile reference before it is
// saved. Token issuance fails closed on a dangling reference, so catching a typo
// here is the difference between a 400 for the admin and a lockout for users.
func (h *AdminHandler) checkTokenProfileExists(r *http.Request, orgID, profileID string) error {
	if profileID == "" {
		return nil
	}
	if profileID == models.BuiltinTokenProfileID {
		return fmt.Errorf("%q is the built-in default; leave token_profile_id empty to use it", profileID)
	}
	if _, err := h.storage.Get(r.Context(), storage.TokenProfileKey(orgID, profileID)); err != nil {
		return fmt.Errorf("token profile %q does not exist in organization %q", profileID, orgID)
	}
	return nil
}
