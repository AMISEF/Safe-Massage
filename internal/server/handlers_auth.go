// Project: Safe Massage
// Author:  AMISEF
// Company: AMISEF STUDIO
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO

package server

import (
	"crypto/subtle"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/AMISEF/safe-massage/internal/authproto"
	"github.com/AMISEF/safe-massage/internal/buildinfo"
	"github.com/AMISEF/safe-massage/internal/server/store"
)

const smallBody = 16 << 10

// userView is the public profile of an account.
type userView struct {
	ID          string `json:"id"`
	Username    string `json:"username"`
	DisplayName string `json:"displayName"`
}

// selfView is what an account sees about itself.
type selfView struct {
	userView
	SharePresence bool  `json:"sharePresence"`
	CreatedAt     int64 `json:"createdAt"`
}

func publicView(u *store.User) userView {
	return userView{ID: u.ID, Username: u.Username, DisplayName: u.DisplayName}
}

func ownView(u *store.User) selfView {
	return selfView{userView: publicView(u), SharePresence: u.SharePresence, CreatedAt: u.CreatedAt}
}

// GET /api/v1/config — what the web app needs to know before signing in.
func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) error {
	writeJSON(w, http.StatusOK, map[string]any{
		"version":          buildinfo.Version,
		"registration":     s.cfg.Registration,
		"maxEnvelopeBytes": s.cfg.MaxEnvelopeBytes,
		"maxBlobBytes":     s.cfg.MaxBlobBytes,
		"envelopeTtlHours": int(s.cfg.EnvelopeTTL / time.Hour),
		"blobTtlHours":     int(s.cfg.BlobTTL / time.Hour),
	})
	return nil
}

// ── validation ───────────────────────────────────────────────────────────────

var usernamePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{2,31}$`)

// reservedUsernames cannot be registered: they would lend an account
// borrowed authority ("admin", "support") or collide with routes.
var reservedUsernames = map[string]bool{
	"admin": true, "administrator": true, "root": true, "system": true,
	"support": true, "help": true, "security": true, "official": true,
	"safemassage": true, "safe_massage": true, "amisef": true, "moderator": true,
	"staff": true, "team": true, "info": true, "null": true, "undefined": true,
	"everyone": true, "here": true, "channel": true, "service": true,
}

func normalizeUsername(raw string) (string, *apiError) {
	name := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(raw), "@"))
	if !usernamePattern.MatchString(name) {
		return "", errStatus(http.StatusBadRequest, "bad_username",
			"usernames are 3–32 characters: a–z, 0–9 and _, starting with a letter")
	}
	if reservedUsernames[name] {
		return "", errStatus(http.StatusBadRequest, "bad_username", "that username is reserved")
	}
	return name, nil
}

func normalizeDisplayName(raw string) (string, *apiError) {
	name := strings.Join(strings.Fields(raw), " ") // trims and collapses whitespace
	if !utf8.ValidString(name) || name == "" || utf8.RuneCountInString(name) > 64 {
		return "", errStatus(http.StatusBadRequest, "bad_display_name", "names are 1–64 characters")
	}
	for _, r := range name {
		// Control and invisible format characters (bidi overrides among
		// them) let a name impersonate another or break the layout.
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) && !joiner(r) {
			return "", errStatus(http.StatusBadRequest, "bad_display_name", "names cannot contain control characters")
		}
	}
	return name, nil
}

// joiner reports the two format characters that are legitimate inside a
// name: ZERO WIDTH NON-JOINER (required by Persian orthography) and ZERO
// WIDTH JOINER (emoji sequences).
func joiner(r rune) bool { return r == 0x200C || r == 0x200D }

// ── endpoints ────────────────────────────────────────────────────────────────

// GET /api/v1/usernames/{name} — is this username free? (pre-registration)
func (s *Server) handleUsernameAvailable(w http.ResponseWriter, r *http.Request) error {
	if !s.limAuth.allow(s.clientIP(r)) {
		return errRateLimited
	}
	name, bad := normalizeUsername(r.PathValue("name"))
	if bad != nil {
		return bad
	}
	_, err := s.store.UserByUsername(name)
	writeJSON(w, http.StatusOK, map[string]any{"username": name, "available": errors.Is(err, store.ErrNotFound)})
	return nil
}

// POST /api/v1/auth/challenge { peerId } → { challenge, expiresAt }
//
// The response is the same whether or not the account exists, so this
// endpoint cannot be used to test which peer IDs are registered.
func (s *Server) handleChallenge(w http.ResponseWriter, r *http.Request) error {
	deadlines(w, 15*time.Second, 15*time.Second)
	if !s.limAuth.allow(s.clientIP(r)) {
		return errRateLimited
	}
	var req struct {
		PeerID string `json:"peerId"`
	}
	if err := readJSON(w, r, smallBody, &req); err != nil {
		return err
	}
	if !authproto.ValidPeerID(req.PeerID) {
		return badRequest("peerId is not a valid peer ID")
	}
	challenge, expires, err := s.signer.newChallenge(req.PeerID)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"challenge": challenge, "expiresAt": expires.Unix()})
	return nil
}

// proof is the signed part shared by login and registration.
type proof struct {
	PeerID       string `json:"peerId"`
	Origin       string `json:"origin"`
	IdentityPub  []byte `json:"identityPub"`
	DilithiumPub []byte `json:"dilithiumPub"`
	Challenge    []byte `json:"challenge"`
	SigEd        []byte `json:"sigEd"`
	SigDil       []byte `json:"sigDil"`
}

// verify checks that the caller controls both private keys behind PeerID.
func (s *Server) verifyProof(r *http.Request, p *proof) error {
	denied := errStatus(http.StatusUnauthorized, "bad_proof", "the login proof was not accepted")
	if !authproto.ValidPeerID(p.PeerID) {
		return badRequest("peerId is not a valid peer ID")
	}
	origin, ok := s.resolveOrigin(r, p.Origin)
	if !ok {
		return errStatus(http.StatusForbidden, "bad_origin", "this server is not reachable at that origin")
	}
	if !s.signer.checkChallenge(p.PeerID, p.Challenge) {
		return errStatus(http.StatusUnauthorized, "challenge_expired", "the challenge expired, request a new one")
	}
	if err := authproto.Verify(origin, p.PeerID, p.Challenge, p.IdentityPub, p.DilithiumPub, p.SigEd, p.SigDil); err != nil {
		return denied
	}
	// A proof is good for one login. Marked only after it verified, so
	// invalid attempts cannot use up someone else's challenge.
	if !s.usedProofs.add(p.PeerID + "|" + string(p.Challenge)) {
		return errStatus(http.StatusUnauthorized, "challenge_expired", "the challenge was already used, request a new one")
	}
	return nil
}

func (s *Server) writeSession(w http.ResponseWriter, status int, u *store.User) {
	token, expires := s.signer.newToken(u.ID, u.TokenEpoch, s.cfg.TokenTTL)
	writeJSON(w, status, map[string]any{"token": token, "expiresAt": expires.Unix(), "user": ownView(u)})
}

// POST /api/v1/auth/login — proof → session token.
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) error {
	deadlines(w, 15*time.Second, 15*time.Second)
	if !s.limAuth.allow(s.clientIP(r)) {
		return errRateLimited
	}
	var req proof
	if err := readJSON(w, r, smallBody, &req); err != nil {
		return err
	}
	if err := s.verifyProof(r, &req); err != nil {
		return err
	}
	u, err := s.store.User(req.PeerID)
	if errors.Is(err, store.ErrNotFound) {
		// Only reachable with a valid proof, i.e. by the key holder.
		return errStatus(http.StatusNotFound, "not_registered", "this identity has no account on this server")
	}
	if err != nil {
		return err
	}
	s.writeSession(w, http.StatusOK, u)
	return nil
}

// POST /api/v1/auth/register — proof + profile → account + session token.
func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) error {
	deadlines(w, 15*time.Second, 15*time.Second)
	ip := s.clientIP(r)
	if !s.limAuth.allow(ip) {
		return errRateLimited
	}
	var req struct {
		proof
		Username    string `json:"username"`
		DisplayName string `json:"displayName"`
		Invite      string `json:"invite"`
	}
	if err := readJSON(w, r, smallBody, &req); err != nil {
		return err
	}

	switch s.cfg.Registration {
	case RegistrationClosed:
		return errStatus(http.StatusForbidden, "registration_closed", "this server is not accepting new accounts")
	case RegistrationInvite:
		if subtle.ConstantTimeCompare([]byte(req.Invite), []byte(s.cfg.InviteCode)) != 1 {
			return errStatus(http.StatusForbidden, "bad_invite", "the invite code is not valid")
		}
	}

	username, bad := normalizeUsername(req.Username)
	if bad != nil {
		return bad
	}
	displayName, bad := normalizeDisplayName(req.DisplayName)
	if bad != nil {
		return bad
	}
	if err := s.verifyProof(r, &req.proof); err != nil {
		return err
	}
	// Spend the scarce registration budget only for requests that got this
	// far, so malformed attempts cannot lock an address out.
	if !s.limRegister.allow(ip) {
		return errStatus(http.StatusTooManyRequests, "rate_limited", "too many new accounts from this network, try later")
	}

	u := &store.User{
		ID:            req.PeerID,
		Username:      username,
		DisplayName:   displayName,
		IdentityPub:   req.IdentityPub,
		DilithiumPub:  req.DilithiumPub,
		CreatedAt:     s.now().Unix(),
		SharePresence: true,
	}
	switch err := s.store.CreateUser(u); {
	case errors.Is(err, store.ErrUsernameTaken):
		return errStatus(http.StatusConflict, "username_taken", "that username is taken")
	case errors.Is(err, store.ErrExists):
		return errStatus(http.StatusConflict, "already_registered", "this identity already has an account")
	case err != nil:
		return err
	}
	s.log.Info("account created", "accounts", s.store.CountUsers())
	s.writeSession(w, http.StatusCreated, u)
	return nil
}

// POST /api/v1/auth/revoke — invalidate every token issued for this account
// and return a fresh one for the caller.
func (s *Server) handleRevoke(w http.ResponseWriter, r *http.Request, u *store.User) error {
	updated, err := s.store.UpdateUser(u.ID, func(u *store.User) error {
		u.TokenEpoch++
		return nil
	})
	if err != nil {
		return err
	}
	s.writeSession(w, http.StatusOK, updated)
	return nil
}

// GET /api/v1/me
func (s *Server) handleMe(w http.ResponseWriter, r *http.Request, u *store.User) error {
	writeJSON(w, http.StatusOK, ownView(u))
	return nil
}

// PATCH /api/v1/me { displayName?, username?, sharePresence? }
func (s *Server) handleUpdateMe(w http.ResponseWriter, r *http.Request, u *store.User) error {
	deadlines(w, 15*time.Second, 15*time.Second)
	if !s.limLookup.allow(u.ID) {
		return errRateLimited
	}
	var req struct {
		DisplayName   *string `json:"displayName"`
		Username      *string `json:"username"`
		SharePresence *bool   `json:"sharePresence"`
	}
	if err := readJSON(w, r, smallBody, &req); err != nil {
		return err
	}
	var displayName, username string
	if req.DisplayName != nil {
		var bad *apiError
		if displayName, bad = normalizeDisplayName(*req.DisplayName); bad != nil {
			return bad
		}
	}
	if req.Username != nil {
		var bad *apiError
		if username, bad = normalizeUsername(*req.Username); bad != nil {
			return bad
		}
	}
	updated, err := s.store.UpdateUser(u.ID, func(u *store.User) error {
		if req.DisplayName != nil {
			u.DisplayName = displayName
		}
		if req.Username != nil {
			u.Username = username
		}
		if req.SharePresence != nil {
			u.SharePresence = *req.SharePresence
		}
		return nil
	})
	if errors.Is(err, store.ErrUsernameTaken) {
		return errStatus(http.StatusConflict, "username_taken", "that username is taken")
	}
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, ownView(updated))
	return nil
}

// DELETE /api/v1/me — delete the account, its username and its mailbox.
func (s *Server) handleDeleteMe(w http.ResponseWriter, r *http.Request, u *store.User) error {
	if err := s.store.DeleteUser(u.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	s.hub.forget(u.ID)
	s.log.Info("account deleted", "accounts", s.store.CountUsers())
	w.WriteHeader(http.StatusNoContent)
	return nil
}
