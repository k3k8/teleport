/*
 * Teleport
 * Copyright (C) 2027  Gravitational, Inc.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/coreos/go-semver/semver"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/google/uuid"
	"github.com/gravitational/trace"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/gravitational/teleport"
	"github.com/gravitational/teleport/api/types"
	"github.com/gravitational/teleport/lib/auth/testauthority"
	"github.com/gravitational/teleport/lib/backend/memory"
	"github.com/gravitational/teleport/lib/modules"
	"github.com/gravitational/teleport/lib/services"
)

// These tests cover the fork's own OIDC login. Upstream stopped publishing its
// Go tests and test helpers with v18.11.10, so the setup here is self-contained.

const (
	oidcTestConnector = "test-idp"
	oidcTestClientID  = "test-client"
	oidcTestProxy     = "proxy.example.com"
)

// fakeIdP is an OIDC provider on the loopback interface.
type fakeIdP struct {
	*httptest.Server
	key *ecdsa.PrivateKey
	// claims returns the claims of the next ID token.
	claims func() map[string]any
}

func newFakeIdP(t *testing.T) *fakeIdP {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	idp := &fakeIdP{key: key}
	writeJSON := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{
			"issuer":                                idp.URL,
			"authorization_endpoint":                idp.URL + "/authorize",
			"token_endpoint":                        idp.URL + "/token",
			"jwks_uri":                              idp.URL + "/jwks",
			"id_token_signing_alg_values_supported": []string{"ES256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
			Key: key.Public(), KeyID: "k1", Algorithm: "ES256", Use: "sig",
		}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		signer, err := jose.NewSigner(
			jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: idp.key, KeyID: "k1"}}, nil)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		idToken, err := jwt.Signed(signer).Claims(idp.claims()).Serialize()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]any{
			"access_token": "unused", "token_type": "Bearer", "expires_in": 300, "id_token": idToken,
		})
	})
	idp.Server = httptest.NewServer(mux)
	t.Cleanup(idp.Close)

	idp.claims = func() map[string]any { return idp.goodClaims() }
	return idp
}

func (f *fakeIdP) goodClaims() map[string]any {
	now := time.Now()
	return map[string]any{
		"iss":                f.URL,
		"aud":                oidcTestClientID,
		"sub":                "subject-1",
		"iat":                now.Unix(),
		"exp":                now.Add(5 * time.Minute).Unix(),
		"email":              "alice@example.com",
		"preferred_username": "alice",
		"groups":             []string{"admins", "others"},
	}
}

type memVersionStorage struct{ v *semver.Version }

func (s *memVersionStorage) GetTeleportVersion(context.Context) (semver.Version, error) {
	if s.v == nil {
		return semver.Version{}, trace.NotFound("no version stored")
	}
	return *s.v, nil
}

func (s *memVersionStorage) WriteTeleportVersion(_ context.Context, v semver.Version) error {
	s.v = &v
	return nil
}

func (s *memVersionStorage) DeleteTeleportVersion(context.Context) error {
	s.v = nil
	return nil
}

// newOIDCTestServer starts an in-memory auth server with one OIDC connector and
// one role whose sessions last at most maxTTL.
func newOIDCTestServer(t *testing.T, idp *fakeIdP, maxTTL time.Duration) *Server {
	t.Helper()
	ctx := t.Context()

	bk, err := memory.New(memory.Config{Context: ctx})
	require.NoError(t, err)
	clusterName, err := services.NewClusterNameWithRandomID(types.ClusterNameSpecV2{ClusterName: "test.example.com"})
	require.NoError(t, err)
	authority, err := testauthority.NewKeygen(modules.BuildOSS, time.Now)
	require.NoError(t, err)
	staticTokens, err := types.NewStaticTokens(types.StaticTokensSpecV2{})
	require.NoError(t, err)

	srv, err := Init(ctx, InitConfig{
		DataDir:                 t.TempDir(),
		HostUUID:                uuid.NewString(),
		Backend:                 bk,
		VersionStorage:          &memVersionStorage{},
		Authority:               authority,
		ClusterName:             clusterName,
		StaticTokens:            staticTokens,
		AuthPreference:          types.DefaultAuthPreference(),
		ClusterAuditConfig:      types.DefaultClusterAuditConfig(),
		ClusterNetworkingConfig: types.DefaultClusterNetworkingConfig(),
		SessionRecordingConfig:  types.DefaultSessionRecordingConfig(),
		SkipPeriodicOperations:  true,
		Logger:                  slog.New(slog.DiscardHandler),
		Tracer:                  noop.NewTracerProvider().Tracer("test"),
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = srv.Close() })
	lockWatcher, err := services.NewLockWatcher(ctx, services.LockWatcherConfig{
		ResourceWatcherConfig: services.ResourceWatcherConfig{Component: teleport.ComponentAuth, Client: srv},
	})
	require.NoError(t, err)
	t.Cleanup(lockWatcher.Close)
	srv.SetLockWatcher(lockWatcher)

	role, err := types.NewRole("oidc-admin", types.RoleSpecV6{
		Options: types.RoleOptions{MaxSessionTTL: types.NewDuration(maxTTL)},
		Allow:   types.RoleConditions{Logins: []string{"{{internal.logins}}", "alice"}},
	})
	require.NoError(t, err)
	_, err = srv.UpsertRole(ctx, role)
	require.NoError(t, err)

	connector, err := types.NewOIDCConnector(oidcTestConnector, types.OIDCConnectorSpecV3{
		IssuerURL:    idp.URL,
		ClientID:     oidcTestClientID,
		ClientSecret: "test-secret",
		RedirectURLs: []string{"https://" + oidcTestProxy + "/v1/webapi/oidc/callback"},
		ClaimsToRoles: []types.ClaimMapping{
			{Claim: "groups", Value: "admins", Roles: []string{role.GetName()}},
		},
	})
	require.NoError(t, err)
	_, err = srv.UpsertOIDCConnector(ctx, connector)
	require.NoError(t, err)
	return srv
}

// oidcLogin runs one login. A zero certTTL is a web login, as in the web UI;
// otherwise it is a console login, as with `tsh login --ttl`.
func oidcLogin(t *testing.T, srv *Server, certTTL time.Duration) (*oidcLoginResult, error) {
	t.Helper()
	req := types.OIDCAuthRequest{
		ConnectorID:   oidcTestConnector,
		Type:          "oidc",
		ProxyAddress:  oidcTestProxy + ":443",
		ClientLoginIP: "127.0.0.1",
	}
	if certTTL == 0 {
		req.CreateWebSession = true
		req.ClientRedirectURL = "https://" + oidcTestProxy + "/web"
		req.CSRFToken = "csrf"
	} else {
		_, sshPub, err := testauthority.GenerateKeyPair()
		require.NoError(t, err)
		req.SshPublicKey = sshPub
		req.CertTTL = certTTL
		req.ClientRedirectURL = "http://127.0.0.1:12345/callback?secret_key=" + url.QueryEscape("0123")
	}
	created, err := srv.CreateOIDCAuthRequest(t.Context(), req)
	require.NoError(t, err)

	redirect, err := url.Parse(created.RedirectURL)
	require.NoError(t, err)
	require.Equal(t, created.StateToken, redirect.Query().Get("state"))
	require.Equal(t, oidcTestClientID, redirect.Query().Get("client_id"))

	resp, err := srv.ValidateOIDCAuthCallback(t.Context(), url.Values{
		"code": {"any"}, "state": {created.StateToken},
	})
	if err != nil {
		return nil, err
	}
	user, err := srv.GetUser(t.Context(), resp.Username, false)
	require.NoError(t, err)
	return &oidcLoginResult{user: user, session: resp.Session, sshCert: resp.Cert}, nil
}

type oidcLoginResult struct {
	user    types.User
	session types.WebSession
	sshCert []byte
}

func TestOSSOIDCLogin(t *testing.T) {
	idp := newFakeIdP(t)
	srv := newOIDCTestServer(t, idp, 12*time.Hour)

	web, err := oidcLogin(t, srv, 0)
	require.NoError(t, err)
	require.Equal(t, "alice", web.user.GetName())
	require.Equal(t, []string{"oidc-admin"}, web.user.GetRoles())
	require.Equal(t, []string{"admins", "others"}, web.user.GetTraits()["groups"])
	require.Equal(t, "oidc", web.user.GetCreatedBy().Connector.Type)
	require.NotNil(t, web.session)
	require.Empty(t, web.sshCert)

	console, err := oidcLogin(t, srv, time.Hour)
	require.NoError(t, err)
	require.Nil(t, console.session)
	require.NotEmpty(t, console.sshCert)
}

// TestOSSOIDCLoginKeepsUserExpiry is the OIDC counterpart of upstream's fix for
// GitHub logins: the user resource must outlive the longest session, or a short
// `tsh login` signs the user out of the web UI.
func TestOSSOIDCLoginKeepsUserExpiry(t *testing.T) {
	idp := newFakeIdP(t)
	srv := newOIDCTestServer(t, idp, 12*time.Hour)

	web, err := oidcLogin(t, srv, 0)
	require.NoError(t, err)
	require.WithinDuration(t, time.Now().Add(12*time.Hour), web.user.Expiry(), time.Minute)

	short, err := oidcLogin(t, srv, 10*time.Minute)
	require.NoError(t, err)
	// The server reads the clock separately for the user and the session.
	require.WithinDuration(t, web.session.GetExpiryTime(), short.user.Expiry(), time.Minute)
}

func TestOSSOIDCLoginRejects(t *testing.T) {
	idp := newFakeIdP(t)
	srv := newOIDCTestServer(t, idp, 12*time.Hour)

	with := func(k string, v any) func() map[string]any {
		return func() map[string]any {
			c := idp.goodClaims()
			c[k] = v
			return c
		}
	}
	for name, tt := range map[string]struct {
		claims  func() map[string]any
		wantErr string
	}{
		"another client's token": {with("aud", "someone-else"), "audience"},
		"another issuer":         {with("iss", "https://evil.example.com"), "issuer"},
		"expired token":          {with("exp", time.Now().Add(-time.Hour).Unix()), "expired"},
		"no mapped role":         {with("groups", []string{"others"}), "no roles mapped"},
	} {
		t.Run(name, func(t *testing.T) {
			idp.claims = tt.claims
			_, err := oidcLogin(t, srv, time.Hour)
			require.ErrorContains(t, err, tt.wantErr)
			_, err = srv.GetUser(t.Context(), "alice", false)
			require.True(t, trace.IsNotFound(err), "user was created: %v", err)
		})
	}

	t.Run("another key", func(t *testing.T) {
		other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		good := idp.key
		idp.key = other
		t.Cleanup(func() { idp.key = good })
		idp.claims = idp.goodClaims
		_, err = oidcLogin(t, srv, time.Hour)
		require.ErrorContains(t, err, "signature")
	})

	t.Run("unknown state", func(t *testing.T) {
		_, err := srv.ValidateOIDCAuthCallback(t.Context(), url.Values{"code": {"any"}, "state": {"nope"}})
		require.True(t, trace.IsNotFound(err), "got %v", err)
	})

	t.Run("local user with the same name", func(t *testing.T) {
		local, err := types.NewUser("alice")
		require.NoError(t, err)
		_, err = srv.CreateUser(t.Context(), local)
		require.NoError(t, err)
		idp.claims = idp.goodClaims
		_, err = oidcLogin(t, srv, time.Hour)
		require.True(t, trace.IsAlreadyExists(err), "got %v", err)
	})
}
