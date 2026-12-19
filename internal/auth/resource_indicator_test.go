package auth_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/zral/kauth-go/internal/auth"
	"github.com/zral/kauth-go/internal/db/gen"
	"github.com/zral/kauth-go/internal/service"
	"github.com/zral/kauth-go/internal/token"
)

// Portert fra forken (23d26dc og 9494839): RFC 8707 resource indicators,
// scope-claim og at+jwt på access-tokens fra authorization_code-grant, og at
// aud og scope overlever refresh-grant.

const drivstoffRessurs = "https://drivstoffprisene.no"

// insertAuthCodeMedRessurs er insertAuthCode med resource satt, det
// dispatch.go skriver når klienten ba om en ressursindikator på /login.
func insertAuthCodeMedRessurs(t *testing.T, q *gen.Queries, code, email, redirectURI, challenge, scope, resource string) {
	t.Helper()
	expiresAt := time.Now().UTC().Add(60 * time.Second).Format("2006-01-02T15:04:05Z")
	var scopePtr, resPtr *string
	if scope != "" {
		scopePtr = &scope
	}
	if resource != "" {
		resPtr = &resource
	}
	u, err := q.GetUserByEmail(context.Background(), auth.NormalizeEmail(email))
	require.NoError(t, err)
	require.NoError(t, q.InsertAuthorizationCode(context.Background(), gen.InsertAuthorizationCodeParams{
		Code: token.HashOpaque(code), ServiceID: "veivakt", Email: email, UserID: &u.ID, RedirectUri: redirectURI,
		CodeChallenge: challenge, CodeChallengeMethod: "S256", Scope: scopePtr, Resource: resPtr,
		CreatedAt: time.Now().UTC().Format("2006-01-02T15:04:05Z"), ExpiresAt: expiresAt,
	}))
}

func vekslKode(t *testing.T, h *auth.PasswordHandlers, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("POST", "/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.Token(w, req)
	return w
}

func kodeForm(code, verifier string) url.Values {
	return url.Values{
		"grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {"https://veivakt.app/auth/callback"}, "client_id": {"veivakt"},
		"code_verifier": {verifier},
	}
}

func jwtHeader(t *testing.T, tok string) map[string]any {
	t.Helper()
	parts := strings.Split(tok, ".")
	require.Len(t, parts, 3)
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	require.NoError(t, err)
	var m map[string]any
	require.NoError(t, json.Unmarshal(raw, &m))
	return m
}

// Ba klienten om en ressurs, er det ressursen som står i aud, ikke
// client_id. Det er denne claimen drivstoffprisene håndhever.
func TestTokenGrant_ResourceBlirAud(t *testing.T) {
	h, q, user, _ := setupAuthCodeTest(t)
	verifier, challenge := pkcePair()
	insertAuthCodeMedRessurs(t, q, "kode-res-1", user.Email, "https://veivakt.app/auth/callback", challenge, "openid priser:skriv", drivstoffRessurs)

	w := vekslKode(t, h, kodeForm("kode-res-1", verifier))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	var body map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	at := body["access_token"].(string)
	claims := jwtPayload(t, at)
	require.Equal(t, []any{drivstoffRessurs}, claims["aud"])
	require.Equal(t, "openid priser:skriv", claims["scope"])
	require.Equal(t, "access", claims["token_use"])
	require.Equal(t, "at+jwt", jwtHeader(t, at)["typ"])
	require.Equal(t, "openid priser:skriv", body["scope"], "klienten skal kunne lese scopet uten å dekode tokenet")

	// id_token beholder client_id som aud: det tilhører klienten (OIDC Core §2).
	idClaims := jwtPayload(t, body["id_token"].(string))
	require.Equal(t, []any{"veivakt"}, idClaims["aud"])
	require.Nil(t, idClaims["scope"])
}

// Uten resource er aud tjeneste-ID-en (= client_id), som før.
func TestTokenGrant_UtenResourceBeholderClientIDSomAud(t *testing.T) {
	h, q, user, _ := setupAuthCodeTest(t)
	verifier, challenge := pkcePair()
	insertAuthCodeMedRessurs(t, q, "kode-res-2", user.Email, "https://veivakt.app/auth/callback", challenge, "openid", "")

	w := vekslKode(t, h, kodeForm("kode-res-2", verifier))
	require.Equal(t, http.StatusOK, w.Code)

	var body map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	require.Equal(t, []any{"veivakt"}, jwtPayload(t, body["access_token"].(string))["aud"])
}

// RFC 8707 §2.2: resource i token-requesten må være den koden ble utstedt
// for. Ellers kunne den som fanget opp en kode selv valgt ressursserver.
func TestTokenGrant_FeilResourceIFormAvvises(t *testing.T) {
	h, q, user, _ := setupAuthCodeTest(t)
	verifier, challenge := pkcePair()
	insertAuthCodeMedRessurs(t, q, "kode-res-3", user.Email, "https://veivakt.app/auth/callback", challenge, "openid", drivstoffRessurs)

	form := kodeForm("kode-res-3", verifier)
	form.Set("resource", "https://en-annen-tjeneste.example.com")
	w := vekslKode(t, h, form)
	require.Equal(t, http.StatusBadRequest, w.Code)

	var body map[string]string
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	require.Equal(t, "invalid_target", body["error"])

	// Avvisningen skal ikke brenne koden: den rette klienten kan løse den inn.
	w = vekslKode(t, h, kodeForm("kode-res-3", verifier))
	require.Equal(t, http.StatusOK, w.Code)
}

func TestTokenGrant_MatchendeResourceIFormGodtas(t *testing.T) {
	h, q, user, _ := setupAuthCodeTest(t)
	verifier, challenge := pkcePair()
	insertAuthCodeMedRessurs(t, q, "kode-res-4", user.Email, "https://veivakt.app/auth/callback", challenge, "openid", drivstoffRessurs)

	form := kodeForm("kode-res-4", verifier)
	form.Set("resource", drivstoffRessurs)
	require.Equal(t, http.StatusOK, vekslKode(t, h, form).Code)
}

// Det første access-tokenet utløper etter 15 minutter. Et token fra
// refresh-grant må bære samme aud og scope, ellers lever den delegerte
// fullmakten bare til første fornyelse (Veivakt, 20. oktober 2026).
func TestRefreshGrant_BevarerResourceOgScope(t *testing.T) {
	h, q, user, _ := setupAuthCodeTest(t)
	verifier, challenge := pkcePair()
	insertAuthCodeMedRessurs(t, q, "kode-res-5", user.Email, "https://veivakt.app/auth/callback", challenge, "openid priser:skriv", drivstoffRessurs)

	w := vekslKode(t, h, kodeForm("kode-res-5", verifier))
	require.Equal(t, http.StatusOK, w.Code)
	var body map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	rt := body["refresh_token"].(string)

	// To rotasjoner: fullmakten skal arves av barnebarnet også.
	for i := 0; i < 2; i++ {
		w = vekslKode(t, h, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "resource": {"https://forsok-pa-utvidelse.example.com"}})
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		body = map[string]any{}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
		at := body["access_token"].(string)
		claims := jwtPayload(t, at)
		require.Equal(t, []any{drivstoffRessurs}, claims["aud"], "aud kommer fra raden, aldri fra request-en")
		require.Equal(t, "openid priser:skriv", claims["scope"])
		require.Equal(t, "at+jwt", jwtHeader(t, at)["typ"])
		require.Equal(t, "openid priser:skriv", body["scope"])
		rt = body["refresh_token"].(string)
	}
}

// En familie fra den vanlige innloggingsflyten (uten kode) fornyes uendret.
func TestRefreshGrant_UtenFullmaktErUendret(t *testing.T) {
	f, _, b := newRefreshFx(t, nil, 0, nil)
	plain, err := f.refSvc.Issue(context.Background(), f.user, b, "127.0.0.1", "t")
	require.NoError(t, err)

	w := f.post(plain, "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var body map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	at := body["access_token"].(string)
	claims := jwtPayload(t, at)
	require.Equal(t, []any{"svcb"}, claims["aud"])
	require.Nil(t, claims["scope"])
	require.NotEqual(t, "at+jwt", jwtHeader(t, at)["typ"])
	require.Nil(t, body["scope"])
}

// /login avviser en ugyldig ressursindikator per spec, med en redirect til
// klienten (redirect_uri er allerede validert på det punktet), ikke en 400.
func TestServeLogin_OIDC_UgyldigResourceGirInvalidTarget(t *testing.T) {
	h := &auth.LoginHandler{Registry: service.NewRegistryForTest(pkceLoginFixture())}
	req := httptest.NewRequest(http.MethodGet,
		"/login?response_type=code&client_id=veivakt&redirect_uri=https://veivakt.app/auth/callback&code_challenge=x&code_challenge_method=S256&state=xyz&resource=https://drivstoffprisene.no/%23frag", nil)
	w := httptest.NewRecorder()
	h.ServeLogin(w, req)

	require.Equal(t, http.StatusSeeOther, w.Code)
	loc := w.Header().Get("Location")
	require.True(t, strings.HasPrefix(loc, "https://veivakt.app/auth/callback?"), "fikk: %s", loc)
	require.Contains(t, loc, "error=invalid_target")
	require.Contains(t, loc, "state=xyz")
}

// To resource-parametre: kauth utsteder ett token med én aud.
func TestServeLogin_OIDC_FlereResourceAvvises(t *testing.T) {
	h := &auth.LoginHandler{Registry: service.NewRegistryForTest(pkceLoginFixture())}
	req := httptest.NewRequest(http.MethodGet,
		"/login?response_type=code&client_id=veivakt&redirect_uri=https://veivakt.app/auth/callback&code_challenge=x&code_challenge_method=S256&resource=https://a.example.com&resource=https://b.example.com", nil)
	w := httptest.NewRecorder()
	h.ServeLogin(w, req)

	require.Equal(t, http.StatusSeeOther, w.Code)
	require.Contains(t, w.Header().Get("Location"), "error=invalid_target")
}

func TestValidResourceIndicator(t *testing.T) {
	for _, res := range []string{"", "https://drivstoffprisene.no", "https://drivstoffprisene.no/api", "urn:eksempel:ressurs"} {
		require.True(t, auth.ValidResourceIndicator(res), "skulle vært gyldig: %q", res)
	}
	for _, res := range []string{
		"drivstoffprisene.no",               // ikke absolutt
		"/api/share/prices",                 // relativ
		"https://drivstoffprisene.no/#frag", // fragment (RFC 8707 §2)
		"https://drivstoffprisene.no#frag",  // fragment uten skråstrek
	} {
		require.False(t, auth.ValidResourceIndicator(res), "skulle vært ugyldig: %q", res)
	}
}
