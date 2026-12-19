package token

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/zral/kauth-go/internal/db/gen"
)

// Claims er JWT-payload for kauth-tokens.
type Claims struct {
	jwt.RegisteredClaims
	Email    string   `json:"email"`
	Org      []string `json:"org"`
	Groups   []string `json:"groups"`
	Name     string   `json:"name,omitempty"`
	TokenUse string   `json:"token_use"`
	// Scope speiles fra autorisasjonskoden (RFC 9068 §2.2.3), slik at en
	// ressursserver kan håndheve minste privilegium på selve tokenet. Bare
	// access-tokens fra authorization_code- og refresh-grant; et id_token er
	// identitetsbevis, ikke en fullmakt.
	Scope string `json:"scope,omitempty"`
	// Nonce speiles fra authorization-requesten (kun id_token, OIDC Core §2)
	// — lar klienten koble et id_token til nettopp sin egen /authorize-runde
	// og avvise et gjenbrukt/stjålet token fra en annen økt.
	Nonce string `json:"nonce,omitempty"`
}

// Issuer utsteder og validerer RS256 JWTs.
type Issuer struct {
	ring       KeyRing
	issuer     string
	defaultTTL time.Duration
	adminTTL   time.Duration
}

// NewIssuer oppretter en ny Issuer. Ringen valideres på nytt her selv om
// config allerede har gjort det: tokens signert med en feilkonfigurert ring
// stoler alle tjenester på.
func NewIssuer(ring KeyRing, issuer string, defaultTTL, adminTTL time.Duration) (*Issuer, error) {
	if err := ring.Validate(); err != nil {
		return nil, fmt.Errorf("nøkkelring: %w", err)
	}
	next, prev := "", ""
	if ring.Next != nil {
		next = ring.Next.KID
	}
	if ring.Previous != nil {
		prev = ring.Previous.KID
	}
	// Bare kid-er: nøkkelmateriale skal aldri i loggen.
	slog.Info("token: nøkkelring lastet", "current", ring.Current.KID, "next", next, "previous", prev)
	return newIssuer(ring, issuer, defaultTTL, adminTTL)
}

func newIssuer(ring KeyRing, issuer string, defaultTTL, adminTTL time.Duration) (*Issuer, error) {
	if issuer == "" {
		return nil, fmt.Errorf("issuer kan ikke være tom")
	}
	return &Issuer{ring: ring, issuer: issuer, defaultTTL: defaultTTL, adminTTL: adminTTL}, nil
}

// ParseISO8601Duration konverterer en ISO 8601-varighetsstreng til time.Duration.
// Støtter P[n]D, PT[n]H, PT[n]M, PT[n]S og kombinasjoner.
// Måneder (M utenfor T) behandles som 30 dager (tilnærming).
func ParseISO8601Duration(s string) (time.Duration, error) {
	s = strings.ToUpper(strings.TrimSpace(s))
	if !strings.HasPrefix(s, "P") {
		return 0, fmt.Errorf("må starte med P: %s", s)
	}
	s = s[1:]
	inTime := false
	var total time.Duration
	for len(s) > 0 {
		if s[0] == 'T' {
			inTime = true
			s = s[1:]
			continue
		}
		i := 0
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		if i == 0 || i >= len(s) {
			return 0, fmt.Errorf("ugyldig varighet: %s", s)
		}
		n := 0
		for _, c := range s[:i] {
			n = n*10 + int(c-'0')
		}
		unit := s[i]
		s = s[i+1:]
		switch unit {
		case 'D':
			total += time.Duration(n) * 24 * time.Hour
		case 'H':
			if inTime {
				total += time.Duration(n) * time.Hour
			}
		case 'M':
			if inTime {
				total += time.Duration(n) * time.Minute
			} else {
				total += time.Duration(n) * 30 * 24 * time.Hour
			}
		case 'S':
			total += time.Duration(n) * time.Second
		default:
			return 0, fmt.Errorf("ukjent enhet %c", unit)
		}
	}
	return total, nil
}

// splitCSV deler en kommaseparert streng og trimmer whitespace. Tomme deler hoppes over.
func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// Issued er et signert token sammen med jti-en det bærer. Kallere som skal
// knytte tokenet til audit trenger jti uten å parse sitt eget token usignert.
type Issued struct {
	Token string
	JTI   string
}

// newJTI lager en uforutsigbar token-ID på 16 byte (128 bit). Feil fra
// rand returneres uten fallback: en forutsigbar jti ville gjort den verdiløs
// som referanse for tilbaketrekking.
func newJTI() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generere jti: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// buildClaims lager claimsettet. svc er nil for admin-tokens, som alltid har
// e-post som sub. For tjenester med sub_format=id er sub brukerens uforanderlige
// public_id (011 PD11); e-post ligger uansett i email-claimen.
func (i *Issuer) buildClaims(user gen.User, svc *gen.Service, ttl time.Duration, tokenUse string) (Claims, error) {
	jti, err := newJTI()
	if err != nil {
		return Claims{}, err
	}
	now := time.Now().UTC()
	name := ""
	if user.Name != nil {
		name = *user.Name
	}
	subject := user.Email
	if svc != nil && svc.SubFormat == "id" {
		// En tom sub ville gjort alle brukere like for klienten; heller feile.
		if user.PublicID == "" {
			return Claims{}, errors.New("bruker mangler public_id for sub_format=id")
		}
		subject = user.PublicID
	}
	return Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        jti,
			Issuer:    i.issuer,
			Subject:   subject,
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
		},
		Email:    user.Email,
		Org:      splitCSV(user.Orgs),
		Groups:   splitCSV(user.Roles),
		Name:     name,
		TokenUse: tokenUse,
	}, nil
}

// signClaims er det eneste stedet tokens bygges, slik at ingen utstedelsessti kan glemme aud eller jti.
func (i *Issuer) signClaims(user gen.User, svc *gen.Service, ttl time.Duration, tokenUse string, aud string, nonce string) (Issued, error) {
	return i.signClaimsTyped(user, svc, ttl, tokenUse, aud, nonce, "", "")
}

// signClaimsTyped er signClaims med scope-claim og eksplisitt typ-header.
// Tom typ gir jwt-pakkens standard ("JWT").
func (i *Issuer) signClaimsTyped(user gen.User, svc *gen.Service, ttl time.Duration, tokenUse, aud, nonce, scope, typ string) (Issued, error) {
	claims, err := i.buildClaims(user, svc, ttl, tokenUse)
	if err != nil {
		return Issued{}, err
	}
	claims.Audience = jwt.ClaimStrings{aud}
	claims.Nonce = nonce
	claims.Scope = scope
	s, err := i.sign(claims, typ)
	if err != nil {
		return Issued{}, err
	}
	return Issued{Token: s, JTI: claims.ID}, nil
}

// sign bruker alltid current: kid i headeren og JWKS er samme verdi, slik at
// klienter som velger nøkkel etter kid aldri ser to ulike.
func (i *Issuer) sign(claims Claims, typ string) (string, error) {
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = i.ring.Current.KID
	if typ != "" {
		tok.Header["typ"] = typ
	}
	s, err := tok.SignedString(i.ring.Current.Private)
	if err != nil {
		return "", fmt.Errorf("signere JWT: %w", err)
	}
	return s, nil
}

func (i *Issuer) serviceTTL(svc gen.Service) time.Duration {
	if d, err := ParseISO8601Duration(svc.AccessTokenTtl); err == nil && d > 0 {
		return d
	}
	return i.defaultTTL
}

// IssueAccessDetailed utsteder et access-token med TTL fra tjenestekonfigurasjon
// (defaultTTL hvis den ikke kan tolkes). aud er tjeneste-ID, slik at en
// ressursserver kan avvise et token utstedt for en annen tjeneste. jti
// returneres så kallere kan logge den uten å parse tokenet.
func (i *Issuer) IssueAccessDetailed(user gen.User, svc gen.Service) (Issued, error) {
	return i.signClaims(user, &svc, i.serviceTTL(svc), "access", svc.ID, "")
}

// IssueAccess er IssueAccessDetailed uten jti, for kallere som bare trenger tokenet.
func (i *Issuer) IssueAccess(user gen.User, svc gen.Service) (string, error) {
	out, err := i.IssueAccessDetailed(user, svc)
	return out.Token, err
}

// IssueAccessForAudience utsteder access-tokenet fra authorization_code- og
// refresh-grant. aud er ressursen klienten ba om (RFC 8707 resource
// indicator), ellers tjeneste-ID-en; scope speiles fra autorisasjonskoden.
// Tokenet merkes at+jwt (RFC 9068 §2.1), slik at en ressursserver kan avvise
// et id_token som forsøkes brukt som adgangstoken.
func (i *Issuer) IssueAccessForAudience(user gen.User, svc gen.Service, aud, scope string) (Issued, error) {
	if aud == "" {
		aud = svc.ID
	}
	return i.signClaimsTyped(user, &svc, i.serviceTTL(svc), "access", aud, "", scope, "at+jwt")
}

// IssueWithTTL finnes for tester (bl.a. negativ TTL). Produksjonskode skal bruke tjenestens TTL via IssueAccess.
func (i *Issuer) IssueWithTTL(user gen.User, svc gen.Service, ttl time.Duration) (string, error) {
	out, err := i.signClaims(user, &svc, ttl, "access", svc.ID, "")
	return out.Token, err
}

// IssueIDTokenDetailed utsteder et ekte OIDC id_token (OIDC Core §2): aud=client_id
// (=tjeneste-ID, se service.Registry) og nonce speilet fra /authorize-requesten.
// Et id_token er identitetsbevis for klienten, ikke en bearer-credential mot
// ressursservere; token_use=id skiller det fra access-tokenet.
func (i *Issuer) IssueIDTokenDetailed(user gen.User, svc gen.Service, nonce string) (Issued, error) {
	return i.signClaims(user, &svc, i.serviceTTL(svc), "id", svc.ID, nonce)
}

// IssueIDToken er IssueIDTokenDetailed uten jti.
func (i *Issuer) IssueIDToken(user gen.User, svc gen.Service, nonce string) (string, error) {
	out, err := i.IssueIDTokenDetailed(user, svc, nonce)
	return out.Token, err
}

// AdminAudience er aud-verdien på admin-tokens. Admin-middleware krever den,
// slik at et token utstedt for noe annet (eller en gammel admin-sesjon uten
// aud) aldri slipper inn i admin-panelet.
const AdminAudience = "kauth-admin"

// Expect sier hva en kaller aksepterer i Verify. TokenUse er påkrevd: ingen
// endepunkter skal godta «et gyldig kauth-JWT» generelt (ADN 9 pkt 1).
// Audience er valgfri; er den satt, må tokenet bære akkurat den aud-verdien.
type Expect struct {
	TokenUse string
	Audience string
}

var (
	// ExpectAccess brukes av endepunkter som bare tar imot access-tokens.
	ExpectAccess = Expect{TokenUse: "access"}
	// ExpectAdmin brukes av admin-panelet.
	ExpectAdmin = Expect{TokenUse: "admin", Audience: AdminAudience}
)

// IssueAdmin utsteder et admin-token. Hvis adminTTL <= 0 brukes Issuer sin standard adminTTL.
func (i *Issuer) IssueAdmin(user gen.User, adminTTL time.Duration) (string, error) {
	if adminTTL <= 0 {
		adminTTL = i.adminTTL
	}
	out, err := i.signClaims(user, nil, adminTTL, "admin", AdminAudience, "")
	return out.Token, err
}

// Verify validerer signatur, issuer og utløp, og krever i tillegg forventet
// token_use (og aud hvis expect.Audience er satt). Et token med feil formål
// avvises selv om signaturen er gyldig.
func (i *Issuer) Verify(tokenStr string, expect Expect) (*Claims, error) {
	if expect.TokenUse == "" {
		return nil, fmt.Errorf("forventet token_use må oppgis")
	}
	claims, err := i.parse(tokenStr)
	if err != nil {
		return nil, err
	}
	if claims.TokenUse != expect.TokenUse {
		return nil, fmt.Errorf("feil token_use: forventet %q", expect.TokenUse)
	}
	if expect.Audience != "" && !slices.Contains(claims.Audience, expect.Audience) {
		return nil, fmt.Errorf("feil aud: forventet %q", expect.Audience)
	}
	return claims, nil
}

// parse verifiserer signatur, issuer og utløp mot nøkkelringen.
// Med kid i headeren er det kid som velger nøkkel, og bare current og previous
// finnes (next og ukjente avvises). Uten kid prøves current, og previous bare
// når current ga signaturfeil, slik at exp/iss-feil ikke gjentas.
func (i *Issuer) parse(tokenStr string) (*Claims, error) {
	try := func(keyfunc jwt.Keyfunc) (*Claims, error) {
		claims := &Claims{}
		tok, err := jwt.ParseWithClaims(tokenStr, claims, func(t *jwt.Token) (any, error) {
			if _, ok := t.Method.(*jwt.SigningMethodRSA); !ok {
				return nil, fmt.Errorf("uventet signeringsmetode: %v", t.Header["alg"])
			}
			return keyfunc(t)
		}, jwt.WithIssuer(i.issuer), jwt.WithExpirationRequired(), jwt.WithValidMethods([]string{"RS256"}))
		if err != nil {
			return nil, fmt.Errorf("ugyldig token: %w", err)
		}
		if !tok.Valid {
			return nil, fmt.Errorf("token er ikke gyldig")
		}
		return claims, nil
	}
	fixed := func(pub *rsa.PublicKey) jwt.Keyfunc {
		return func(*jwt.Token) (any, error) { return pub, nil }
	}

	kidPresent := false
	claims, err := try(func(t *jwt.Token) (any, error) {
		raw, has := t.Header["kid"]
		kidPresent = has
		if !has {
			return i.ring.Current.Public, nil
		}
		kid, ok := raw.(string)
		if !ok {
			return nil, errors.New("kid må være en streng")
		}
		switch {
		case kid == i.ring.Current.KID:
			return i.ring.Current.Public, nil
		case i.ring.Previous != nil && kid == i.ring.Previous.KID:
			return i.ring.Previous.Public, nil
		}
		return nil, errors.New("ukjent kid")
	})
	if err == nil || i.ring.Previous == nil || !errors.Is(err, jwt.ErrTokenSignatureInvalid) {
		return claims, err
	}
	// Fallback gjelder bare token uten kid; med kid har keyfunc allerede valgt riktig nøkkel.
	if kidPresent {
		return nil, err
	}
	return try(fixed(i.ring.Previous.Public))
}

func jwk(k PublicKey) map[string]any {
	return map[string]any{
		"kty": "RSA",
		"use": "sig",
		"alg": "RS256",
		"kid": k.KID,
		"n":   base64.RawURLEncoding.EncodeToString(k.Public.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.Public.E)).Bytes()),
	}
}

// JWKSHandler returnerer de offentlige nøklene som JSON Web Key Set (RFC 7517),
// i rekkefølgen current, next, previous. Current først fordi enkle klienter
// bruker keys[0] når de ikke slår opp etter kid.
func (i *Issuer) JWKSHandler(w http.ResponseWriter, r *http.Request) {
	keys := []any{jwk(PublicKey{KID: i.ring.Current.KID, Public: i.ring.Current.Public})}
	if i.ring.Next != nil {
		keys = append(keys, jwk(*i.ring.Next))
	}
	if i.ring.Previous != nil {
		keys = append(keys, jwk(*i.ring.Previous))
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
}

// DiscoveryHandler returnerer et OpenID Connect discovery-dokument.
//
// extraScopes legges til scopes_supported ved siden av openid/email/profile.
// Variadisk, så et kall uten argumenter gir uendret dokument. Lista er
// metadata for klienter, ikke en allowlist: scope speiles fra
// autorisasjonskoden til access-tokenet, og ressursserveren håndhever.
func (i *Issuer) DiscoveryHandler(extraScopes ...string) http.HandlerFunc {
	scopes := []string{"openid", "email", "profile"}
	for _, sc := range extraScopes {
		if sc != "" && !slices.Contains(scopes, sc) {
			scopes = append(scopes, sc)
		}
	}
	doc := map[string]any{
		"issuer":                                i.issuer,
		"jwks_uri":                              i.issuer + "/.well-known/jwks.json",
		"authorization_endpoint":                i.issuer + "/login",
		"token_endpoint":                        i.issuer + "/token",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":      []string{"S256"},
		"scopes_supported":                      scopes,
		// "none": kauth støtter kun offentlige OIDC-klienter (PKCE, ikke
		// client secret) — se doc/FEATURES.md#oidc-authorization_code--pkce.
		"token_endpoint_auth_methods_supported": []string{"none"},
	}
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(doc)
	}
}
