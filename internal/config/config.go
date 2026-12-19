package config

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	DBPath  string
	Issuer  string
	BaseURL string

	PrivateKey *rsa.PrivateKey
	PublicKey  *rsa.PublicKey
	// SigningKID er kid for PrivateKey/PublicKey (current).
	SigningKID string
	// Next og Previous er nøkler i rotasjonsringen; nil når de ikke er satt.
	NextKey     *rsa.PublicKey
	NextKID     string
	PreviousKey *rsa.PublicKey
	PreviousKID string

	OIDCStateSecret []byte

	// OIDCIssuers er allowlisten for generiske OIDC-leverandører (015).
	// Eksakte strenger: en rad i identity_providers lastes bare når issuer
	// står her ordrett, så en DB-skriv alene kan ikke åpne en ny utgiver.
	OIDCIssuers []string
	// OIDCAllowInsecure tillater http og loopback mot leverandører. Bare for
	// eval og lokal utvikling.
	OIDCAllowInsecure bool

	SMTPHost     string
	SMTPPort     int
	SMTPUser     string
	SMTPPassword string
	SMTPFrom     string
	SMTPStartTLS bool
	SMTPMock     bool

	// BrevoAPIKey aktiverer Brevo som transport for tjenester med satt
	// services.email_from_address (BACKLOG F21). Rå SMTP over forblir
	// uendret fallback for tjenester uten egen avsenderadresse.
	BrevoAPIKey string

	GoogleClientID        string
	GoogleClientSecret    string
	MicrosoftClientID     string
	MicrosoftClientSecret string

	// GitHub (019). Id og hemmelighet er global fallback og valgfrie. Base- og
	// API-URL kan bare overstyres i insecure-modus (eval/test), så en kopiert
	// .env ikke kan peke innloggingen mot en annen server i prod.
	GitHubClientID     string
	GitHubClientSecret string
	GitHubBaseURL      string
	GitHubAPIURL       string

	AccessTokenTTL time.Duration
	AdminTokenTTL  time.Duration

	// PasswordLoginEnabled er en global bryter over tjenestenes auth_password.
	// Default av: passord-login er ikke i bruk i prod, og skal ikke kunne
	// slås på ved en feiltakelse i en tjenesterad alene.
	PasswordLoginEnabled bool

	// HTTPAddr er en IP-literal. Default er loopback slik at kauth ikke er
	// nåbar fra LAN uten eksplisitt valg (0.0.0.0 / ::).
	HTTPAddr    string
	HTTPPort    string
	CORSOrigins []string
	LogLevel    string

	// ExtraScopes er scope-verdier utover openid/email/profile som denne
	// instansen annonserer i scopes_supported. kauth validerer ikke scope mot
	// en liste: det speiles fra autorisasjonskoden til access-tokenet. Lista er
	// derfor metadata for klienter som leser discovery-dokumentet. Et
	// ressursspesifikt scope (f.eks. priser:skriv mot en RFC 8707 resource
	// indicator) hører til instansen, ikke til kauth, og settes i miljøet.
	ExtraScopes []string
}

func Load() (*Config, error) {
	c := &Config{}
	var errs []string

	require := func(key string) string {
		v := os.Getenv(key)
		if v == "" {
			errs = append(errs, key+" er påkrevd")
		}
		return v
	}
	optional := func(key, def string) string {
		if v := os.Getenv(key); v != "" {
			return v
		}
		return def
	}

	c.DBPath = require("KAUTH_DB_PATH")
	c.Issuer = require("KAUTH_ISSUER")
	// Avsluttende / gir dobbel skråstrek når stier limes på (magic-lenker, redirect).
	c.BaseURL = strings.TrimRight(os.Getenv("KAUTH_BASE_URL"), "/")
	if c.BaseURL == "" {
		errs = append(errs, "KAUTH_BASE_URL er påkrevd")
	}

	// RSA-nøkler: PEM-fil eller PEM-innhold direkte
	privPEM := os.Getenv("KAUTH_PRIVATE_KEY_PEM")
	if privPEM != "" && os.Getenv("KAUTH_PRIVATE_KEY_PATH") != "" {
		errs = append(errs, "KAUTH_PRIVATE_KEY_PEM og KAUTH_PRIVATE_KEY_PATH er begge satt: bruk én")
	}
	if privPEM == "" {
		path := require("KAUTH_PRIVATE_KEY_PATH")
		if path != "" {
			b, err := os.ReadFile(path)
			if err != nil {
				errs = append(errs, "kan ikke lese KAUTH_PRIVATE_KEY_PATH: "+err.Error())
			} else {
				privPEM = string(b)
			}
		}
	} else {
		b, err := base64.StdEncoding.DecodeString(privPEM)
		if err == nil {
			privPEM = string(b)
		}
	}
	if privPEM != "" {
		key, err := parseRSAPrivateKey(privPEM)
		if err != nil {
			errs = append(errs, "ugyldig privat RSA-nøkkel: "+err.Error())
		} else {
			c.PrivateKey = key
		}
	}

	pubPEM := os.Getenv("KAUTH_PUBLIC_KEY_PEM")
	if pubPEM != "" && os.Getenv("KAUTH_PUBLIC_KEY_PATH") != "" {
		errs = append(errs, "KAUTH_PUBLIC_KEY_PEM og KAUTH_PUBLIC_KEY_PATH er begge satt: bruk én")
	}
	if pubPEM == "" {
		path := require("KAUTH_PUBLIC_KEY_PATH")
		if path != "" {
			b, err := os.ReadFile(path)
			if err != nil {
				errs = append(errs, "kan ikke lese KAUTH_PUBLIC_KEY_PATH: "+err.Error())
			} else {
				pubPEM = string(b)
			}
		}
	} else {
		b, err := base64.StdEncoding.DecodeString(pubPEM)
		if err == nil {
			pubPEM = string(b)
		}
	}
	if pubPEM != "" {
		key, err := parseRSAPublicKey(pubPEM)
		if err != nil {
			errs = append(errs, "ugyldig offentlig RSA-nøkkel: "+err.Error())
		} else {
			c.PublicKey = key
		}
	}

	errs = append(errs, c.loadKeyRing()...)

	secretB64 := require("KAUTH_OIDC_STATE_SECRET")
	if secretB64 != "" {
		b, err := base64.StdEncoding.DecodeString(secretB64)
		if err != nil || len(b) < 32 {
			errs = append(errs, "KAUTH_OIDC_STATE_SECRET må være minst 32 bytes base64-kodet")
		} else {
			c.OIDCStateSecret = b
		}
	}

	c.OIDCIssuers = splitIssuers(os.Getenv("KAUTH_OIDC_ISSUERS"))
	c.OIDCAllowInsecure = os.Getenv("KAUTH_OIDC_ALLOW_INSECURE") == "true"
	if c.OIDCAllowInsecure {
		// En kopiert eval-.env skal ikke kunne åpne for http og loopback i prod.
		if os.Getenv("KAUTH_INSECURE_COOKIES") != "true" {
			errs = append(errs, "KAUTH_OIDC_ALLOW_INSECURE=true krever KAUTH_INSECURE_COOKIES=true")
		}
		slog.Warn("KAUTH_OIDC_ALLOW_INSECURE=true: http og loopback tillatt mot OIDC-leverandører, skal ikke brukes i prod")
	}

	c.SMTPHost = optional("KAUTH_SMTP_HOST", "")
	c.SMTPPort, _ = strconv.Atoi(optional("KAUTH_SMTP_PORT", "587"))
	c.SMTPUser = optional("KAUTH_SMTP_USER", "")
	c.SMTPPassword = os.Getenv("KAUTH_SMTP_PASSWORD")
	c.SMTPFrom = optional("KAUTH_SMTP_FROM", "noreply@localhost")
	c.SMTPStartTLS = optional("KAUTH_SMTP_STARTTLS", "true") == "true"
	c.SMTPMock = optional("KAUTH_SMTP_MOCK", "false") == "true"
	c.BrevoAPIKey = os.Getenv("KAUTH_BREVO_API_KEY")

	// Mock skriver magic-lenker til loggen: en kopiert eval-.env skal ikke kunne kjøre i prod.
	if c.SMTPMock && !(isHTTP(c.Issuer) && isHTTP(c.BaseURL)) {
		errs = append(errs, "KAUTH_SMTP_MOCK=true krever http-issuer og -base-URL (mock skriver magic-lenker til loggen); sett KAUTH_SMTP_MOCK=false i prod")
	}

	if c.SMTPHost == "" && !c.SMTPMock {
		fmt.Println("ADVARSEL: KAUTH_SMTP_HOST ikke satt og KAUTH_SMTP_MOCK=false — magic link vil feile")
	}

	c.GoogleClientID = os.Getenv("KAUTH_GOOGLE_CLIENT_ID")
	c.GoogleClientSecret = os.Getenv("KAUTH_GOOGLE_CLIENT_SECRET")
	c.MicrosoftClientID = os.Getenv("KAUTH_MICROSOFT_CLIENT_ID")
	c.MicrosoftClientSecret = os.Getenv("KAUTH_MICROSOFT_CLIENT_SECRET")

	c.GitHubClientID = os.Getenv("KAUTH_GITHUB_CLIENT_ID")
	c.GitHubClientSecret = os.Getenv("KAUTH_GITHUB_CLIENT_SECRET")
	var ghErrs []string
	c.GitHubBaseURL, ghErrs = githubURL("KAUTH_GITHUB_BASE_URL", "https://github.com", c.OIDCAllowInsecure)
	errs = append(errs, ghErrs...)
	c.GitHubAPIURL, ghErrs = githubURL("KAUTH_GITHUB_API_URL", "https://api.github.com", c.OIDCAllowInsecure)
	errs = append(errs, ghErrs...)

	accessTTL := optional("KAUTH_ACCESS_TOKEN_TTL", "PT15M")
	d, err := parseISO8601(accessTTL)
	if err != nil {
		errs = append(errs, "ugyldig KAUTH_ACCESS_TOKEN_TTL: "+err.Error())
	}
	c.AccessTokenTTL = d

	adminTTL := optional("KAUTH_ADMIN_TOKEN_TTL", "PT8H")
	d, err = parseISO8601(adminTTL)
	if err != nil {
		errs = append(errs, "ugyldig KAUTH_ADMIN_TOKEN_TTL: "+err.Error())
	}
	c.AdminTokenTTL = d

	// Bare "true"/"false" (case-sensitivt) godtas. En skrivefeil som "yes"
	// eller "TRUE" skal stoppe oppstart framfor å stille velge en side av
	// en sikkerhetsbryter.
	switch v := os.Getenv("KAUTH_PASSWORD_LOGIN_ENABLED"); v {
	case "", "false":
		c.PasswordLoginEnabled = false
	case "true":
		c.PasswordLoginEnabled = true
	default:
		errs = append(errs, `ugyldig KAUTH_PASSWORD_LOGIN_ENABLED: må være "true" eller "false"`)
	}

	c.HTTPPort = optional("KAUTH_HTTP_PORT", "8080")
	addr, err := parseHTTPAddr(os.LookupEnv("KAUTH_HTTP_ADDR"))
	if err != nil {
		errs = append(errs, err.Error())
	}
	c.HTTPAddr = addr
	c.LogLevel = optional("KAUTH_LOG_LEVEL", "info")

	if cors := os.Getenv("KAUTH_CORS_ORIGINS"); cors != "" {
		for _, o := range strings.Split(cors, ",") {
			t := strings.TrimSpace(o)
			if t == "" {
				continue
			}
			n, err := normalizeCORSOrigin(t, os.Getenv("KAUTH_INSECURE_COOKIES") == "true")
			if err != nil {
				errs = append(errs, "ugyldig KAUTH_CORS_ORIGINS: "+err.Error())
				continue
			}
			c.CORSOrigins = append(c.CORSOrigins, n)
		}
	}

	c.ExtraScopes = strings.FieldsFunc(os.Getenv("KAUTH_EXTRA_SCOPES"), func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n'
	})

	if len(errs) > 0 {
		return nil, errors.New("konfigurasjonsfeil:\n  - " + strings.Join(errs, "\n  - "))
	}
	return c, nil
}

// splitIssuers deler på mellomrom og/eller komma. Ingen normalisering: allowlisten
// skal matche eksakt, ellers ville «https://x/» og «https://x» blitt samme utgiver.
func splitIssuers(v string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(v, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	}) {
		if f != "" {
			out = append(out, f)
		}
	}
	return out
}

// parseHTTPAddr godtar kun en ren IP-literal. Vertsnavn avvises fordi
// oppslag kan gi en annen adresse enn operatøren tror, og port hører til
// KAUTH_HTTP_PORT. Satt-men-blank er en feil, ikke "bruk default", slik at
// en skrivefeil i miljøfilen ikke stille gir en annen eksponering.
func parseHTTPAddr(v string, set bool) (string, error) {
	if !set {
		return "127.0.0.1", nil
	}
	ip, err := netip.ParseAddr(v)
	// Zone-ID binder til ett grensesnitt og gjør adressen uforutsigbar mellom maskiner.
	if err != nil || ip.Zone() != "" {
		return "", fmt.Errorf("ugyldig KAUTH_HTTP_ADDR %q: må være en IP-adresse uten port, zone eller vertsnavn (f.eks. 127.0.0.1, ::1, 0.0.0.0)", v)
	}
	// ::ffff:127.0.0.1 skal oppføre seg (og logges) som 127.0.0.1.
	return ip.Unmap().String(), nil
}

// ListenAddr bygger host:port med riktig hakeparentes-håndtering for IPv6.
func ListenAddr(host, port string) string {
	return net.JoinHostPort(host, port)
}

func parseRSAPrivateKey(pemStr string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, errors.New("ugyldig PEM-blokk")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		// prøv PKCS1
		return x509.ParsePKCS1PrivateKey(block.Bytes)
	}
	rsaKey, ok := key.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("ikke en RSA-nøkkel")
	}
	return rsaKey, nil
}

func parseRSAPublicKey(pemStr string) (*rsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, errors.New("ugyldig PEM-blokk")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	rsaKey, ok := key.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("ikke en RSA-nøkkel")
	}
	return rsaKey, nil
}

// parseISO8601 støtter PT15M, PT8H, P30D, P1DT2H
func parseISO8601(s string) (time.Duration, error) {
	s = strings.ToUpper(strings.TrimSpace(s))
	if !strings.HasPrefix(s, "P") {
		return 0, fmt.Errorf("må starte med P: %s", s)
	}
	s = s[1:] // fjern 'P'
	var total time.Duration
	for len(s) > 0 {
		if s[0] == 'T' {
			s = s[1:] // hopp over T-separatoren
			continue
		}
		i := 0
		for i < len(s) && (s[i] >= '0' && s[i] <= '9') {
			i++
		}
		if i == 0 || i >= len(s) {
			return 0, fmt.Errorf("ugyldig ISO-8601 varighet: %s", s)
		}
		n, _ := strconv.Atoi(s[:i])
		unit := s[i]
		s = s[i+1:]
		switch unit {
		case 'D':
			total += time.Duration(n) * 24 * time.Hour
		case 'H':
			total += time.Duration(n) * time.Hour
		case 'M':
			total += time.Duration(n) * time.Minute
		case 'S':
			total += time.Duration(n) * time.Second
		default:
			return 0, fmt.Errorf("ukjent enhet %c", unit)
		}
	}
	return total, nil
}

// normalizeCORSOrigin validerer en origin og returnerer kanonisk form
// (scheme://host med små bokstaver). Nettlesere sender Origin uten sti,
// så alt annet ville aldri matchet og er sannsynligvis en skrivefeil.
func normalizeCORSOrigin(raw string, allowHTTP bool) (string, error) {
	if strings.Contains(raw, "*") {
		return "", fmt.Errorf(`wildcard "*" støttes ikke, list origins eksplisitt (fant %q)`, raw)
	}
	if strings.EqualFold(raw, "null") {
		return "", errors.New(`"null" kan aldri være tillatt origin`)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("kunne ikke tolke %q: %v", raw, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && !(scheme == "http" && allowHTTP) {
		return "", fmt.Errorf("%q må bruke https (http kun med KAUTH_INSECURE_COOKIES=true)", raw)
	}
	if u.Host == "" || u.Hostname() == "" {
		return "", fmt.Errorf("%q mangler vert", raw)
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.User != nil || u.Opaque != "" {
		return "", fmt.Errorf("%q må være ren origin (scheme://vert[:port], uten sti, query, fragment eller userinfo)", raw)
	}
	return strings.ToLower(scheme + "://" + u.Host), nil
}

// githubURL leser en GitHub-endepunkt-URL. Avvikelse fra default krever
// allow-insecure fordi klienthemmeligheten og autorisasjonskoden sendes dit.
// Feilteksten navngir variabelen, men gjengir ikke verdien (kan ha brukerinfo).
func githubURL(name, def string, allowInsecure bool) (string, []string) {
	raw := os.Getenv(name)
	if raw == "" {
		return def, nil
	}
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") ||
		u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(raw, "#") {
		return def, []string{name + " må være en absolutt http(s)-URL uten query, fragment eller brukerinfo"}
	}
	norm := strings.TrimRight(raw, "/")
	if norm != def && !allowInsecure {
		return def, []string{name + " kan bare overstyres med KAUTH_OIDC_ALLOW_INSECURE=true"}
	}
	return norm, nil
}

func isHTTP(u string) bool {
	return strings.HasPrefix(strings.ToLower(u), "http://")
}
