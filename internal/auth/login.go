package auth

import (
	"fmt"
	"html/template"
	"net/http"
	"net/url"

	"github.com/zral/kauth-go/internal/db/gen"
	"github.com/zral/kauth-go/internal/i18n"
	"github.com/zral/kauth-go/internal/idp"
	"github.com/zral/kauth-go/internal/service"
)

// LoginProvider er en generisk OIDC-leverandør som vises som knapp.
type LoginProvider struct {
	Slug        string
	DisplayName string
}

// LoginPageData er template-data for login.html og magic-login.html.
type LoginPageData struct {
	Service     *gen.Service
	LogoHTML    template.HTML // konvertert fra Service.LogoHtml — rå HTML, ikke escaped
	RedirectURI string
	Error       string
	// BodyBgCSS er ferdig-beregnet CSS background-verdi for body-elementet.
	// Brukes i <style>-blokken der Go html/template blokkerer dynamisk url()-konstruksjon.
	// Trust boundary: verdien er sammensatt fra DB-felter (BgCss, BgImage) med fast /static/-prefix.
	BodyBgCSS template.CSS
	// BeforeBgCSS er ferdig-beregnet CSS background-verdi for body::before (mørkt tema).
	BeforeBgCSS template.CSS
	// Locale er valgt språk (nb/en/de) — brukes som lang-attributt og for å
	// bære språket videre i lenker ut av siden.
	Locale string
	// T er de oversatte tekstene for Locale.
	T i18n.Strings
	// Languages er alternativene i språkvelgeren.
	Languages []i18n.Link
	// Tagline er tjenestens budskap på valgt språk, med services.tagline som
	// fallback for tjenester som ennå ikke er oversatt.
	Tagline string
	// PasswordLoginEnabled er den globale bryteren; passordskjemaet vises
	// bare når den er på og tjenesten har auth_password=1.
	PasswordLoginEnabled bool
	// Providers er tjenestens lastede generiske OIDC-leverandører i
	// tilordningsrekkefølge. Tom liste gir samme side som før 015.
	Providers []LoginProvider
	// GitHubEnabled viser GitHub-knappen (019). Egen bool slik at malen ikke
	// trenger å kjenne kolonnen, og siden er uendret når den er false.
	GitHubEnabled bool
}

// buildBgCSS beregner CSS background-verdier for BodyBgCSS og BeforeBgCSS.
// bgImage er DB-verdi som "/fjord-dawn.jpg" (uten /static/-prefix — prefix legges til her).
// bgCss er DB-verdi som "#09090B" (brukes bare ved mørkt tema).
func buildBgCSS(theme string, bgImage *string, bgCss *string) (bodyCss, beforeCss template.CSS) {
	if theme == "dark" {
		if bgCss != nil && *bgCss != "" {
			bodyCss = template.CSS(*bgCss)
		} else {
			bodyCss = "#09090B"
		}
		if bgImage != nil && *bgImage != "" {
			beforeCss = template.CSS(fmt.Sprintf("url('/static%s') center/cover no-repeat", *bgImage))
		}
	} else {
		if bgImage != nil && *bgImage != "" {
			bodyCss = template.CSS(fmt.Sprintf("url('/static%s') center/cover no-repeat fixed", *bgImage))
		} else if bgCss != nil && *bgCss != "" {
			// Bakoverkompatibel utvidelse: lyst tema uten bg_image kan nå bruke
			// en flat farge (bg_css) i stedet for default-bildet under.
			bodyCss = template.CSS(*bgCss)
		} else {
			bodyCss = template.CSS(fmt.Sprintf("url('/static%s') center/cover no-repeat fixed", "/fjord-dawn.jpg"))
		}
	}
	return
}

// LoginHandler rendrer login-siden.
type LoginHandler struct {
	Registry  *service.Registry
	Templates *template.Template
	// PasswordLoginEnabled speiler config.PasswordLoginEnabled.
	PasswordLoginEnabled bool
	// IDPs er registeret over generiske leverandører; nil betyr ingen.
	IDPs *idp.Registry
}

// ServeLogin håndterer GET /login — også kauths authorization_endpoint for
// standard OIDC-klienter (response_type=code&client_id=...).
// Resolver tjeneste fra ?service=ID-parameter, host-header, eller — for en
// OIDC-forespørsel — ?client_id (client_id og tjeneste-ID er samme verdi,
// se service.Registry).
func (h *LoginHandler) ServeLogin(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	serviceID := q.Get("service")
	redirectURI := q.Get("redirect_uri")
	// Ved en OIDC-forespørsel er tjenesten gitt av client_id. Den skal også styre
	// siden og knappenes ?service=, ellers vinner host-matchen og en undertjeneste
	// på delt auth-host rendres som foreldretjenesten (Nivå 0 mismatcher da).
	var oidcSvc *gen.Service

	if IsOIDCAuthorizeRequest(q) {
		oidcReq := ParseOIDCAuthorizeRequest(q)
		svc := h.Registry.Resolve("", oidcReq.ClientID, "")
		if svc == nil {
			// Ukjent client_id: vi har ingen betrodd redirect_uri å sende
			// brukeren til, så vi kan IKKE redirecte med en feilkode her
			// (det ville vært en open redirect via en påfunnet client_id).
			http.Error(w, "ukjent client_id", http.StatusBadRequest)
			return
		}
		if !h.Registry.IsAllowedCallback(svc, oidcReq.RedirectURI) {
			// Samme resonnement: redirect_uri er ikke bekreftet trygg ennå.
			http.Error(w, "redirect_uri er ikke registrert for denne klienten", http.StatusBadRequest)
			return
		}
		// Fra hit er redirect_uri bekreftet mot allowlisten, så videre feil
		// rapporteres per spec (RFC 6749 §4.1.2.1) med en redirect til
		// klienten — ikke en 400 kauth selv viser fram. PKCE er obligatorisk
		// for enhver response_type=code-forespørsel (ingen per-tjeneste
		// unntak — en offentlig OIDC-klient uten client secret har intet
		// annet vern mot at en avlyttet kode løses inn av noen andre).
		if !(oidcReq.CodeChallengeMethod == "S256" && oidcReq.CodeChallenge != "") {
			redirectWithOIDCError(w, r, oidcReq.RedirectURI, "invalid_request", oidcReq.State)
			return
		}
		// RFC 8707 §2: en ugyldig eller flerverdi resource-parameter
		// rapporteres som invalid_target, ikke stilltiende ignorert. En
		// klient som ber om et token for en bestemt ressursserver og i
		// stedet får ett med aud=client_id, ville fått et token den tror
		// er avgrenset og som ikke er det.
		res, resOK := SingleResource(q)
		if !resOK {
			redirectWithOIDCError(w, r, oidcReq.RedirectURI, "invalid_target", oidcReq.State)
			return
		}
		oidcReq.Resource = res
		SetOIDCAuthorizeCookie(w, oidcReq)
		oidcSvc = svc
		serviceID = svc.ID
		redirectURI = ""
	} else {
		// En stale oidc_authz-cookie fra en avbrutt OIDC-runde må ikke få
		// leve videre inn i en vanlig (ikke-OIDC) innlogging — /dispatch sin
		// Nivå 0-sjekk ville ellers kunne utstede en kode til feil klient
		// for den påfølgende innloggingen. Se også service-ID-sjekken i
		// dispatch.go, som er det andre laget i samme forsvar.
		ClearOIDCAuthorizeCookie(w)
	}

	svc := oidcSvc
	if svc == nil {
		svc = h.Registry.ResolveOrDefault(r.Host, serviceID, redirectURI)
	}
	if svc == nil {
		http.Error(w, "ukjent tjeneste", http.StatusBadRequest)
		return
	}

	var logoHTML template.HTML
	if svc.LogoHtml != nil {
		// Stored HTML rendered raw. Trust boundary: only admins with the konge role
		// can set svc.LogoHtml (see admin/services.go). Compromised admin = stored XSS
		// on every login page for that service. Sanitisation is intentionally not
		// applied here; admin-side validation is the proper control.
		logoHTML = template.HTML(*svc.LogoHtml) // #nosec G203
	}

	locale := i18n.FromRequest(r)

	tagline := i18n.Tagline(svc.ID, locale)
	if tagline == "" && svc.Tagline != nil {
		// Tjenesten er ikke oversatt ennå — vis DB-verdien framfor ingenting.
		tagline = *svc.Tagline
	}

	langURL := langLinkURL(r.URL, knownLoginError)

	bodyCss, beforeCss := buildBgCSS(svc.Theme, svc.BgImage, svc.BgCss)
	data := LoginPageData{
		Service:     svc,
		LogoHTML:    logoHTML,
		RedirectURI: redirectURI,
		Error:       r.URL.Query().Get("error"),
		BodyBgCSS:   bodyCss,
		BeforeBgCSS: beforeCss,
		Locale:      locale,
		T:           i18n.Get(locale),
		Languages:   i18n.Links(locale, langURL),
		Tagline:     tagline,

		PasswordLoginEnabled: h.PasswordLoginEnabled,
		Providers:            h.loginProviders(svc.ID),
		GitHubEnabled:        svc.AuthGithub == 1,
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// Responsen varierer med Accept-Language (via i18n.FromRequest) — caches må ta høyde for dette.
	w.Header().Set("Vary", "Accept-Language")
	if err := h.Templates.ExecuteTemplate(w, "login.html", data); err != nil {
		http.Error(w, "mal-feil", http.StatusInternalServerError)
	}
}

func (h *LoginHandler) loginProviders(serviceID string) []LoginProvider {
	if h.IDPs == nil {
		return nil
	}
	var out []LoginProvider
	for _, p := range h.IDPs.ForService(serviceID) {
		out = append(out, LoginProvider{Slug: p.Slug, DisplayName: p.DisplayName})
	}
	return out
}

// ServeLegacyLogin håndterer GET /login.html og /login-pov.html → 301 /login.
func ServeLegacyLogin(w http.ResponseWriter, r *http.Request) {
	target := "/login"
	if q := r.URL.RawQuery; q != "" {
		target += "?" + q
	}
	http.Redirect(w, r, target, http.StatusMovedPermanently)
}

// langLinkURL gir URL-en språklenkene bygges fra. ?error= er reflektert
// fritekst: bare en kjent kode slipper gjennom, og alltid fra en ren kopi så
// gjentatte error-parametere ikke følger med.
func langLinkURL(u *url.URL, known func(string) bool) *url.URL {
	c := *u
	q := c.Query()
	e := q.Get("error")
	q.Del("error")
	if known(e) {
		q.Set("error", e)
	}
	c.RawQuery = q.Encode()
	return &c
}
