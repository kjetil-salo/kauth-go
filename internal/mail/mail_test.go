package mail

import (
	"html"
	"io"
	"mime/quotedprintable"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/zral/kauth-go/internal/config"
	"github.com/zral/kauth-go/internal/i18n"
)

// buildMagicBody er den rene tekst-byggingen SendMagicLink gjør. Testet
// direkte fordi SendMagicLink ellers krever en SMTP-server.
func TestBuildMagicBody_ReplacesLink(t *testing.T) {
	link := "https://auth.spekto.live/magic-login/abc123?service=spekto"

	for _, locale := range []string{"en", "nb", "de"} {
		body := buildMagicBody(i18n.Get(locale), link)
		assert.Contains(t, body, link, "locale %s: lenken mangler i brødteksten", locale)
		assert.NotContains(t, body, "{link}", "locale %s: placeholder ikke erstattet", locale)
	}
}

func TestBuildMagicBody_LocalisedText(t *testing.T) {
	link := "https://example.test/x"
	assert.Contains(t, buildMagicBody(i18n.Get("de"), link), "Hallo!")
	assert.Contains(t, buildMagicBody(i18n.Get("nb"), link), "Hei!")
	assert.Contains(t, buildMagicBody(i18n.Get("en"), link), "Hello!")
}

func TestBuildMessage_UsesLocalisedSubject(t *testing.T) {
	msg := buildMessage("from@example.test", "Test", "to@example.test",
		i18n.Get("de").MailSubject, "brødtekst", "<p>brødtekst</p>")
	require.True(t, strings.Contains(msg, "Subject: Ihr Anmeldelink"),
		"emnet skal være tysk, fikk:\n%s", msg)
}

// Begge delene må være med, og HTML sist: i multipart/alternative er den
// siste delen den klienten foretrekker å vise.
func TestBuildMessage_MultipartAlternativeWithHTMLLast(t *testing.T) {
	msg := buildMessage("from@example.test", "Test", "to@example.test",
		"emne", "ren tekst", `<p><a href="https://x.test/y">Logg inn</a></p>`)

	assert.Contains(t, msg, "Content-Type: multipart/alternative; boundary=")
	assert.Contains(t, msg, "Content-Type: text/plain; charset=UTF-8")
	assert.Contains(t, msg, "Content-Type: text/html; charset=UTF-8")
	assert.Contains(t, msg, "Content-Transfer-Encoding: quoted-printable")
	assert.Less(t, strings.Index(msg, "text/plain"), strings.Index(msg, "text/html"),
		"HTML-delen skal komme sist")

	// Hver del skal være dekodbar som quoted-printable, og linjene skal
	// avsluttes med CRLF slik SMTP krever.
	assert.Contains(t, msg, "\r\n")
	dec, err := io.ReadAll(quotedprintable.NewReader(strings.NewReader(
		msg[strings.Index(msg, "ren tekst"):])))
	require.NoError(t, err)
	assert.Contains(t, string(dec), "ren tekst")
}

// Selve feilen denne fiksen retter: lenken må være en ekte <a href>, ikke
// bare tekst som e-postklienten kanskje gjør trykkbar.
func TestBuildMagicHTML_HasClickableAnchorAndVisibleURL(t *testing.T) {
	link := "https://auth.example.test/magic-login/abc123?service=x&lang=nb"

	for _, locale := range []string{"en", "nb", "de"} {
		got := buildMagicHTML(i18n.Get(locale), link)
		// & må escapes i href, ellers er lenken ugyldig HTML.
		assert.Contains(t, got, `<a href="https://auth.example.test/magic-login/abc123?service=x&amp;lang=nb"`,
			"locale %s: knappen mangler href til lenken", locale)
		assert.Contains(t, got, i18n.Get(locale).SignIn, "locale %s: knappetekst mangler", locale)
		// Escapet, fordi den engelske teksten inneholder en apostrof.
		assert.Contains(t, got, html.EscapeString(i18n.Get(locale).MailLinkFallback),
			"locale %s: kopier-lenken-teksten mangler", locale)
		assert.NotContains(t, got, "{link}", "locale %s: placeholder ikke erstattet", locale)
		// Lenken forekommer tre ganger: knappens href, og href + synlig
		// tekst på kopier-lenken under den.
		assert.Equal(t, 3, strings.Count(got, "magic-login/abc123"),
			"locale %s: lenken skal både være knapp og synlig tekst", locale)
	}
}

// Brødteksten skal ikke kunne injisere markup i HTML-utgaven.
func TestBuildMagicHTML_EscapesBodyText(t *testing.T) {
	s := i18n.Get("nb")
	s.MailBody = "Hei <script>alert(1)</script>\n\n{link}\n"
	got := buildMagicHTML(s, "https://x.test/y")
	assert.NotContains(t, got, "<script>")
	assert.Contains(t, got, "&lt;script&gt;")
}

// BACKLOG F21: en tjeneste med satt email_from_address men uten konfigurert
// KAUTH_BREVO_API_KEY skal feile tydelig i stedet for å stille falle tilbake
// til den globale SMTP-avsenderen (ville gjenskapt akkurat merkevare-mismatchen
// F21 løser). Ingen SMTP-mock her — feilen skal komme FØR noe forsøk på å sende.
func TestSendMagicLink_FromAddressWithoutBrevoKey_Errors(t *testing.T) {
	svc := New(config.Config{SMTPMock: false, BrevoAPIKey: ""})
	err := svc.SendMagicLink("bruker@example.test", "Spekto", "https://x.test/y", "nb", "noreply@spekto.live")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "KAUTH_BREVO_API_KEY")
}

// Tom fromAddress skal ikke kreve Brevo-nøkkel i det hele tatt — dette er
// standardveien for tjenester uten egen avsenderadresse (uendret oppførsel).
func TestSendMagicLink_MockMode_IgnoresMissingBrevoKeyWhenNoFromAddress(t *testing.T) {
	svc := New(config.Config{SMTPMock: true, BrevoAPIKey: ""})
	err := svc.SendMagicLink("bruker@example.test", "Klarsyn", "https://x.test/y", "nb", "")
	require.NoError(t, err)
}
