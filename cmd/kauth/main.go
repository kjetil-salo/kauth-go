package main

import (
	"context"
	"errors"
	"fmt"
	"html/template"
	"log"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/zral/kauth-go/internal/admin"
	"github.com/zral/kauth-go/internal/audit"
	"github.com/zral/kauth-go/internal/auth"
	"github.com/zral/kauth-go/internal/config"
	"github.com/zral/kauth-go/internal/db"
	"github.com/zral/kauth-go/internal/fetchmeta"
	"github.com/zral/kauth-go/internal/idp"
	"github.com/zral/kauth-go/internal/jobs"
	"github.com/zral/kauth-go/internal/mail"
	"github.com/zral/kauth-go/internal/service"
	"github.com/zral/kauth-go/internal/token"
)

func main() {
	// ── 1. Last konfigurasjon ────────────────────────────────────────────────
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("konfigurasjonsfeil: %v", err)
	}

	// ── Logging ──────────────────────────────────────────────────────────────
	level := slog.LevelInfo
	if cfg.LogLevel == "debug" {
		level = slog.LevelDebug
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: level})))

	// ── 2. Åpne database, kjør migrasjoner ──────────────────────────────────
	sqlDB, queries, err := db.Open(cfg.DBPath)
	if err != nil {
		log.Fatalf("database: %v", err)
	}

	// ── 3. Initialiser støttetjenester ──────────────────────────────────────
	auditSvc := audit.NewService(queries)
	// mail.New tar config.Config (verdi, ikke peker)
	mailSvc := mail.New(*cfg)

	// ── 4. Varm opp ServiceRegistry ─────────────────────────────────────────
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	registry := service.NewRegistry(queries)
	if err := registry.Warmup(ctx); err != nil {
		log.Fatalf("serviceregistry warmup: %v", err)
	}
	log.Println("serviceregistry: cache varmet opp")
	registry.CheckClientSecrets(os.Getenv)

	// Generiske OIDC-leverandører (015). Avviste rader logges av Load selv;
	// bare DB-feil stopper oppstarten.
	idpProviders, idpByService, idpStatuses, err := idp.Load(ctx, queries, idp.Options{
		Allowlist: cfg.OIDCIssuers, AllowInsecure: cfg.OIDCAllowInsecure, Getenv: os.Getenv,
	})
	if err != nil {
		log.Fatalf("idp load: %v", err)
	}
	idps := idp.NewRegistryWithStatuses(idpProviders, idpByService, idpStatuses, idp.NewHTTPClient(cfg.OIDCAllowInsecure), cfg.OIDCAllowInsecure)
	log.Printf("idp: %d generiske OIDC-leverandører lastet", len(idpProviders))

	// ── 5. Initialiser token-laget ───────────────────────────────────────────
	issuer, err := token.NewIssuer(keyRing(cfg), cfg.Issuer, cfg.AccessTokenTTL, cfg.AdminTokenTTL)
	if err != nil {
		log.Fatalf("token issuer: %v", err)
	}
	refreshSvc := token.NewRefreshService(sqlDB, auditSvc)

	// ── 6. Parse HTML-maler ──────────────────────────────────────────────────
	tmpl := template.Must(template.ParseGlob("templates/*.html"))

	// ── 7. Initialiser auth-handlers ─────────────────────────────────────────
	loginH := &auth.LoginHandler{Registry: registry, Templates: tmpl, PasswordLoginEnabled: cfg.PasswordLoginEnabled, IDPs: idps}
	magicH := auth.NewMagicHandlers(*cfg, queries, mailSvc, issuer, refreshSvc, registry, auditSvc, tmpl)
	adminSessions := admin.NewSessionStarter(issuer, auditSvc, cfg.AdminTokenTTL)
	googleH := auth.NewGoogleHandlers(*cfg, sqlDB, queries, issuer, refreshSvc, registry, auditSvc, adminSessions)
	msH := auth.NewMicrosoftHandlers(*cfg, sqlDB, queries, issuer, refreshSvc, registry, auditSvc)
	ghH := auth.NewGitHubHandlers(*cfg, sqlDB, queries, issuer, refreshSvc, registry, auditSvc)
	linkH := auth.NewLinkHandlers(*cfg, sqlDB, queries, registry, idps, auditSvc, tmpl, mailSvc)
	genericH := auth.NewGenericOIDCHandlers(*cfg, sqlDB, queries, issuer, refreshSvc, registry, idps, auditSvc).WithLinks(linkH)
	passwordH := auth.NewPasswordHandlers(queries, issuer, refreshSvc, registry, auditSvc, cfg.PasswordLoginEnabled).WithCORSOrigins(cfg.CORSOrigins)
	dispatchH := &auth.DispatchHandler{Registry: registry, Issuer: issuer, Queries: queries, Audit: auditSvc, Refresh: refreshSvc, DefaultSvcID: ""}
	meH := &auth.MeHandler{Issuer: issuer, CookieName: "auth_token"}

	// ── 8. Initialiser admin-handlers ────────────────────────────────────────
	// cfg er allerede *config.Config — ingen & nødvendig
	adminAuthH := admin.NewAuthHandler(queries, issuer, mailSvc, auditSvc, cfg)
	adminUsersH := admin.NewUsersHandler(queries, sqlDB, auditSvc).WithInvites(idps, mailSvc, cfg.BaseURL)
	adminAuditH := admin.NewAuditHandler(sqlDB)
	adminProvidersH := admin.NewProvidersHandler(queries, sqlDB, idps, auditSvc)
	adminSvcsH := admin.NewServicesHandler(queries, registry, auditSvc).WithProviders(adminProvidersH)

	// ── 9. Start bakgrunnsjobber ─────────────────────────────────────────────
	go jobs.NewCleanup(queries).Run(ctx)
	log.Println("bakgrunnsjobber: cleanup startet")

	// ── 10. Bygg Chi-router ───────────────────────────────────────────────────
	r := chi.NewRouter()

	auth.UseGlobal(r, slog.Default())

	// Statiske filer
	r.Handle("/static/*", http.StripPrefix("/static/", http.FileServer(http.Dir("static"))))

	// ── Legacy-redirects ──────────────────────────────────────────────────────
	r.Get("/login.html", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/login", http.StatusMovedPermanently)
	})
	r.Get("/login-pov.html", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/login", http.StatusMovedPermanently)
	})

	// ── Login-side ────────────────────────────────────────────────────────────
	r.Get("/login", loginH.ServeLogin)

	// ── Passord-login ─────────────────────────────────────────────────────────
	r.Post("/do-login", passwordH.DoLogin)

	// ── Google OIDC ───────────────────────────────────────────────────────────
	r.Get("/oidc-login", googleH.InitiateLogin)
	r.Get("/social-login", googleH.InitiateLogin) // alias matchende Java-URL
	r.Get("/callback", googleH.HandleCallback)

	// ── Microsoft OIDC ────────────────────────────────────────────────────────
	r.Get("/ms-oidc-login", msH.InitiateLogin)
	r.Get("/ms-social-login", msH.InitiateLogin)
	r.Get("/ms-callback", msH.HandleCallback)

	// ── GitHub (019) ──────────────────────────────────────────────────────────
	r.Get("/github-login", ghH.InitiateLogin)
	r.Get("/github-callback", ghH.HandleCallback)

	// ── Generisk OIDC (015) ───────────────────────────────────────────────────
	r.Get("/idp/{slug}/login", genericH.HandleLogin)
	r.Get("/idp/{slug}/callback", genericH.HandleCallback)

	// ── Magic link ────────────────────────────────────────────────────────────
	r.Get("/magic-login", magicH.ShowForm)
	r.Post("/magic-login", magicH.RequestLink)
	r.Get("/magic-login/{token}", magicH.ShowConfirm)
	r.Post("/magic-login/{token}", magicH.Redeem)

	// ── Koblingsinvitasjon (016): GET viser bekreftelse, POST er samme origin ──
	r.Get("/link/{token}", linkH.ShowConfirm)
	r.With(fetchmeta.Middleware).Post("/link/{token}", linkH.StartLink)

	// ── Token-endepunkt: refresh_token + authorization_code — CORS kun her ───
	r.With(auth.CORSMiddleware(cfg.CORSOrigins)).Post("/token", passwordH.Token)

	// ── Post-login routing ────────────────────────────────────────────────────
	r.Get("/dispatch", dispatchH.ServeDispatch)

	// ── Logout ────────────────────────────────────────────────────────────────
	r.Get("/logout", dispatchH.ServeLogout)

	// ── Bruker-info — JWT-auth håndteres internt i ServeMe ───────────────────
	r.Get("/api/me", meH.ServeMe)

	// ── JWKS + OpenID Discovery — CORS kun her ────────────────────────────────
	r.Route("/.well-known", func(r chi.Router) {
		r.Use(auth.CORSMiddleware(cfg.CORSOrigins))
		r.Get("/jwks.json", issuer.JWKSHandler)
		r.Get("/openid-configuration", issuer.DiscoveryHandler(cfg.ExtraScopes...))
	})

	// ── Admin-panel ───────────────────────────────────────────────────────────
	r.Route("/admin", func(r chi.Router) {
		// Først, slik at både åpne og beskyttede POST krever samme origin (M6).
		r.Use(fetchmeta.Middleware)
		// Åpne admin-ruter (ingen auth-middleware)
		r.Get("/login", adminAuthH.HandleLoginGet)
		r.Post("/login", adminAuthH.HandleLoginPost)
		r.Get("/verify", adminAuthH.HandleVerify)
		r.Post("/verify", adminAuthH.HandleVerifyPost)
		r.Get("/logout", adminAuthH.HandleLogout)
		r.Get("/google-init", googleH.InitiateAdminLogin)
		r.Get("/google-callback", adminAuthH.HandleGoogleCallback)

		// Beskyttede admin-ruter
		r.Group(func(r chi.Router) {
			r.Use(admin.AdminAuthMiddleware(issuer, queries))

			// Root redirect
			r.Get("/", func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "/admin/users", http.StatusFound)
			})

			// Brukerhåndtering
			r.Get("/users", adminUsersH.HandleList)
			r.Get("/users/new", adminUsersH.HandleNew)
			r.Post("/users", adminUsersH.HandleCreate)
			r.Get("/users/{id}/edit", adminUsersH.HandleEdit)
			r.Post("/users/{id}", adminUsersH.HandleUpdate)
			r.Post("/users/{id}/deactivate", adminUsersH.HandleDeactivate)
			r.Post("/users/{id}/email", adminUsersH.HandleEmailChange)
			r.Post("/users/{id}/identities/{identityID}/unlink", adminUsersH.HandleUnlink)
			r.Post("/users/{id}/link-invites", adminUsersH.HandleInviteCreate)
			r.Post("/users/{id}/link-invites/{inviteID}/revoke", adminUsersH.HandleInviteRevoke)
			r.Get("/users/export", adminUsersH.HandleExport)

			// Audit-logg
			r.Get("/audit", adminAuditH.HandleList)
			r.Get("/audit/export", adminAuditH.HandleExport)

			// Tjenestehåndtering
			r.Get("/services", adminSvcsH.HandleList)
			r.Get("/services/new", adminSvcsH.HandleNew)
			r.Post("/services", adminSvcsH.HandleCreate)
			r.Get("/services/{id}/edit", adminSvcsH.HandleEdit)
			r.Post("/services/{id}", adminSvcsH.HandleUpdate)
			r.Post("/services/{id}/providers", adminProvidersH.HandleServiceUpdate)

			// Leverandøroversikt (lesende; raden selv endres bare via driftsprosedyren)
			r.Get("/providers", adminProvidersH.HandleList)
		})
	})

	// ── 11. Start HTTP-server med graceful shutdown ───────────────────────────
	srv := &http.Server{
		Addr:              config.ListenAddr(cfg.HTTPAddr, cfg.HTTPPort),
		Handler:           r,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		fmt.Printf("kauth lytter på %s (issuer: %s)\n", srv.Addr, cfg.Issuer)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	// Felles avslutning for signal og server-feil: sendinger, så audit, så DB.
	drain := func() {
		// Pågående magic-link-sendinger får en frist, ellers tapes de ved SIGTERM.
		waitSends(5*time.Second, magicH.WaitForSends, linkH.WaitForSends, adminAuthH.WaitForSends, adminUsersH.WaitForSends)
		// Audit tømmes før databasen lukkes, ellers tapes køede hendelser.
		auditCtx, auditCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer auditCancel()
		if err := auditSvc.Close(auditCtx); err != nil {
			log.Printf("audit: Close feilet: %v", err)
		}
		if err := sqlDB.Close(); err != nil {
			log.Printf("database: lukking feilet: %v", err)
		}
	}

	select {
	case <-ctx.Done():
		// Slipp signalhåndteringen, så et nytt SIGTERM/SIGINT avslutter umiddelbart.
		stop()
		log.Println("kauth: mottok avslutningssignal")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			log.Printf("graceful shutdown feilet: %v", err)
		}
		drain()
		log.Println("kauth: avsluttet rent")
	case err := <-errCh:
		if err != nil {
			log.Printf("server-feil: %v", err)
			drain()
			os.Exit(1)
		}
	}
}

// waitSends venter på alle sendinger, men gir opp etter fristen.
func waitSends(timeout time.Duration, waits ...func()) {
	done := make(chan struct{})
	go func() {
		for _, w := range waits {
			w()
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(timeout):
		log.Println("kauth: frist utløpt mens e-postsendinger pågikk")
	}
}

// keyRing bygger nøkkelringen fra konfig. Next og Previous er nil når de ikke er satt.
func keyRing(cfg *config.Config) token.KeyRing {
	ring := token.KeyRing{Current: token.SigningKey{KID: cfg.SigningKID, Private: cfg.PrivateKey, Public: cfg.PublicKey}}
	if cfg.NextKey != nil {
		ring.Next = &token.PublicKey{KID: cfg.NextKID, Public: cfg.NextKey}
	}
	if cfg.PreviousKey != nil {
		ring.Previous = &token.PublicKey{KID: cfg.PreviousKID, Public: cfg.PreviousKey}
	}
	return ring
}
