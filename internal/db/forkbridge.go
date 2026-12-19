package db

import (
	"database/sql"
	"fmt"
	"log/slog"
)

// bridgeFork gjør en database fra forken (kjetil-salo/kauth-go før sync med
// upstream) klar for upstreams migrasjoner. Kjøres før goose.Up og gjør
// ingenting på andre databaser.
//
// Bakgrunn: forken og upstream har begge migrasjon 008-010, med ulikt
// innhold. goose sporer på nummer, så en fork-database som har kjørt forkens
// 008-010 ville hoppet over upstreams 008-010 og kjørt 011-015 på et skjema
// de ikke er laget for.
//
// Broen gjør derfor fire ting i én transaksjon:
//  1. Tar vare på det upstreams migrasjoner ellers ville kastet: forkens
//     opake sub (users.subject_id, som ressursservere har knyttet rader til),
//     resource/scope på refresh-tokens, og hvilke tjenester som fantes (de
//     ga alle subject_id som sub og skal få sub_format=id).
//  2. Fjerner forkens indekser og kolonner fra 008-010. Upstreams 010 bygger
//     users på nytt med fast kolonneliste, og 9001 legger resource/scope til
//     på nytt for alle databaser.
//  3. Sletter rad 8-10 i goose_db_version, så goose kjører upstreams 008-015
//     og deretter forkens 9001+.
//  4. Migrasjon 9002 legger de lagrede verdiene tilbake (public_id =
//     subject_id, sub_format=id) og fjerner sidetabellene.
//
// Feiler en senere migrasjon, er broen allerede committet og hoppes over ved
// neste oppstart (subject_id finnes ikke lenger), mens goose fortsetter der
// den stoppet. Sidetabellene ligger da fortsatt klare for 9002. Tilbake til
// den gamle binæren krever en kopi av databasen fra før oppgraderingen.
func bridgeFork(sqldb *sql.DB) error {
	forkDB, err := tableHasColumn(sqldb, "users", "subject_id")
	if err != nil || !forkDB {
		return err
	}

	// Broen er skrevet for nøyaktig forkens 0-10. En annen tilstand betyr at
	// noe er gjort for hånd, og da er det tryggere å stoppe enn å gjette.
	var maxVersion int64
	if err := sqldb.QueryRow(
		`SELECT COALESCE(MAX(version_id), 0) FROM goose_db_version WHERE is_applied = 1`,
	).Scan(&maxVersion); err != nil {
		return fmt.Errorf("fork-bro: lese goose-versjon: %w", err)
	}
	if maxVersion != 10 {
		return fmt.Errorf("fork-bro: users.subject_id finnes, men goose står på %d (forventet 10); rydd for hånd", maxVersion)
	}

	tx, err := sqldb.Begin()
	if err != nil {
		return fmt.Errorf("fork-bro: starte transaksjon: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	steps := []string{
		`CREATE TABLE fork_bridge_subject (
			user_id    INTEGER PRIMARY KEY,
			subject_id TEXT NOT NULL UNIQUE
		)`,
		`INSERT INTO fork_bridge_subject (user_id, subject_id)
		 SELECT id, subject_id FROM users WHERE subject_id IS NOT NULL AND subject_id <> ''`,
		`CREATE TABLE fork_bridge_refresh (
			refresh_id INTEGER PRIMARY KEY,
			resource   TEXT,
			scope      TEXT
		)`,
		`INSERT INTO fork_bridge_refresh (refresh_id, resource, scope)
		 SELECT id, resource, scope FROM refresh_tokens WHERE resource IS NOT NULL OR scope IS NOT NULL`,
		`CREATE TABLE fork_bridge_services (service_id TEXT PRIMARY KEY)`,
		`INSERT INTO fork_bridge_services (service_id) SELECT id FROM services`,

		`DROP INDEX IF EXISTS idx_users_subject_id`,
		`DROP INDEX IF EXISTS idx_users_email_lower`,
		`ALTER TABLE users DROP COLUMN subject_id`,
		`ALTER TABLE refresh_tokens DROP COLUMN scope`,
		`ALTER TABLE refresh_tokens DROP COLUMN resource`,
		`ALTER TABLE authorization_codes DROP COLUMN resource`,

		`DELETE FROM goose_db_version WHERE version_id IN (8, 9, 10)`,
	}
	for _, s := range steps {
		if _, err := tx.Exec(s); err != nil {
			return fmt.Errorf("fork-bro: %w (steg: %.60s)", err, s)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("fork-bro: commit: %w", err)
	}

	var users, refresh int64
	_ = sqldb.QueryRow(`SELECT COUNT(*) FROM fork_bridge_subject`).Scan(&users)
	_ = sqldb.QueryRow(`SELECT COUNT(*) FROM fork_bridge_refresh`).Scan(&refresh)
	slog.Info("fork-bro: fork-database gjort klar for upstreams migrasjoner",
		"brukere_med_subject_id", users, "refresh_med_fullmakt", refresh)
	return nil
}

func tableHasColumn(sqldb *sql.DB, table, column string) (bool, error) {
	var n int
	err := sqldb.QueryRow(
		`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?`, table, column,
	).Scan(&n)
	if err != nil {
		return false, fmt.Errorf("fork-bro: lese skjema for %s: %w", table, err)
	}
	return n > 0, nil
}
