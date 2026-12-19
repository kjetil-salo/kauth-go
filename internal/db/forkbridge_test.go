package db_test

import (
	"database/sql"
	_ "embed"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/zral/kauth-go/internal/db"
)

//go:embed testdata/fork_v10_schema.sql
var forkV10Schema string

// forkDB lager en fil-database med forkens skjema (goose 0-10) og noen rader:
// to brukere med subject_id, to tjenester, et refresh-token med delegert
// fullmakt og et uten. Returnerer stien.
func forkDB(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "fork.db")
	raw, err := sql.Open("sqlite", "file:"+path)
	require.NoError(t, err)
	defer raw.Close()
	_, err = raw.Exec(forkV10Schema)
	require.NoError(t, err)
	_, err = raw.Exec(`
		INSERT INTO services (id, display_name, domain, callback_url, email_from_name)
		VALUES ('drivstoffprisene', 'D', 'd.example', 'https://d.example/cb', 'D'),
		       ('veivakt', 'V', 'v.example', 'https://v.example/cb,http://localhost:5173/cb', 'V');
		INSERT INTO users (id, email, subject_id, created_at)
		VALUES (7, 'kari@example.com', '0123456789abcdef0123456789abcdef', '2026-10-01T00:00:00Z'),
		       (9, 'ola@example.com',  'fedcba9876543210fedcba9876543210', '2026-10-02T00:00:00Z');
		INSERT INTO refresh_tokens (id, token_hash, email, service_id, family_id, expires_at, resource, scope)
		VALUES (1, '` + strings.Repeat("a", 64) + `', 'kari@example.com', 'veivakt', 'fam1', '2099-01-01T00:00:00Z',
		        'https://drivstoffprisene.no', 'openid priser:skriv'),
		       (2, '` + strings.Repeat("b", 64) + `', 'ola@example.com', 'drivstoffprisene', 'fam2', '2099-01-01T00:00:00Z',
		        NULL, NULL);
	`)
	require.NoError(t, err)
	return path
}

func TestForkBridge_BevarerSubOgFullmakt(t *testing.T) {
	path := forkDB(t)

	sqldb, _, err := db.Open(path)
	require.NoError(t, err)
	defer sqldb.Close()

	// sub må være uendret for hver bruker: forkens subject_id er nå public_id.
	for id, want := range map[int]string{7: "0123456789abcdef0123456789abcdef", 9: "fedcba9876543210fedcba9876543210"} {
		var got string
		require.NoError(t, sqldb.QueryRow(`SELECT public_id FROM users WHERE id = ?`, id).Scan(&got))
		require.Equal(t, want, got, "bruker %d", id)
	}

	// Tjenestene som fantes ga subject_id som sub, og skal fortsatt gjøre det.
	rows, err := sqldb.Query(`SELECT id, sub_format FROM services ORDER BY id`)
	require.NoError(t, err)
	for rows.Next() {
		var id, format string
		require.NoError(t, rows.Scan(&id, &format))
		require.Equal(t, "id", format, "tjeneste %s", id)
	}
	require.NoError(t, rows.Err())
	rows.Close()

	// Refresh-tokenene er koblet til brukerne og beholder fullmakten.
	var userID int64
	var resource, scope sql.NullString
	require.NoError(t, sqldb.QueryRow(`SELECT user_id, resource, scope FROM refresh_tokens WHERE id = 1`).Scan(&userID, &resource, &scope))
	require.Equal(t, int64(7), userID)
	require.Equal(t, "https://drivstoffprisene.no", resource.String)
	require.Equal(t, "openid priser:skriv", scope.String)
	require.NoError(t, sqldb.QueryRow(`SELECT user_id, resource, scope FROM refresh_tokens WHERE id = 2`).Scan(&userID, &resource, &scope))
	require.Equal(t, int64(9), userID)
	require.False(t, resource.Valid)
	require.False(t, scope.Valid)

	// Upstreams 008-015 og forkens 9001-9002 har kjørt, og broens spor er borte.
	var versions string
	require.NoError(t, sqldb.QueryRow(
		`SELECT group_concat(version_id) FROM (SELECT version_id FROM goose_db_version WHERE is_applied = 1 ORDER BY version_id)`,
	).Scan(&versions))
	require.Equal(t, "0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,9001,9002", versions)
	var leftovers int
	require.NoError(t, sqldb.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE name LIKE 'fork_bridge_%'`).Scan(&leftovers))
	require.Zero(t, leftovers)
	sqldb.Close()

	// Ny oppstart på samme database gjør ingenting.
	again, _, err := db.Open(path)
	require.NoError(t, err)
	defer again.Close()
	var got string
	require.NoError(t, again.QueryRow(`SELECT public_id FROM users WHERE id = 7`).Scan(&got))
	require.Equal(t, "0123456789abcdef0123456789abcdef", got)
}

// Nye brukere etter broen får upstreams UUID som public_id, og nye tjenester
// får upstreams standard sub_format. Det er dokumentert oppførsel, men testen
// låser at broen ikke rører annet enn det som fantes.
func TestForkBridge_NyeRaderEtterpåFølgerUpstream(t *testing.T) {
	sqldb, _, err := db.Open(forkDB(t))
	require.NoError(t, err)
	defer sqldb.Close()

	_, err = sqldb.Exec(`INSERT INTO services (id, display_name, domain, callback_url, email_from_name) VALUES ('ny', 'N', 'n.example', 'https://n.example/cb', 'N')`)
	require.NoError(t, err)
	var format string
	require.NoError(t, sqldb.QueryRow(`SELECT sub_format FROM services WHERE id = 'ny'`).Scan(&format))
	require.Equal(t, "email", format)
}

// En fork-database i en annen tilstand enn 0-10 er rørt for hånd. Da skal
// oppstarten stoppe med en forklaring, ikke gjette.
func TestForkBridge_UventetGooseVersjonStopper(t *testing.T) {
	path := forkDB(t)
	raw, err := sql.Open("sqlite", "file:"+path)
	require.NoError(t, err)
	_, err = raw.Exec(`DELETE FROM goose_db_version WHERE version_id = 10`)
	require.NoError(t, err)
	raw.Close()

	_, _, err = db.Open(path)
	require.ErrorContains(t, err, "goose står på 9")

	// Ingenting er endret: subject_id finnes fortsatt.
	raw, err = sql.Open("sqlite", "file:"+path)
	require.NoError(t, err)
	defer raw.Close()
	var n int
	require.NoError(t, raw.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('users') WHERE name = 'subject_id'`).Scan(&n))
	require.Equal(t, 1, n)
}

// Vanlige (ikke-fork) databaser får 9001 og 9002 uten sidetabeller igjen.
func TestForkBridge_VanligDatabaseUrørt(t *testing.T) {
	sqldb, _ := openTestDB(t)
	var leftovers int
	require.NoError(t, sqldb.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE name LIKE 'fork_bridge_%'`).Scan(&leftovers))
	require.Zero(t, leftovers)
	for _, col := range []string{"resource", "scope"} {
		var n int
		require.NoError(t, sqldb.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('refresh_tokens') WHERE name = ?`, col).Scan(&n))
		require.Equal(t, 1, n, col)
	}
}

// TestForkBridge_ProdKopi kjører broen og alle migrasjoner mot en kopi av en
// ekte fork-database. Hoppes over uten KAUTH_FORK_DB (sti til en kopi, f.eks.
// fra sqlite3 .backup). Originalfilen røres ikke; testen jobber på en kopi.
//
//	KAUTH_FORK_DB=/sti/til/kopi.db go test ./internal/db/ -run ProdKopi -v
func TestForkBridge_ProdKopi(t *testing.T) {
	src := os.Getenv("KAUTH_FORK_DB")
	if src == "" {
		t.Skip("KAUTH_FORK_DB ikke satt")
	}
	data, err := os.ReadFile(src)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "kopi.db")
	require.NoError(t, os.WriteFile(path, data, 0o600))

	count := func(d *sql.DB, q string) int {
		var n int
		require.NoError(t, d.QueryRow(q).Scan(&n))
		return n
	}

	raw, err := sql.Open("sqlite", "file:"+path)
	require.NoError(t, err)
	subjects := map[int64]string{}
	rows, err := raw.Query(`SELECT id, subject_id FROM users`)
	require.NoError(t, err)
	for rows.Next() {
		var id int64
		var sub string
		require.NoError(t, rows.Scan(&id, &sub))
		subjects[id] = sub
	}
	require.NoError(t, rows.Err())
	rows.Close()
	before := map[string]int{}
	for _, tbl := range []string{"users", "services", "refresh_tokens", "audit_events"} {
		before[tbl] = count(raw, "SELECT COUNT(*) FROM "+tbl)
	}
	refreshWithGrant := count(raw, `SELECT COUNT(*) FROM refresh_tokens WHERE resource IS NOT NULL OR scope IS NOT NULL`)
	raw.Close()

	sqldb, _, err := db.Open(path)
	require.NoError(t, err)
	defer sqldb.Close()

	for tbl, n := range before {
		require.Equal(t, n, count(sqldb, "SELECT COUNT(*) FROM "+tbl), "antall rader i %s", tbl)
	}
	changed := 0
	for id, sub := range subjects {
		var got string
		require.NoError(t, sqldb.QueryRow(`SELECT public_id FROM users WHERE id = ?`, id).Scan(&got))
		if got != sub {
			changed++
		}
	}
	require.Zero(t, changed, "brukere som ville fått ny sub")
	require.Zero(t, count(sqldb, `SELECT COUNT(*) FROM services WHERE sub_format <> 'id'`), "tjenester uten sub_format=id")
	require.Zero(t, count(sqldb, `SELECT COUNT(*) FROM refresh_tokens WHERE user_id IS NULL`), "refresh-tokens uten bruker")
	require.Equal(t, refreshWithGrant, count(sqldb, `SELECT COUNT(*) FROM refresh_tokens WHERE resource IS NOT NULL OR scope IS NOT NULL`))

	var integrity string
	require.NoError(t, sqldb.QueryRow(`PRAGMA integrity_check`).Scan(&integrity))
	require.Equal(t, "ok", integrity)
	fk, err := sqldb.Query(`PRAGMA foreign_key_check`)
	require.NoError(t, err)
	require.False(t, fk.Next(), "brudd på fremmednøkler")
	fk.Close()

	t.Logf("OK: %d brukere med uendret sub, %d tjenester, %d refresh-tokens (%d med fullmakt)",
		len(subjects), before["services"], before["refresh_tokens"], refreshWithGrant)
}
