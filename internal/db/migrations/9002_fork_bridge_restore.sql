-- +goose Up

-- Andre halvdel av fork-broen (internal/db/forkbridge.go). På en database
-- som kom fra forken har broen lagt verdiene upstreams 008-010 ville kastet
-- i fork_bridge_*. Her legges de tilbake. På alle andre databaser er
-- sidetabellene tomme, og migrasjonen gjør ingenting.
CREATE TABLE IF NOT EXISTS fork_bridge_subject (
    user_id    INTEGER PRIMARY KEY,
    subject_id TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS fork_bridge_refresh (
    refresh_id INTEGER PRIMARY KEY,
    resource   TEXT,
    scope      TEXT
);
CREATE TABLE IF NOT EXISTS fork_bridge_services (service_id TEXT PRIMARY KEY);

-- Forken satte sub = subject_id for alle tjenester. Ressursservere har
-- knyttet rader til den verdien (drivstoffprisene knytter delegerte brukere
-- til sub), så den må overleve som upstreams public_id, og tjenestene må få
-- sub_format=id. Upstreams 010 har allerede gitt alle en ny tilfeldig
-- public_id; den byttes ut her. Formatet skiller seg (32 hex mot UUID), men
-- public_id er en opak streng og valideres ikke.
UPDATE users
SET public_id = (SELECT b.subject_id FROM fork_bridge_subject b WHERE b.user_id = users.id)
WHERE id IN (SELECT user_id FROM fork_bridge_subject);

UPDATE services SET sub_format = 'id'
WHERE id IN (SELECT service_id FROM fork_bridge_services);

UPDATE refresh_tokens
SET resource = (SELECT b.resource FROM fork_bridge_refresh b WHERE b.refresh_id = refresh_tokens.id),
    scope    = (SELECT b.scope    FROM fork_bridge_refresh b WHERE b.refresh_id = refresh_tokens.id)
WHERE id IN (SELECT refresh_id FROM fork_bridge_refresh);

-- Vakt: hver lagret subject_id skal nå stå som public_id på samme bruker.
-- Et avvik betyr at noen ville fått ny sub, og da skal migrasjonen feile
-- (og rulles tilbake) heller enn å fullføre.
CREATE TEMP TABLE _guard_9002 (n INTEGER CHECK (n = 0));
INSERT INTO _guard_9002
SELECT count(*) FROM fork_bridge_subject b
LEFT JOIN users u ON u.id = b.user_id
WHERE u.public_id IS NOT b.subject_id;
DROP TABLE _guard_9002;

DROP TABLE fork_bridge_subject;
DROP TABLE fork_bridge_refresh;
DROP TABLE fork_bridge_services;

-- +goose Down
-- Ikke reverserbar: subject_id-verdiene er nå public_id, og forkens skjema
-- finnes ikke lenger. Tilbake krever en kopi av databasen fra før.
SELECT 1;
