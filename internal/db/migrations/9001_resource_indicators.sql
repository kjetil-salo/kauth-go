-- +goose Up

-- Forkens egne migrasjoner har nummer fra 9001, og db.go kjører goose med
-- WithAllowMissing. Da kan upstream (zral/kauth-go) fortsette å nummerere
-- 016, 017, ... uten at vi kolliderer igjen slik 008-010 gjorde: en ny
-- upstream-migrasjon med lavere nummer kjøres selv om 9001 allerede er kjørt.
-- Se Notater: 02-projects/kauth-sync-med-upstream.md.

-- RFC 8707 resource indicator. Klienten oppgir på /login hvilken
-- ressursserver access-tokenet skal brukes mot, og aud settes til den i
-- stedet for client_id. Uten dette må en ressursserver godta et token med
-- aud=<klienten selv>, uten bevis på at tokenet var ment for nettopp den.
-- Verdien bæres fra /login til /token gjennom koden, så den ikke kan byttes
-- ut i innløsningssteget. NULL = ingen ressurs oppgitt, uendret oppførsel.
ALTER TABLE authorization_codes ADD COLUMN resource TEXT;

-- Et access-token fra refresh-grant må bære samme aud og scope som det
-- første tokenet i familien. Ellers lever en delegert fullmakt bare til
-- første fornyelse. Verdiene arves gjennom rotasjonen fra raden, aldri fra
-- request-en, så en fornyelse kan ikke utvide fullmakten.
ALTER TABLE refresh_tokens ADD COLUMN resource TEXT;
ALTER TABLE refresh_tokens ADD COLUMN scope TEXT;

-- +goose Down
ALTER TABLE refresh_tokens DROP COLUMN scope;
ALTER TABLE refresh_tokens DROP COLUMN resource;
ALTER TABLE authorization_codes DROP COLUMN resource;
