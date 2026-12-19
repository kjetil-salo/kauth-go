"""Ende-til-ende-innlogging mot en lokal kauth på en KOPI av en fork-database
(kun i forken, for sync med upstream). Bygger ikke selv: kjør
`go build -o <dir>/kauth ./cmd/kauth` og lag priv.pem/pub.pem i <dir> først.
Skriver aldri ut e-postadresser eller tokens, bare om claims stemmer.

Bruk: KAUTH_LOGINTEST_DIR=<dir> python3 -I scripts/fork-logintest.py <kauth-ksalo|kauth-drivstoff> <kopi.db>"""
import base64, hashlib, http.cookiejar, json, os, re, secrets, shutil, sqlite3
import subprocess, sys, time, urllib.parse, urllib.request

R = os.environ["KAUTH_LOGINTEST_DIR"]
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
inst, src = sys.argv[1], sys.argv[2]
PORT = 8199 if inst == "kauth-ksalo" else 8198
BASE = f"http://localhost:{PORT}"
db = f"{R}/{inst}.db"
shutil.copyfile(src, db)

# Fasit fra kopien FØR migrering: subject_id per bruker.
con = sqlite3.connect(db)
users = con.execute("SELECT id, email, subject_id FROM users WHERE deactivated_at IS NULL ORDER BY id").fetchall()
services = {r[0]: r[1] for r in con.execute("SELECT id, callback_url FROM services")}
con.close()
user_id, email, subject = users[0]

env = {
    "PATH": os.environ["PATH"], "HOME": os.environ["HOME"],
    "KAUTH_DB_PATH": db, "KAUTH_ISSUER": BASE, "KAUTH_BASE_URL": BASE,
    "KAUTH_HTTP_PORT": str(PORT), "KAUTH_HTTP_ADDR": "127.0.0.1",
    "KAUTH_PRIVATE_KEY_PATH": f"{R}/priv.pem", "KAUTH_PUBLIC_KEY_PATH": f"{R}/pub.pem",
    "KAUTH_OIDC_STATE_SECRET": base64.b64encode(os.urandom(48)).decode(),
    "KAUTH_SMTP_MOCK": "true", "KAUTH_INSECURE_COOKIES": "true",
    "KAUTH_PASSWORD_LOGIN_ENABLED": "true", "KAUTH_LOG_LEVEL": "info",
    "KAUTH_EXTRA_SCOPES": "priser:skriv" if inst == "kauth-drivstoff" else "",
}
log = open(f"{R}/server-{inst}.log", "w")
srv = subprocess.Popen([f"{R}/kauth"], cwd=REPO, env=env, stdout=log, stderr=subprocess.STDOUT)
results = []


def check(name, ok, detail=""):
    results.append(ok)
    print(("OK   " if ok else "FEIL ") + name + (f"  ({detail})" if detail and not ok else ""))


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def client():
    jar = http.cookiejar.CookieJar()
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), NoRedirect)


def req(op, url, data=None, origin=False):
    r = urllib.request.Request(url, data=urllib.parse.urlencode(data).encode() if data is not None else None)
    if origin:
        r.add_header("Origin", BASE)
    try:
        resp = op.open(r, timeout=10)
        return resp.status, resp.headers, resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read().decode()


def jwt(tok, part=1):
    p = tok.split(".")[part]
    return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))


def magic_login(op, service):
    """Ber om magic link, leser lenken fra mock-loggen og løser den inn.
    Returnerer Location fra siste redirect før klienten."""
    st, _, _ = req(op, f"{BASE}/magic-login", {"email": email, "service": service}, origin=True)
    assert st in (200, 303), f"magic-login svarte {st}"
    link = None
    for _ in range(50):
        log.flush()
        m = re.findall(r"Link: (\S+)", open(f"{R}/server-{inst}.log").read())
        if m:
            link = m[-1]
            break
        time.sleep(0.1)
    assert link, "fant ingen magic link i loggen"
    open(f"{R}/server-{inst}.log", "a").write("\n[testskript: lenke brukt]\n")
    st0, _, _ = req(op, link)
    st, h, _ = req(op, link, {}, origin=True)
    loc = h.get("Location", "")
    # Følg interne redirects (/dispatch osv.) til vi treffer en ekstern adresse.
    for _ in range(5):
        if not loc.startswith("/") and not loc.startswith(BASE):
            break
        st, h, _ = req(op, urllib.parse.urljoin(BASE, loc))
        loc = h.get("Location", "")
    return loc


try:
    for _ in range(100):
        try:
            urllib.request.urlopen(f"{BASE}/.well-known/openid-configuration", timeout=1)
            break
        except Exception:
            time.sleep(0.1)
    st, _, body = req(client(), f"{BASE}/.well-known/openid-configuration")
    check("oppstart med bro og migreringer, discovery svarer", st == 200)
    if inst == "kauth-drivstoff":
        check("scopes_supported har priser:skriv", "priser:skriv" in json.loads(body)["scopes_supported"])

    after = sqlite3.connect(db)
    changed = sum(1 for uid, _, sub in users
                  if after.execute("SELECT public_id FROM users WHERE id=?", (uid,)).fetchone()[0] != sub)
    check(f"public_id = gammel subject_id for alle {len(users)} aktive brukere", changed == 0, f"{changed} endret")
    after.close()

    # Vanlig innlogging (bespoke flyt) for hver tjeneste som ikke er Veivakt.
    for svc in [s for s in services if s != "veivakt"]:
        op = client()
        req(op, f"{BASE}/login?service={svc}")
        loc = magic_login(op, svc)
        q = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)
        primary = services[svc].split(",")[0].strip()
        tok = (q.get("token") or [""])[0]
        if not tok:
            check(f"{svc}: magic link gir token til callback", False, f"Location uten token, host={urllib.parse.urlparse(loc).netloc}")
            continue
        c = jwt(tok)
        check(f"{svc}: redirect til første callback_url", loc.startswith(primary))
        check(f"{svc}: sub uendret (gammel subject_id)", c.get("sub") == subject)
        check(f"{svc}: email-claim er brukerens", c.get("email") == email)
        check(f"{svc}: aud er tjenesten", c.get("aud") == [svc], str(c.get("aud")))
        rt = (urllib.parse.parse_qs(urllib.parse.urlparse(loc).fragment).get("rt") or [""])[0]
        check(f"{svc}: refresh-token i #rt", bool(rt))
        if rt:
            st, _, body = req(client(), f"{BASE}/token", {"grant_type": "refresh_token", "refresh_token": rt})
            ok = st == 200 and jwt(json.loads(body)["access_token"]).get("sub") == subject
            check(f"{svc}: refresh gir nytt token med samme sub", ok, f"status {st}")

    # Delegert flyt: Veivakt med resource mot drivstoffprisene.
    if "veivakt" in services:
        op = client()
        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        cb = services["veivakt"].split(",")[0].strip()
        params = {"response_type": "code", "client_id": "veivakt", "redirect_uri": cb, "state": "s1",
                  "nonce": "n1", "scope": "openid priser:skriv", "code_challenge": challenge,
                  "code_challenge_method": "S256", "resource": "https://drivstoffprisene.no"}
        st, _, _ = req(op, f"{BASE}/login?" + urllib.parse.urlencode(params))
        check("veivakt: /login godtar resource", st == 200, f"status {st}")
        loc = magic_login(op, "veivakt")
        q = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)
        code = (q.get("code") or [""])[0]
        check("veivakt: kode til redirect_uri med state", loc.startswith(cb) and bool(code) and q.get("state") == ["s1"])
        st, _, body = req(client(), f"{BASE}/token", {"grant_type": "authorization_code", "code": code,
                                                      "redirect_uri": cb, "client_id": "veivakt", "code_verifier": verifier})
        check("veivakt: /token svarer 200", st == 200, f"status {st}")
        b = json.loads(body)
        at = b["access_token"]
        c, hdr = jwt(at), jwt(at, 0)
        check("veivakt: aud = https://drivstoffprisene.no", c.get("aud") == ["https://drivstoffprisene.no"], str(c.get("aud")))
        check("veivakt: scope inneholder priser:skriv", "priser:skriv" in c.get("scope", "").split())
        check("veivakt: token_use=access og typ=at+jwt", c.get("token_use") == "access" and hdr.get("typ") == "at+jwt")
        check("veivakt: sub uendret (gammel subject_id)", c.get("sub") == subject)
        check("veivakt: id_token har aud=veivakt", jwt(b["id_token"]).get("aud") == ["veivakt"])
        rt = b["refresh_token"]
        for i in (1, 2):
            st, _, body = req(client(), f"{BASE}/token", {"grant_type": "refresh_token", "refresh_token": rt})
            b = json.loads(body) if st == 200 else {}
            c = jwt(b["access_token"]) if b else {}
            check(f"veivakt: refresh {i} beholder aud, scope og sub",
                  c.get("aud") == ["https://drivstoffprisene.no"] and "priser:skriv" in c.get("scope", "").split()
                  and c.get("sub") == subject, f"status {st}")
            rt = b.get("refresh_token", rt)
finally:
    srv.terminate()
    srv.wait(timeout=10)
    log.close()

print(f"\n{inst}: {sum(results)}/{len(results)} sjekker OK")
sys.exit(0 if all(results) else 1)
