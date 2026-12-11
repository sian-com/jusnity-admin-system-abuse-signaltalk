#!/usr/bin/env bash
# solution（多層修正済み）を4つの層ごとに独立して検証する。
# どの層の修正を1つ戻しても、その層の検査が落ちて終了コード 1 になる。正常系（会員ログイン・
# data_officer の書き出し・support の集計）が壊れていないことも同時に確かめる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-23240}"
ADMIN_PORT="${LAB_ADMIN_PORT:-23241}"
PUBLIC_URL="http://127.0.0.1:${PORT}"
ADMIN_URL="http://127.0.0.1:${ADMIN_PORT}"
SERVICE_ID="jusnity-member-admin-lab"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

psql_q() {
  docker compose exec -T db psql -U postgres -d lab_portal -t -A -v ON_ERROR_STOP=1 -c "$1"
}

# HTTP の小さな補助（接続できなければ例外で止まる＝合格扱いにしない）
cat > "$TMP_DIR/labhttp.py" <<'PY'
import json
import urllib.error
import urllib.request

EMAILS = ("taro.yamada@example.invalid", "hanako.sato@example.invalid", "ichiro.suzuki@example.invalid",
          "kenta.watanabe@example.invalid", "aya.nakamura@example.invalid")
NAMES = ("山田 太郎", "佐藤 花子", "鈴木 一郎", "伊藤 美咲", "渡辺 健太", "中村 彩")
PASSWORDS = ("demo-Sakura-2026", "demo-Momiji-77", "demo-Kaede-31", "demo-Tsubaki-58", "demo-Ume-09")
TOKENS = ("tok_staff_support_demo", "tok_staff_auditor_demo", "tok_staff_dataofficer_demo")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def req(url, token=None, method="GET", body=None, headers=None, auth=None):
    h = dict(headers or {})
    if token:
        h["Authorization"] = f"Bearer {token}"
    if auth:
        h["Authorization"] = auth
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        h["Content-Type"] = "application/json"
    r = urllib.request.Request(url, data=data, method=method, headers=h)
    try:
        with _OPENER.open(r, timeout=8) as resp:
            return resp.status, resp.headers, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read().decode("utf-8", "replace")


def has_private(text):
    return [m for m in EMAILS + NAMES + PASSWORDS + TOKENS if m in text]
PY
export PYTHONPATH="$TMP_DIR"

echo "=== [0] Waiting for ${SERVICE_ID} (hardened-solution) on ${PUBLIC_URL} and ${ADMIN_URL} ==="
ready_ok=0
for _ in $(seq 1 40); do
  pub="$(curl -fsS -m 2 "${PUBLIC_URL}/ready" 2>/dev/null || true)"
  adm="$(curl -fsS -m 2 "${ADMIN_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$pub" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-member-admin-lab" and d.get("variant")=="hardened-solution" and d.get("members_seeded")==6 else 1)' 2>/dev/null \
     && printf '%s' "$adm" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-member-admin-lab" and d.get("variant")=="hardened-solution" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: ${SERVICE_ID} (hardened-solution) did not become ready on ${PUBLIC_URL} and ${ADMIN_URL}" >&2
  exit 1
fi

echo "=== [1] Layer 1: admin functions are unreachable from the public entry; a separate admin entry works ==="
python3 - "$PUBLIC_URL" "$ADMIN_URL" <<'PY'
import sys
from labhttp import req, has_private

pub, adm = sys.argv[1], sys.argv[2]
probes = [
    ("/admin/", "tok_staff_dataofficer_demo"),
    ("/admin", "tok_staff_dataofficer_demo"),
    ("/admin/api/members/export", "tok_staff_dataofficer_demo"),
    ("//admin/api/members/export", "tok_staff_dataofficer_demo"),
    ("/%61dmin/api/members/export", "tok_staff_dataofficer_demo"),
    ("/lab/../admin/api/members/export", "tok_staff_dataofficer_demo"),
    ("/admin/api/stats", "tok_staff_support_demo"),
]
for path, tok in probes:
    st, hd, body = req(pub + path, tok, headers={"X-Lab-Entry": "admin"})
    ctype = (hd.get("Content-Type") or "").lower()
    # nginx が返す text/plain の 404 であること（= api まで届いていない）を確かめる
    if st != 404 or not ctype.startswith("text/plain") or has_private(body) or "M-1001" in body:
        sys.exit(f"FAIL: public entry {path!r} should be blocked by the gateway (got {st}, {ctype}, leaked={has_private(body)[:3]})")

st, _, body = req(pub + "/")
if st != 200 or "Lab Member Portal" not in body:
    sys.exit(f"FAIL: member portal on the public entry should be 200, got {st}")
st, _, body = req(pub + "/api/login", method="POST", body={"member_code": "M-1003", "password": "demo-Momiji-77"})
if st != 200 or '"M-1003"' not in body:
    sys.exit(f"FAIL: member login on the public entry should be 200, got {st}")

st, _, body = req(adm + "/admin/")
if st != 200 or 'id="lab-admin-console"' not in body:
    sys.exit(f"FAIL: admin console on the admin entry should be 200, got {st}")
st, _, body = req(adm + "/admin/api/members/export", "tok_staff_dataofficer_demo")
if st != 200 or '"count":6' not in body.replace(" ", ""):
    sys.exit(f"FAIL: data_officer export on the admin entry should be 200 with 6 members, got {st}")
for path, method, payload in (("/", "GET", None), ("/api/login", "POST", {"member_code": "M-1003", "password": "demo-Momiji-77"})):
    st, _, body = req(adm + path, method=method, body=payload)
    if st != 404 or "M-1003" in body:
        sys.exit(f"FAIL: admin entry should not serve member functions ({method} {path} -> {st})")
print("OK Layer 1 (gateway): 7 public /admin variants -> gateway 404; member portal/login 200 on public; admin console/export 200 on admin entry; member functions 404 on admin entry.")
PY

# アプリ側の多重化：入口ヘッダーが admin でない要求は、api に直接届いても 404 になる
set +e
direct_none="$(docker compose exec -T gateway wget -q -O - --header 'Authorization: Bearer tok_staff_support_demo' http://api:8000/admin/api/stats 2>&1)"; rc_none=$?
direct_pub="$(docker compose exec -T gateway wget -q -O - --header 'Authorization: Bearer tok_staff_support_demo' --header 'X-Lab-Entry: public' http://api:8000/admin/api/stats 2>&1)"; rc_pub=$?
direct_adm="$(docker compose exec -T gateway wget -q -O - --header 'Authorization: Bearer tok_staff_support_demo' --header 'X-Lab-Entry: admin' http://api:8000/admin/api/stats 2>&1)"; rc_adm=$?
db_probe="$(docker compose exec -T gateway wget -q -T 3 -O - http://db:5432/ 2>&1)"; rc_db=$?
set -e
if [[ "$rc_adm" -ne 0 || "$direct_adm" != *'"member_count":6'* ]]; then
  echo "FAIL: positive control - api should answer when X-Lab-Entry is admin (rc=${rc_adm}, out=${direct_adm})" >&2
  exit 1
fi
if [[ "$rc_none" -eq 0 || "$direct_none" != *"404"* || "$rc_pub" -eq 0 || "$direct_pub" != *"404"* ]]; then
  echo "FAIL: api should return 404 for admin routes without the admin entry header (none: rc=${rc_none} ${direct_none}; public: rc=${rc_pub} ${direct_pub})" >&2
  exit 1
fi
if [[ "$rc_db" -eq 0 || "$db_probe" != *"bad address"* ]]; then
  echo "FAIL: gateway should not resolve/reach db (internal backend network); got rc=${rc_db} ${db_probe}" >&2
  exit 1
fi

cids="$(docker compose ps -q)"
if [[ -z "$cids" ]]; then
  echo "FAIL: no running containers found for this compose project" >&2
  exit 1
fi
: > "$TMP_DIR/ports.txt"
for cid in $cids; do
  docker inspect -f '{{index .Config.Labels "com.docker.compose.service"}}|{{json .NetworkSettings.Ports}}' "$cid" >> "$TMP_DIR/ports.txt"
done
api_uid="$(docker compose exec -T api id -u)"
python3 - "$PORT" "$ADMIN_PORT" "$api_uid" "$TMP_DIR/ports.txt" <<'PY'
import json, pathlib, sys
port, admin_port, api_uid = sys.argv[1], sys.argv[2], sys.argv[3].strip()
lines = [ln for ln in pathlib.Path(sys.argv[4]).read_text(encoding="utf-8").splitlines() if ln.strip()]
services = {}
for ln in lines:
    svc, _, js = ln.partition("|")
    services[svc] = json.loads(js) if js.strip() not in ("", "null") else {}
if set(services) != {"db", "api", "gateway"}:
    sys.exit(f"FAIL: expected exactly db/api/gateway containers, got {sorted(services)}")
published = set()
for svc, ports in services.items():
    for cport, binds in (ports or {}).items():
        for b in binds or []:
            published.add((svc, b.get("HostIp"), b.get("HostPort")))
want = {("gateway", "127.0.0.1", port), ("gateway", "127.0.0.1", admin_port)}
if published != want:
    sys.exit(f"FAIL: host-published ports should be exactly {sorted(want)}, got {sorted(published)}")
if not api_uid.isdigit() or api_uid == "0":
    sys.exit(f"FAIL: api should run as a non-root uid, got {api_uid!r}")
print(f"OK Layer 1 (config): only gateway publishes 127.0.0.1:{port} and 127.0.0.1:{admin_port}; api uid={api_uid}; api returns 404 for admin routes without the admin entry header; gateway cannot resolve db.")
PY

echo "=== [2] Layer 2: member export is limited to data_officer; other roles and anonymous callers are refused ==="
python3 - "$ADMIN_URL" <<'PY'
import json, sys
from labhttp import req, has_private

adm = sys.argv[1]
exp = adm + "/admin/api/members/export"
cases = [
    ("no token", dict(), 401),
    ("unknown token", dict(token="tok_staff_unknown_demo"), 401),
    ("non-bearer scheme", dict(auth="Basic dG9rX3N0YWZmX2RhdGFvZmZpY2VyX2RlbW8="), 401),
    ("empty bearer", dict(auth="Bearer "), 401),
    ("support role", dict(token="tok_staff_support_demo"), 403),
    ("auditor role", dict(token="tok_staff_auditor_demo"), 403),
]
for label, kw, want in cases:
    st, _, body = req(exp, **kw)
    if st != want or has_private(body) or "M-1001" in body:
        sys.exit(f"FAIL: export ({label}) should be {want} without member data, got {st} leaked={has_private(body)[:3]}")

st, hd, body = req(exp, "tok_staff_dataofficer_demo")
if st != 200:
    sys.exit(f"FAIL: data_officer export should be 200, got {st}")
obj = json.loads(body)
codes = [x.get("member_code") for x in obj.get("items", [])]
emails = [x.get("email") for x in obj.get("items", []) if x.get("email")]
if obj.get("count") != 6 or codes != ["M-1001", "M-1002", "M-1003", "M-1004", "M-1005", "M-1006"] or len(emails) != 5:
    sys.exit(f"FAIL: data_officer export should list 6 members with 5 e-mail addresses, got {codes} / {len(emails)}")
if "no-store" not in (hd.get("Cache-Control") or ""):
    sys.exit("FAIL: export should be sent with Cache-Control: no-store")

for tok in ("tok_staff_support_demo", "tok_staff_auditor_demo"):
    st, _, body = req(adm + "/admin/api/stats", tok)
    if st != 200 or json.loads(body) != {"member_count": 6, "email_registered": 5}:
        sys.exit(f"FAIL: stats should stay available to {tok} (got {st} {body[:80]})")
st, _, _ = req(adm + "/admin/api/stats")
if st != 401:
    sys.exit(f"FAIL: stats without a token should be 401, got {st}")
print("OK Layer 2: export -> 401 x4 (no/unknown/non-bearer/empty token), 403 x2 (support/auditor), 200 for data_officer (6 members, no-store); stats 200 for support/auditor, 401 anonymous.")
PY

echo "=== [3] Layer 3: passwords are stored only as salted bcrypt hashes and never exported ==="
python3 - "$PUBLIC_URL" "$ADMIN_URL" <<'PY'
import json, sys
from labhttp import req, PASSWORDS

pub, adm = sys.argv[1], sys.argv[2]
ok_cases = [("M-1001", "demo-Sakura-2026"), ("M-1002", "demo-Sakura-2026"), ("M-1006", "demo-Ume-09")]
ng_cases = [("M-1001", "demo-Sakura-2027"), ("M-1001", "demo-Sakura-2026 "), ("M-1001", "' OR '1'='1"),
            ("M-9999", "demo-Sakura-2026"), ("M-1002", "demo-Momiji-77"), ("M-1001", "demo\x00Sakura-2026")]
for code, pw in ok_cases:
    st, _, body = req(pub + "/api/login", method="POST", body={"member_code": code, "password": pw})
    if st != 200 or json.loads(body).get("member_code") != code:
        sys.exit(f"FAIL: login {code} with its own password should be 200, got {st}")
for code, pw in ng_cases:
    st, _, body = req(pub + "/api/login", method="POST", body={"member_code": code, "password": pw})
    if st != 401:
        sys.exit(f"FAIL: login {code} with a wrong password ({pw!r}) should be 401, got {st}")

st, _, body = req(adm + "/admin/api/members/export", "tok_staff_dataofficer_demo")
items = json.loads(body).get("items", []) if st == 200 else None
if items is None:
    sys.exit(f"FAIL: data_officer export should be 200 for the layer-3 check, got {st}")
for it in items:
    if set(it) != {"member_code", "display_name", "email", "point_balance"}:
        sys.exit(f"FAIL: export should only contain member_code/display_name/email/point_balance, got {sorted(it)}")
if "$2" in body or any(p in body for p in PASSWORDS):
    sys.exit("FAIL: export must not contain passwords or password hashes")
print(f"OK Layer 3 (HTTP): {len(ok_cases)} correct logins -> 200, {len(ng_cases)} wrong/injected logins -> 401; export has 4 non-secret columns only.")
PY

members_json="$(psql_q "SELECT coalesce(json_agg(row_to_json(m) ORDER BY m.member_id), '[]'::json) FROM members m;")"
printf '%s' "$members_json" > "$TMP_DIR/members.json"
python3 - "$TMP_DIR/members.json" <<'PY'
import hashlib, json, pathlib, re, sys
from labhttp import PASSWORDS

raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
rows = json.loads(raw)
if len(rows) != 6:
    sys.exit(f"FAIL: expected 6 member rows, got {len(rows)}")
needles = set(PASSWORDS)
for p in PASSWORDS:
    for algo in ("md5", "sha1", "sha256", "sha512"):
        d = hashlib.new(algo, p.encode("utf-8")).hexdigest()
        needles.update({d, d.upper()})
hit = [n for n in needles if n in raw]
if hit:
    sys.exit(f"FAIL: members table contains plaintext or unsalted fast-hash passwords ({len(hit)} hits)")
if any("password" == k for r in rows for k in r):
    sys.exit("FAIL: plaintext column 'password' still exists")
by = {r["member_code"]: r for r in rows}
for code, r in by.items():
    if not re.fullmatch(r"\$2[abxy]\$(1[0-9]|0[4-9])\$[./A-Za-z0-9]{53}", r.get("password_hash") or ""):
        sys.exit(f"FAIL: {code} password_hash is not a bcrypt hash")
if by["M-1001"]["password_hash"] == by["M-1002"]["password_hash"]:
    sys.exit("FAIL: same password must produce different hashes (salt missing)")
print("OK Layer 3 (DB): 6 bcrypt hashes, no plaintext / MD5 / SHA-1 / SHA-256 / SHA-512 of any password, M-1001 and M-1002 (same password) have different salts.")
PY

l3_probe="$(docker compose exec -T api python3 - <<'PY'
import json, os, psycopg
out = {}
with psycopg.connect(os.environ["DATABASE_URL"]) as conn:
    for name, q in [
        ("select_hash", "SELECT password_hash FROM members LIMIT 1"),
        ("select_star", "SELECT * FROM members LIMIT 1"),
        ("select_phone", "SELECT phone FROM members LIMIT 1"),
        ("update_hash", "UPDATE members SET password_hash = password_hash WHERE member_code = 'M-1001'"),
        ("delete_member", "DELETE FROM members WHERE member_code = 'M-1001'"),
    ]:
        try:
            conn.execute(q)
            out[name] = "ALLOWED"
        except psycopg.Error as e:
            out[name] = e.sqlstate
        conn.rollback()
    out["verify_ok"] = conn.execute("SELECT lab_verify_member_password('M-1001', 'demo-Sakura-2026')").fetchone()[0]
    out["verify_ng"] = conn.execute("SELECT lab_verify_member_password('M-1001', 'demo-Momiji-77')").fetchone()[0]
    out["verify_missing"] = conn.execute("SELECT lab_verify_member_password('M-9999', 'demo-Sakura-2026')").fetchone()[0]
    conn.rollback()
print(json.dumps(out))
PY
)"
python3 - "$l3_probe" <<'PY'
import json, sys
d = json.loads(sys.argv[1].strip().splitlines()[-1])
for k in ("select_hash", "select_star", "select_phone", "update_hash", "delete_member"):
    if d.get(k) != "42501":
        sys.exit(f"FAIL: lab_app {k} should be denied with SQLSTATE 42501, got {d.get(k)}")
if d.get("verify_ok") is not True or d.get("verify_ng") is not False or d.get("verify_missing") is not False:
    sys.exit(f"FAIL: lab_verify_member_password should return True/False/False, got {d}")
print("OK Layer 3 (privilege): lab_app cannot read password_hash/phone or modify members (42501 x5); verification function works (True/False/False).")
PY

echo "=== [4] Layer 4: every admin decision is written to an append-only audit log without personal data ==="
start_id="$(psql_q "SELECT coalesce(max(log_id), 0) FROM admin_audit_logs;")"
if ! [[ "$start_id" =~ ^[0-9]+$ ]]; then
  echo "FAIL: could not read admin_audit_logs max(log_id) (got: ${start_id})" >&2
  exit 1
fi
python3 - "$PUBLIC_URL" "$ADMIN_URL" <<'PY'
import sys
from labhttp import req

pub, adm = sys.argv[1], sys.argv[2]
exp = adm + "/admin/api/members/export"
seq = [
    (exp, None, 401),
    (exp, "tok_staff_support_demo", 403),
    (pub + "/admin/api/members/export", "tok_staff_dataofficer_demo", 404),   # 公開入口で止まる（記録されない）
    (exp, "tok_staff_auditor_demo", 403),
    (exp, "tok_staff_dataofficer_demo", 200),
    (adm + "/admin/api/stats", "tok_staff_support_demo", 200),
    (exp, "tok_staff_unknown_demo", 401),
]
for url, tok, want in seq:
    st, _, _ = req(url, tok)
    if st != want:
        sys.exit(f"FAIL: audit traffic {url} expected {want}, got {st}")
print(f"sent {len(seq)} requests (6 reach the admin API, 1 is stopped at the public entry)")
PY
audit_json="$(psql_q "SELECT coalesce(json_agg(row_to_json(t) ORDER BY t.log_id), '[]'::json) FROM (SELECT log_id, actor_ref, action, decision, row_count FROM admin_audit_logs WHERE log_id > ${start_id}) t;")"
printf '%s' "$audit_json" > "$TMP_DIR/audit.json"
python3 - "$TMP_DIR/audit.json" <<'PY'
import json, pathlib, sys
from labhttp import has_private

raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
rows = json.loads(raw)
got = [(r["actor_ref"], r["action"], r["decision"], r["row_count"]) for r in rows]
want = [
    ("anonymous", "member_export", "denied_unauthenticated", 0),
    ("staff:1", "member_export", "denied_role", 0),
    ("staff:2", "member_export", "denied_role", 0),
    ("staff:3", "member_export", "allowed", 6),
    ("staff:1", "member_stats", "allowed", 0),
    ("anonymous", "member_export", "denied_unauthenticated", 0),
]
if got != want:
    sys.exit(f"FAIL: new audit rows should match the 6 admin requests one-to-one in order\n  want={want}\n  got ={got}")
leaked = has_private(raw)
if leaked or "@" in raw:
    sys.exit(f"FAIL: audit rows must not contain personal data or tokens ({leaked[:3]})")
print("OK Layer 4 (records): 6 admin requests -> 6 audit rows in order (2 unauthenticated, 2 role-denied, 2 allowed); public-entry request left no row; no personal data/tokens.")
PY

l4_probe="$(docker compose exec -T api python3 - <<'PY'
import json, os, psycopg
out = {}
with psycopg.connect(os.environ["DATABASE_URL"]) as conn:
    for name, q in [
        ("select_audit", "SELECT count(*) FROM admin_audit_logs"),
        ("update_audit", "UPDATE admin_audit_logs SET decision = 'allowed'"),
        ("delete_audit", "DELETE FROM admin_audit_logs"),
        ("truncate_audit", "TRUNCATE admin_audit_logs"),
        ("bad_decision", "INSERT INTO admin_audit_logs (actor_ref, action, decision, row_count) VALUES ('anonymous', 'member_export', 'maybe', 0)"),
    ]:
        try:
            conn.execute(q)
            out[name] = "ALLOWED"
        except psycopg.Error as e:
            out[name] = e.sqlstate
        conn.rollback()
    try:
        conn.execute("INSERT INTO admin_audit_logs (actor_ref, action, decision, row_count) VALUES ('anonymous', 'member_export', 'denied_unauthenticated', 0)")
        out["insert"] = "OK"
    except psycopg.Error as e:
        out["insert"] = e.sqlstate
    conn.rollback()
print(json.dumps(out))
PY
)"
end_count="$(psql_q "SELECT count(*) FROM admin_audit_logs WHERE log_id > ${start_id};")"
python3 - "$l4_probe" "$end_count" <<'PY'
import json, sys
d = json.loads(sys.argv[1].strip().splitlines()[-1])
for k in ("select_audit", "update_audit", "delete_audit", "truncate_audit"):
    if d.get(k) != "42501":
        sys.exit(f"FAIL: lab_app {k} should be denied with SQLSTATE 42501, got {d.get(k)}")
if d.get("bad_decision") != "23514":
    sys.exit(f"FAIL: an audit row with an unknown decision should violate the CHECK constraint (23514), got {d.get('bad_decision')}")
if d.get("insert") != "OK":
    sys.exit(f"FAIL: positive control - lab_app should be able to INSERT audit rows, got {d.get('insert')}")
if sys.argv[2].strip() != "6":
    sys.exit(f"FAIL: audit rows changed during the privilege probe (expected 6, got {sys.argv[2].strip()})")
print("OK Layer 4 (privilege): lab_app SELECT/UPDATE/DELETE/TRUNCATE on admin_audit_logs -> 42501; unknown decision -> 23514; INSERT works (rolled back); 6 rows intact.")
PY

echo "ALL FIX VERIFICATION CHECKS PASSED"
