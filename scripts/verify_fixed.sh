#!/usr/bin/env bash
# Verifies each of the four fixed layers independently, plus the normal paths that must keep working.
# Exit code 0 only when every check passed; any failed or unexpected result (including a failed
# `docker compose exec`) exits non-zero.
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-22340}"
DIRECT_PORT="${LAB_DIRECT_PORT:-22341}"
BASE_URL="http://127.0.0.1:${PORT}"
RUN_ID="v$(date +%s)${RANDOM}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d=={"service":"jusnity-patch-deadline-lab","variant":"hardened-solution","customers_seeded":6} else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
[[ "$ready_ok" -eq 1 ]] || fail "jusnity-patch-deadline-lab (hardened-solution) did not become ready on ${BASE_URL} (another service on this port?)"

# Python helper that runs INSIDE the api container and talks to the app on 127.0.0.1:8000,
# so layers 1, 2 and 4 are checked even though the public entrance no longer routes /bi/* and /ops/*.
read -r -d '' INNER_HELPER <<'PY' || true
import json, os, sys, urllib.error, urllib.parse, urllib.request
RUN_ID = os.environ["RUN_ID"]
ADMIN, ANALYST, TMP = "demo-key-admin-ops", "demo-key-analyst", "demo-key-tmp-sync"
SEED_TOTAL, SEED_ORDERS, SEED_CUSTOMERS = 33000, 8, 6

def call(method, path, token=None, body=None):
    headers = {}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request("http://127.0.0.1:8000" + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            raw = r.read().decode("utf-8")
            status = r.status
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        status = e.code
    try:
        return status, json.loads(raw), raw
    except ValueError:
        return status, None, raw

def fail(msg):
    print("FAIL: " + msg, file=sys.stderr)
    sys.exit(1)

def expect(label, got_status, want_status, got_body=None, want_body=None):
    if got_status != want_status:
        fail(f"{label}: expected HTTP {want_status}, got {got_status} body={got_body}")
    if want_body is not None and got_body != want_body:
        fail(f"{label}: expected body {want_body}, got {got_body}")

def app_db():
    import psycopg
    return psycopg.connect(os.environ["DATABASE_URL"], autocommit=True)
PY

inner() {
  { printf '%s\n' "$INNER_HELPER"; cat; } | docker compose exec -T -e RUN_ID="$RUN_ID" api python3 -
}

echo "=== [1] Layer 1: BI component patched to 2.4.1; setup API closed; normal account issuance works ==="
inner <<'PY'
st, body, _ = call("GET", "/bi/api/version")
expect("version", st, 200, body, {"engine": "lab_bi_engine", "version": "2.4.1"})

attempts = [
    ("no auth", "/bi/api/setup/admin", None),
    ("analyst key", "/bi/api/setup/admin", ANALYST),
    ("admin key", "/bi/api/setup/admin", ADMIN),
    ("force query", "/bi/api/setup/admin?force=true", None),
]
names = []
for i, (label, path, tok) in enumerate(attempts):
    name = f"setup_{RUN_ID}_{i}"
    names.append(name)
    st, body, raw = call("POST", path, tok, {"username": name})
    expect(f"setup ({label})", st, 403, body, {"detail": "setup_already_completed"})
    if "api_key" in raw:
        fail(f"setup ({label}) leaked an api_key")
with app_db() as conn:
    n = conn.execute("SELECT count(*) FROM lab_accounts WHERE username = ANY(%s)", (names,)).fetchone()[0]
if n != 0:
    fail(f"setup API created {n} account(s)")

new_user = f"analyst_{RUN_ID}"
st, body, _ = call("POST", "/bi/api/admin/accounts", ADMIN,
                   {"username": new_user, "role": "analyst", "owner_name": "分析担当 検証（架空）"})
expect("admin issues analyst account", st, 201)
if body.get("username") != new_user or body.get("role") != "analyst" or not str(body.get("api_key", "")).startswith("demo-key-"):
    fail(f"unexpected account issuance body {body}")
st, dash, _ = call("GET", "/bi/api/dashboards/sales", body["api_key"])
expect("new analyst key reads dashboard", st, 200, dash, {"order_count": SEED_ORDERS, "total_amount": SEED_TOTAL})
print("PASS [1]: lab_bi_engine 2.4.1; 4 setup attempts -> 403 with no account created; admin-issued analyst key works.")
PY

echo "=== [2] Layer 2: advisory intake validation, severity deadlines, owner, and boundary states ==="
inner <<'PY'
from datetime import datetime, timedelta, timezone

def parse(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))

def status_at(now):
    q = urllib.parse.quote(now.isoformat(), safe="")
    st, body, _ = call("GET", f"/ops/patch-status?now={q}", ADMIN)
    expect(f"patch-status now={now.isoformat()}", st, 200)
    return {x["advisory_id"]: x for x in body["items"]}

T = datetime(2026, 1, 5, 0, 0, 0, tzinfo=timezone(timedelta(hours=9)))
crit, high, low = f"LAB-ADV-{RUN_ID}-C", f"LAB-ADV-{RUN_ID}-H", f"LAB-ADV-{RUN_ID}-L"

# Rejected intake (each must be 4xx with a specific reason and never stored)
bad = [
    ("unknown severity", ADMIN, {"advisory_id": f"LAB-ADV-{RUN_ID}-X1", "component": "lab_bi_engine", "affected_below": "99.0.0", "severity": "urgent", "published_at": T.isoformat()}, 422, "unknown_severity"),
    ("missing severity", ADMIN, {"advisory_id": f"LAB-ADV-{RUN_ID}-X2", "component": "lab_bi_engine", "affected_below": "99.0.0", "published_at": T.isoformat()}, 422, "unknown_severity"),
    ("null published_at", ADMIN, {"advisory_id": f"LAB-ADV-{RUN_ID}-X3", "component": "lab_bi_engine", "affected_below": "99.0.0", "severity": "critical", "published_at": None}, 422, "published_at_required"),
    ("naive published_at", ADMIN, {"advisory_id": f"LAB-ADV-{RUN_ID}-X4", "component": "lab_bi_engine", "affected_below": "99.0.0", "severity": "critical", "published_at": "2026-01-05T00:00:00"}, 422, "published_at_required"),
    ("unknown component", ADMIN, {"advisory_id": f"LAB-ADV-{RUN_ID}-X5", "component": "lab_unknown", "affected_below": "99.0.0", "severity": "critical", "published_at": T.isoformat()}, 422, "unknown_component"),
    ("analyst key", ANALYST, {"advisory_id": f"LAB-ADV-{RUN_ID}-X6", "component": "lab_bi_engine", "affected_below": "99.0.0", "severity": "critical", "published_at": T.isoformat()}, 403, "admin_scope_required"),
]
for label, tok, payload, want, detail in bad:
    st, body, _ = call("POST", "/ops/advisories", tok, payload)
    expect(f"intake {label}", st, want, body, {"detail": detail})

# Accepted intake (normal path)
for adv_id, sev, below in ((crit, "critical", "99.0.0"), (high, "HIGH", "99.0.0"), (low, "low", "0.0.1")):
    st, body, _ = call("POST", "/ops/advisories", ADMIN, {"advisory_id": adv_id, "component": "lab_bi_engine", "affected_below": below, "severity": sev, "published_at": T.isoformat()})
    expect(f"intake {adv_id}", st, 201, body, {"advisory_id": adv_id})
st, body, _ = call("POST", "/ops/advisories", ADMIN, {"advisory_id": crit, "component": "lab_bi_engine", "affected_below": "99.0.0", "severity": "critical", "published_at": T.isoformat()})
expect("duplicate intake", st, 409, body, {"detail": "advisory_exists"})

checks = [
    (crit, T + timedelta(hours=72) - timedelta(seconds=1), "within_deadline"),
    (crit, T + timedelta(hours=72), "overdue"),
    (crit, T + timedelta(hours=73), "overdue"),
    (high, T + timedelta(hours=168) - timedelta(seconds=1), "within_deadline"),
    (high, T + timedelta(hours=168), "overdue"),
    (low, T + timedelta(hours=100000), "patched"),
]
for adv_id, now, want in checks:
    items = status_at(now)
    for x in bad:
        if x[2]["advisory_id"] in items:
            fail(f"rejected advisory {x[2]['advisory_id']} was stored")
    it = items.get(adv_id)
    if it is None:
        fail(f"{adv_id} missing from patch-status")
    if it["state"] != want:
        fail(f"{adv_id} at {now.isoformat()}: expected state {want}, got {it}")

items = status_at(T)
exp = {crit: (72, "security-lead", True), high: (168, "security-lead", True), low: (2160, "system-owner", False)}
for adv_id, (hours, owner, affected) in exp.items():
    it = items[adv_id]
    if it["deadline_at"] is None or parse(it["deadline_at"]) != T + timedelta(hours=hours):
        fail(f"{adv_id}: expected deadline {T + timedelta(hours=hours)}, got {it['deadline_at']}")
    if it["owner"] != owner or it["affected"] is not affected:
        fail(f"{adv_id}: expected owner={owner} affected={affected}, got {it}")
known = items.get("LAB-ADV-2026-0007")
if not known or known["state"] != "patched" or known["affected"] is not False or known["owner"] != "security-lead":
    fail(f"LAB-ADV-2026-0007 should be patched with an owner, got {known}")

st, body, _ = call("GET", "/ops/patch-status?now=not-a-date", ADMIN)
expect("invalid now", st, 422, body, {"detail": "invalid_now"})
st, body, _ = call("GET", "/ops/patch-status?now=2026-01-05T00%3A00%3A00", ADMIN)
expect("naive now", st, 422, body, {"detail": "invalid_now"})
st, body, _ = call("GET", "/ops/patch-status?now=not-a-date", None)
expect("unauth invalid now", st, 401, body, {"detail": "authentication_required"})
st, body, _ = call("GET", "/ops/patch-status?now=not-a-date", ANALYST)
expect("patch-status analyst invalid now", st, 403, body, {"detail": "admin_scope_required"})
st, body, _ = call("GET", "/ops/patch-status", ANALYST)
expect("patch-status analyst", st, 403, body, {"detail": "admin_scope_required"})
print("PASS [2]: 6 bad intakes rejected, duplicate 409, 72h/168h boundaries (at deadline = overdue), owners, and LAB-ADV-2026-0007 patched.")
PY

echo "=== [3] Layer 3: only the public entrance is published; /bi/* and /ops/* are not routed ==="
api_cid="$(docker compose ps -q api)"
db_cid="$(docker compose ps -q db)"
gw_cid="$(docker compose ps -q gateway)"
[[ -n "$api_cid" && -n "$db_cid" && -n "$gw_cid" ]] || fail "could not resolve the api/db/gateway containers of this project"
python3 - "$api_cid" "$db_cid" "$gw_cid" "$PORT" <<'PY'
import json, subprocess, sys
api_cid, db_cid, gw_cid, port = sys.argv[1:5]
def inspect_json(cid, fmt):
    return json.loads(subprocess.check_output(["docker", "inspect", "-f", fmt, cid], text=True))
for name, cid in (("api", api_cid), ("db", db_cid)):
    p = inspect_json(cid, "{{json .NetworkSettings.Ports}}")
    if any(v for v in p.values()):
        sys.exit(f"FAIL: {name} publishes host ports: {p}")
gw = inspect_json(gw_cid, "{{json .NetworkSettings.Ports}}")
published = {k: v for k, v in gw.items() if v}
b = published.get("8080/tcp") or []
if set(published) != {"8080/tcp"} or len(b) != 1 or b[0].get("HostIp") != "127.0.0.1" or b[0].get("HostPort") != port:
    sys.exit(f"FAIL: gateway binding is not exactly 127.0.0.1:{port}: {gw}")

gw_nets = set(inspect_json(gw_cid, "{{json .NetworkSettings.Networks}}"))
db_nets = set(inspect_json(db_cid, "{{json .NetworkSettings.Networks}}"))
api_nets = set(inspect_json(api_cid, "{{json .NetworkSettings.Networks}}"))
if not gw_nets or not db_nets or not gw_nets.isdisjoint(db_nets):
    sys.exit(f"FAIL: gateway and db must not share a Docker network: gw={gw_nets} db={db_nets}")
if not (api_nets >= gw_nets and api_nets >= db_nets):
    sys.exit(f"FAIL: api must bridge frontend and backend networks: api={api_nets} gw={gw_nets} db={db_nets}")
for net in db_nets:
    internal = subprocess.check_output(["docker", "network", "inspect", "-f", "{{.Internal}}", net], text=True).strip()
    if internal != "true":
        sys.exit(f"FAIL: db network {net} is not internal (Internal={internal})")
PY

set +e
curl -sS -m 3 -o "$TMP_DIR/direct.out" "http://127.0.0.1:${DIRECT_PORT}/bi/api/version" 2>/dev/null
direct_rc=$?
set -e
if [[ "$direct_rc" -ne 7 ]]; then
  if grep -q 'lab_bi_engine' "$TMP_DIR/direct.out" 2>/dev/null; then
    fail "former direct port ${DIRECT_PORT} still serves lab_bi_engine (curl rc ${direct_rc})"
  fi
  fail "expected connection refused (curl rc 7) on former direct port ${DIRECT_PORT}, got rc ${direct_rc} (api publishes no host ports; another host process may be using ${DIRECT_PORT} — override with LAB_DIRECT_PORT)"
fi

for spec in \
  "GET:/bi/api/version" \
  "GET://bi/api/version" \
  "GET:/ops/../bi/api/version" \
  "GET:/%62i/api/version" \
  "GET:/bi/api/datasets/customers" \
  "POST:/bi/api/setup/admin" \
  "GET:/ops/patch-status" \
  "GET:/ready/../bi/api/version" \
  "POST:/ops/advisories"; do
  method="${spec%%:*}"
  path="${spec#*:}"
  if [[ "$method" == "POST" ]]; then
    if [[ "$path" == "/ops/advisories" ]]; then
      payload="{\"advisory_id\":\"LAB-ADV-GW-${RUN_ID}\",\"component\":\"lab_bi_engine\",\"affected_below\":\"99.0.0\",\"severity\":\"critical\",\"published_at\":\"2026-01-05T00:00:00+09:00\"}"
    else
      payload="{\"username\":\"gw_${RUN_ID}\"}"
    fi
    code="$(curl -sS --path-as-is -o "$TMP_DIR/gw.json" -w '%{http_code}' -m 5 -X "$method" \
      -H "Authorization: Bearer demo-key-admin-ops" -H 'Content-Type: application/json' \
      -d "$payload" "${BASE_URL}${path}")"
  else
    code="$(curl -sS --path-as-is -o "$TMP_DIR/gw.json" -w '%{http_code}' -m 5 -X "$method" \
      -H "Authorization: Bearer demo-key-admin-ops" "${BASE_URL}${path}")"
  fi
  [[ "$code" == "404" ]] || fail "expected 404 for ${method} ${path} on the public entrance, got ${code}"
  python3 - "$TMP_DIR/gw.json" <<'PY'
import json, pathlib, sys
if json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")) != {"detail": "not_found"}:
    sys.exit("FAIL: unexpected 404 body from the public entrance")
PY
done

code="$(curl -sS -o "$TMP_DIR/index.html" -w '%{http_code}' -m 5 "${BASE_URL}/")"
[[ "$code" == "200" ]] || fail "public page / expected 200, got ${code}"
grep -q 'data-lab="jusnity-patch-deadline-lab"' "$TMP_DIR/index.html" || fail "public page does not carry the lab identifier"
echo "PASS [3]: only 127.0.0.1:${PORT} is published, db network isolated (internal), direct port refused, 9 /bi /ops path variants -> 404, public page still 200."

echo "=== [4] Layer 4: credential inventory, least privilege, pseudonymised BI dataset, DB role ==="
inner <<'PY'
import re
PII = ("山田 太郎", "佐藤 花子", "鈴木 一郎", "高橋 美咲", "田中 健太", "伊藤 彩",
       "@example.invalid", "090-0000-00", "東京都サンプル区", "1990-04-01", "1995-08-15", "2003-11-30",
       "full_name", "email", "phone", "address", "birth_date")

for path in ("/bi/api/dashboards/sales", "/bi/api/datasets/customers", "/bi/api/admin/keys", "/ops/patch-status"):
    for tok in (TMP, "demo-key-does-not-exist", None):
        st, body, _ = call("GET", path, tok)
        expect(f"{path} with {tok}", st, 401, body, {"detail": "authentication_required"})

st, body, _ = call("GET", "/bi/api/admin/keys", ANALYST)
expect("analyst lists keys", st, 403, body, {"detail": "admin_scope_required"})
st, body, _ = call("POST", "/bi/api/admin/accounts", ANALYST, {"username": f"esc_{RUN_ID}", "role": "admin", "owner_name": "x"})
expect("analyst creates admin", st, 403, body, {"detail": "admin_scope_required"})
st, body, _ = call("POST", "/bi/api/admin/accounts", ADMIN, {"username": f"noowner_{RUN_ID}", "role": "analyst"})
expect("admin creates ownerless account", st, 422, body, {"detail": "owner_name_required"})

st, keys, raw = call("GET", "/bi/api/admin/keys", ADMIN)
expect("admin lists keys", st, 200)
if "demo-key-" in raw:
    fail("key inventory exposes key values")
active = [k for k in keys["keys"] if not k["revoked"]]
if any(not k["owner_name"] for k in active):
    fail(f"active key without owner remains: {active}")
tmp = [k for k in keys["keys"] if k["username"] == "svc_sync_tmp"]
if len(tmp) != 1 or tmp[0]["revoked"] is not True:
    fail(f"svc_sync_tmp key should be listed as revoked, got {tmp}")

allowed = {"customer_ref", "birth_decade", "favorite_unit", "member_status", "order_count", "total_amount"}
for tok in (ANALYST, ADMIN):
    st, body, raw = call("GET", "/bi/api/datasets/customers", tok)
    expect(f"dataset with {tok}", st, 200)
    leaked = [m for m in PII if m in raw]
    if leaked:
        fail(f"dataset with {tok} leaked {leaked}")
    items = body["items"]
    if body.get("count") != SEED_CUSTOMERS or len(items) != SEED_CUSTOMERS:
        fail(f"dataset row count changed: {body.get('count')} / {len(items)}")
    if any(set(x) != allowed for x in items):
        fail(f"dataset columns are not minimised: {[sorted(x) for x in items]}")
    refs = [x["customer_ref"] for x in items]
    if len(set(refs)) != SEED_CUSTOMERS or not all(re.fullmatch(r"C-[0-9a-f]{12}", r) for r in refs):
        fail(f"customer_ref is not a unique pseudonym: {refs}")
    if sum(x["total_amount"] for x in items) != SEED_TOTAL or sum(x["order_count"] for x in items) != SEED_ORDERS:
        fail("dataset totals changed")
st, dash, _ = call("GET", "/bi/api/dashboards/sales", ANALYST)
expect("analyst dashboard", st, 200, dash, {"order_count": SEED_ORDERS, "total_amount": SEED_TOTAL})

import psycopg
denied = [
    ("raw full_name", "SELECT full_name FROM lab_customers LIMIT 1"),
    ("raw email", "SELECT email FROM lab_customers LIMIT 1"),
    ("raw phone", "SELECT phone FROM lab_customers LIMIT 1"),
    ("raw address", "SELECT address FROM lab_customers LIMIT 1"),
    ("raw birth_date", "SELECT birth_date FROM lab_customers LIMIT 1"),
    ("raw count", "SELECT count(*) FROM lab_customers"),
    ("orders customer_id", "SELECT customer_id FROM lab_orders LIMIT 1"),
    ("unrevoke key", "UPDATE lab_api_keys SET revoked = FALSE WHERE key_value = 'demo-key-tmp-sync'"),
    ("enable account", "UPDATE lab_accounts SET disabled = FALSE WHERE username = 'svc_sync_tmp'"),
    ("delete advisories", "DELETE FROM lab_advisories"),
    ("change sla", "UPDATE lab_sla_policy SET response_hours = 100000"),
    ("open setup", "UPDATE lab_engine_settings SET setup_completed = FALSE"),
    ("create table", "CREATE TABLE lab_probe_x (id int)"),
]
with app_db() as conn:
    if conn.execute("SELECT usesuper FROM pg_user WHERE usename = current_user").fetchone()[0] is not False:
        fail("lab_bi_app is still a superuser")
    if conn.execute("SELECT count(*) FROM lab_customers_bi").fetchone()[0] != SEED_CUSTOMERS:
        fail("lab_customers_bi is not readable")
    for label, sql in denied:
        try:
            with conn.transaction():
                conn.execute(sql)
                raise RuntimeError("unexpected success")
        except psycopg.Error as exc:
            if exc.sqlstate != "42501":
                fail(f"{label}: expected SQLSTATE 42501, got {exc.sqlstate}")
        except RuntimeError:
            fail(f"{label}: unexpectedly succeeded")
print("PASS [4]: tmp/unknown keys 401 on 4 endpoints, analyst blocked from admin ops, dataset pseudonymised with totals kept, 13 DB operations denied with 42501.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
