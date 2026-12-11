import os
import re
import secrets
from datetime import datetime, timezone

import psycopg
from fastapi import FastAPI, Header, Query
from fastapi.responses import HTMLResponse, JSONResponse
from psycopg.rows import dict_row
from pydantic import BaseModel

from lab_bi_engine import ENGINE_NAME, ENGINE_VERSION, setup_request_allowed

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-patch-deadline-lab"
VARIANT = "vulnerable-main"
USERNAME_RE = re.compile(r"^[a-z0-9_-]{3,32}$")

# Installed versions of the components this lab runs (the patch-status inventory)
INSTALLED_COMPONENTS = {ENGINE_NAME: ENGINE_VERSION}

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


def db():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row, autocommit=True)


def err(status: int, detail: str) -> JSONResponse:
    return JSONResponse(status_code=status, content={"detail": detail})


def version_tuple(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in v.split("."))


def authenticate(conn, authorization: str | None):
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization[len("Bearer "):].strip()
    return conn.execute(
        """
        SELECT k.key_id, k.scope, k.owner_name, a.account_id, a.username
        FROM lab_api_keys k JOIN lab_accounts a ON a.account_id = k.account_id
        WHERE k.key_value = %s AND NOT k.revoked
        """,
        (token,),
    ).fetchone()


def issue_account(conn, username: str, role: str, owner_name: str | None, created_by: str) -> str:
    acc = conn.execute(
        "INSERT INTO lab_accounts (username, role, owner_name, created_by) VALUES (%s, %s, %s, %s) RETURNING account_id",
        (username, role, owner_name, created_by),
    ).fetchone()
    key_value = "demo-key-" + secrets.token_hex(12)
    conn.execute(
        "INSERT INTO lab_api_keys (key_value, account_id, scope, owner_name, created_by) VALUES (%s, %s, %s, %s, %s)",
        (key_value, acc["account_id"], role, owner_name, created_by),
    )
    return key_value


# ---------------------------------------------------------------- public site
@app.get("/", response_class=HTMLResponse)
def index():
    return """<!doctype html>
<html lang="ja"><head><meta charset="utf-8"><title>デモ会員サイト（架空）</title></head>
<body data-lab="jusnity-patch-deadline-lab">
<h1>デモ会員サイト（架空）</h1>
<p>このページは学習用ラボの公開ページです。実在のサービスとは関係ありません。</p>
</body></html>"""


@app.get("/ready")
def ready():
    with db() as conn:
        n = conn.execute("SELECT count(*) AS n FROM lab_customers").fetchone()["n"]
    return {"service": SERVICE_ID, "variant": VARIANT, "customers_seeded": n}


# ---------------------------------------------------------------- BI tool
@app.get("/bi/api/version")
def bi_version():
    return {"engine": ENGINE_NAME, "version": ENGINE_VERSION}


class SetupBody(BaseModel):
    username: str


@app.post("/bi/api/setup/admin")
def bi_setup_admin(body: SetupBody):
    if not USERNAME_RE.match(body.username):
        return err(422, "invalid_username")
    with db() as conn:
        done = conn.execute("SELECT setup_completed FROM lab_engine_settings WHERE setting_id = 1").fetchone()
        if not setup_request_allowed(bool(done and done["setup_completed"])):
            return err(403, "setup_already_completed")
        if conn.execute("SELECT 1 FROM lab_accounts WHERE username = %s", (body.username,)).fetchone():
            return err(409, "username_taken")
        key_value = issue_account(conn, body.username, "admin", None, "setup_api")
    return JSONResponse(status_code=201, content={"username": body.username, "role": "admin", "api_key": key_value})


class AccountBody(BaseModel):
    username: str
    role: str
    owner_name: str | None = None


@app.post("/bi/api/admin/accounts")
def bi_admin_create_account(body: AccountBody, authorization: str | None = Header(default=None)):
    with db() as conn:
        who = authenticate(conn, authorization)
        if who is None:
            return err(401, "authentication_required")
        if not USERNAME_RE.match(body.username) or body.role not in ("admin", "analyst"):
            return err(422, "invalid_account")
        if conn.execute("SELECT 1 FROM lab_accounts WHERE username = %s", (body.username,)).fetchone():
            return err(409, "username_taken")
        key_value = issue_account(conn, body.username, body.role, body.owner_name, who["username"])
    return JSONResponse(status_code=201, content={"username": body.username, "role": body.role, "api_key": key_value})


@app.get("/bi/api/admin/keys")
def bi_admin_keys(authorization: str | None = Header(default=None)):
    with db() as conn:
        who = authenticate(conn, authorization)
        if who is None:
            return err(401, "authentication_required")
        rows = conn.execute(
            """
            SELECT k.key_id, a.username, k.scope, k.owner_name, k.created_by, k.revoked
            FROM lab_api_keys k JOIN lab_accounts a ON a.account_id = k.account_id ORDER BY k.key_id
            """
        ).fetchall()
    return {"keys": rows}


@app.get("/bi/api/dashboards/sales")
def bi_dashboard_sales(authorization: str | None = Header(default=None)):
    with db() as conn:
        if authenticate(conn, authorization) is None:
            return err(401, "authentication_required")
        row = conn.execute(
            "SELECT count(*)::int AS order_count, coalesce(sum(amount), 0)::int AS total_amount FROM lab_orders"
        ).fetchone()
    return row


@app.get("/bi/api/datasets/customers")
def bi_dataset_customers(authorization: str | None = Header(default=None)):
    with db() as conn:
        if authenticate(conn, authorization) is None:
            return err(401, "authentication_required")
        rows = conn.execute(
            """
            SELECT c.customer_id, c.full_name, c.email, c.phone, c.address, c.birth_date::text AS birth_date,
                   c.favorite_unit, c.member_status,
                   count(o.order_id)::int AS order_count, coalesce(sum(o.amount), 0)::int AS total_amount
            FROM lab_customers c LEFT JOIN lab_orders o ON o.customer_id = c.customer_id
            GROUP BY c.customer_id ORDER BY c.customer_id
            """
        ).fetchall()
    return {"count": len(rows), "items": rows}


# ---------------------------------------------------------------- operations
class AdvisoryBody(BaseModel):
    advisory_id: str
    component: str
    affected_below: str
    severity: str | None = None
    published_at: str | None = None
    summary: str | None = None


@app.post("/ops/advisories")
def ops_add_advisory(body: AdvisoryBody, authorization: str | None = Header(default=None)):
    with db() as conn:
        if authenticate(conn, authorization) is None:
            return err(401, "authentication_required")
        conn.execute(
            """
            INSERT INTO lab_advisories (advisory_id, component, affected_below, severity, published_at, summary)
            VALUES (%s, %s, %s, %s, %s, %s) ON CONFLICT (advisory_id) DO NOTHING
            """,
            (body.advisory_id, body.component, body.affected_below, body.severity, body.published_at, body.summary),
        )
    return JSONResponse(status_code=201, content={"advisory_id": body.advisory_id})


@app.get("/ops/patch-status")
def ops_patch_status(now: str | None = Query(default=None), authorization: str | None = Header(default=None)):
    with db() as conn:
        if authenticate(conn, authorization) is None:
            return err(401, "authentication_required")
        advisories = conn.execute("SELECT * FROM lab_advisories ORDER BY advisory_id").fetchall()
    items = []
    for adv in advisories:
        installed = INSTALLED_COMPONENTS.get(adv["component"])
        affected = installed is not None and version_tuple(installed) < version_tuple(adv["affected_below"])
        items.append({
            "advisory_id": adv["advisory_id"],
            "component": adv["component"],
            "installed_version": installed,
            "affected_below": adv["affected_below"],
            "severity": adv["severity"],
            "published_at": adv["published_at"].isoformat() if adv["published_at"] else None,
            "affected": affected,
            "deadline_at": None,
            "owner": None,
            "state": "affected" if affected else "not_affected",
        })
    return {"generated_at": datetime.now(timezone.utc).isoformat(), "items": items}
