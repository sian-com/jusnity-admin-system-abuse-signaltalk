"""教材用の会員ポータル＋管理システム（脆弱な main 構成）。

架空データのみを扱う。実在のサービスの実装を再現したものではない。
"""
import os

import psycopg
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse
from psycopg.rows import dict_row
from pydantic import BaseModel

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-member-admin-lab"

app = FastAPI(title="Lab member portal", docs_url=None, redoc_url=None, openapi_url=None)


def db() -> psycopg.Connection:
    return psycopg.connect(DATABASE_URL, row_factory=dict_row, autocommit=True)


PORTAL_HTML = """<!doctype html>
<html lang="ja"><head><meta charset="utf-8"><title>Lab Member Portal</title></head>
<body>
<h1>Lab Member Portal（教材用）</h1>
<p>会員ログイン：<code>POST /api/login</code>（JSON: member_code, password）</p>
</body></html>
"""

ADMIN_HTML = """<!doctype html>
<html lang="ja"><head><meta charset="utf-8"><title>Lab Admin Console</title></head>
<body>
<h1 id="lab-admin-console">Lab Admin Console（教材用）</h1>
<ul>
  <li><code>GET /admin/api/stats</code>：会員数の集計（担当者向け）</li>
  <li><code>GET /admin/api/members/export</code>：会員データの書き出し</li>
</ul>
<p>担当者トークンを <code>Authorization: Bearer ...</code> で送ってください。</p>
</body></html>
"""


@app.get("/ready")
def ready():
    with db() as conn:
        n = conn.execute("SELECT count(member_id) AS n FROM members").fetchone()["n"]
    return {"service": SERVICE_ID, "variant": "vulnerable-main", "members_seeded": n}


@app.get("/", response_class=HTMLResponse)
def portal_home():
    return PORTAL_HTML


class LoginIn(BaseModel):
    member_code: str
    password: str


@app.post("/api/login")
def member_login(body: LoginIn):
    with db() as conn:
        # 脆弱：平文のパスワードをそのまま比較している
        row = conn.execute(
            "SELECT member_code, display_name FROM members WHERE member_code = %s AND password = %s",
            (body.member_code, body.password),
        ).fetchone()
    if not row:
        raise HTTPException(status_code=401, detail="invalid credentials")
    return {"ok": True, "member_code": row["member_code"], "display_name": row["display_name"]}


def staff_from_header(conn: psycopg.Connection, authorization: str | None) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="staff token required")
    token = authorization[len("Bearer "):].strip()
    row = conn.execute(
        "SELECT staff_id, login_name, role FROM staff_accounts WHERE api_token = %s", (token,)
    ).fetchone()
    if not row:
        raise HTTPException(status_code=401, detail="invalid staff token")
    return row


@app.get("/admin/", response_class=HTMLResponse)
def admin_console():
    return ADMIN_HTML


@app.get("/admin/api/stats")
def admin_stats(authorization: str | None = Header(default=None)):
    with db() as conn:
        staff_from_header(conn, authorization)
        row = conn.execute(
            "SELECT count(member_id) AS member_count, count(email) AS email_registered FROM members"
        ).fetchone()
    return {"member_count": row["member_count"], "email_registered": row["email_registered"]}


@app.get("/admin/api/members/export")
def admin_member_export(authorization: str | None = Header(default=None)):
    with db() as conn:
        # 脆弱：担当者であれば役割（role）を確かめずに書き出しを許している
        staff = staff_from_header(conn, authorization)
        # 脆弱：全列（平文パスワードを含む）を書き出している。操作の記録も残していない
        rows = conn.execute("SELECT * FROM members ORDER BY member_id").fetchall()
    return {"exported_by": staff["login_name"], "count": len(rows), "items": rows}
