"""教材用の会員ポータル＋管理システム（多層修正済みの solution 構成）。

架空データのみを扱う。実在のサービスの実装を再現したものではない。
"""
import hashlib
import hmac
import os

import psycopg
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse
from psycopg.rows import dict_row
from pydantic import BaseModel, ConfigDict, Field

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-member-admin-lab"

# 層2：会員データの書き出しを許す役割（support / auditor には許さない）
EXPORT_ROLES = frozenset({"data_officer"})
# 集計は担当者の通常業務として全役割に許す
STATS_ROLES = frozenset({"support", "auditor", "data_officer"})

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
  <li><code>GET /admin/api/members/export</code>：会員データの書き出し（data_officer のみ）</li>
</ul>
</body></html>
"""


@app.get("/ready")
def ready():
    with db() as conn:
        n = conn.execute("SELECT count(member_id) AS n FROM members").fetchone()["n"]
    return {"service": SERVICE_ID, "variant": "hardened-solution", "members_seeded": n}


@app.get("/", response_class=HTMLResponse)
def portal_home():
    return PORTAL_HTML


class LoginIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    member_code: str = Field(min_length=1, max_length=32)
    password: str = Field(min_length=1, max_length=128)


@app.post("/api/login")
def member_login(body: LoginIn):
    # NUL バイトによる DB エラー（500）や pgcrypto bcrypt の 72 バイト超切り捨てを防ぐ
    if "\x00" in body.member_code or "\x00" in body.password or len(body.password.encode("utf-8")) > 72:
        raise HTTPException(status_code=401, detail="invalid credentials")
    with db() as conn:
        # 層3：照合は DB 内の SECURITY DEFINER 関数（bcrypt）で行い、アプリはハッシュを読まない。
        # 存在しない会員コードでも関数内でダミー bcrypt 比較を行い、応答時間差による列挙を抑える。
        verified = conn.execute(
            "SELECT lab_verify_member_password(%s, %s) AS ok",
            (body.member_code, body.password),
        ).fetchone()["ok"]
        if not verified:
            raise HTTPException(status_code=401, detail="invalid credentials")
        row = conn.execute(
            "SELECT member_code, display_name FROM members WHERE member_code = %s",
            (body.member_code,),
        ).fetchone()
    if not row:
        raise HTTPException(status_code=401, detail="invalid credentials")
    return {"ok": True, "member_code": row["member_code"], "display_name": row["display_name"]}


# ---- 管理システム ----

def require_admin_entry(x_lab_entry: str | None) -> None:
    """層1（多重化）：管理専用入口を通った要求だけを受け付ける。

    X-Lab-Entry はゲートウェイが必ず上書きする。公開入口の設定が崩れても、ここで 404 にする。
    """
    if x_lab_entry != "admin":
        raise HTTPException(status_code=404, detail="Not Found")


def write_audit(conn: psycopg.Connection, actor_ref: str, action: str, decision: str, row_count: int) -> None:
    """層4：許可・拒否の両方を記録する。氏名・メールアドレス・パスワード・トークンは入れない。

    記録できなければ要求全体を 500 で失敗させる（記録の欠落を許さない）。
    """
    try:
        conn.execute(
            "INSERT INTO admin_audit_logs (actor_ref, action, decision, row_count) VALUES (%s, %s, %s, %s)",
            (actor_ref, action, decision, row_count),
        )
    except psycopg.Error:
        raise HTTPException(status_code=500, detail="audit write failed")


def authorize_staff(conn: psycopg.Connection, authorization: str | None, action: str, roles: frozenset) -> dict:
    staff = None
    if authorization and authorization.startswith("Bearer "):
        token = authorization[len("Bearer "):].strip()
        if token:
            digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
            row = conn.execute(
                "SELECT staff_id, role, token_sha256 FROM staff_accounts WHERE token_sha256 = %s", (digest,)
            ).fetchone()
            if row and hmac.compare_digest(row["token_sha256"], digest):
                staff = row
    if staff is None:
        write_audit(conn, "anonymous", action, "denied_unauthenticated", 0)
        raise HTTPException(status_code=401, detail="staff token required")
    actor_ref = f"staff:{staff['staff_id']}"
    if staff["role"] not in roles:
        write_audit(conn, actor_ref, action, "denied_role", 0)
        raise HTTPException(status_code=403, detail="forbidden")
    staff["actor_ref"] = actor_ref
    return staff


@app.get("/admin/", response_class=HTMLResponse)
def admin_console(x_lab_entry: str | None = Header(default=None)):
    require_admin_entry(x_lab_entry)
    return ADMIN_HTML


@app.get("/admin/api/stats")
def admin_stats(
    authorization: str | None = Header(default=None),
    x_lab_entry: str | None = Header(default=None),
):
    require_admin_entry(x_lab_entry)
    with db() as conn:
        staff = authorize_staff(conn, authorization, "member_stats", STATS_ROLES)
        row = conn.execute(
            "SELECT count(member_id) AS member_count, count(email) AS email_registered FROM members"
        ).fetchone()
        write_audit(conn, staff["actor_ref"], "member_stats", "allowed", 0)
    return {"member_count": row["member_count"], "email_registered": row["email_registered"]}


@app.get("/admin/api/members/export")
def admin_member_export(
    authorization: str | None = Header(default=None),
    x_lab_entry: str | None = Header(default=None),
):
    require_admin_entry(x_lab_entry)
    with db() as conn:
        staff = authorize_staff(conn, authorization, "member_export", EXPORT_ROLES)
        # 層3：書き出しはパスワード・ハッシュを含まない列だけ（DB 側でも password_hash は読めない）
        rows = conn.execute(
            "SELECT member_code, display_name, email, point_balance FROM members ORDER BY member_id"
        ).fetchall()
        write_audit(conn, staff["actor_ref"], "member_export", "allowed", len(rows))
    return JSONResponse(
        {"count": len(rows), "items": rows},
        headers={"Cache-Control": "no-store"},
    )
