-- 教材用の架空データのみ。実在の人物・会社・サービスとは関係ありません。

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE ROLE lab_app LOGIN PASSWORD 'lab_app_demo_pass';

-- 会員（メールアドレスの登録は任意）
CREATE TABLE members (
    member_id      SERIAL PRIMARY KEY,
    member_code    TEXT UNIQUE NOT NULL,
    display_name   TEXT NOT NULL,
    email          TEXT,
    phone          TEXT,
    region         TEXT NOT NULL,
    -- 層3：ソルト付きの遅いハッシュ（bcrypt、pgcrypto の crypt()/gen_salt('bf')）だけを保存する
    password_hash  TEXT NOT NULL CHECK (password_hash LIKE '$2_$%'),
    point_balance  INTEGER NOT NULL DEFAULT 0,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 管理システムの担当者アカウント（role: support / auditor / data_officer）
CREATE TABLE staff_accounts (
    staff_id      SERIAL PRIMARY KEY,
    login_name    TEXT UNIQUE NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('support', 'auditor', 'data_officer')),
    token_sha256  TEXT UNIQUE NOT NULL     -- デモ用トークンは SHA-256 の値だけを保存する
);

-- 層4：管理操作の監査記録（追記専用。個人情報・トークンは入れない）
CREATE TABLE admin_audit_logs (
    log_id      BIGSERIAL PRIMARY KEY,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor_ref   TEXT NOT NULL CHECK (actor_ref = 'anonymous' OR actor_ref ~ '^staff:[0-9]+$'),
    action      TEXT NOT NULL CHECK (action IN ('member_export', 'member_stats')),
    decision    TEXT NOT NULL CHECK (decision IN ('allowed', 'denied_unauthenticated', 'denied_role')),
    row_count   INTEGER NOT NULL CHECK (row_count >= 0)
);

-- 初期データ投入の時点でハッシュ化する（平文は members に一度も保存しない）
INSERT INTO members (member_code, display_name, email, phone, region, password_hash, point_balance) VALUES
    ('M-1001', '山田 太郎', 'taro.yamada@example.invalid',    '090-0000-0011', '東京都サンプル区', crypt('demo-Sakura-2026', gen_salt('bf', 10)), 3010),
    ('M-1002', '佐藤 花子', 'hanako.sato@example.invalid',    '090-0000-0012', '東京都サンプル区', crypt('demo-Sakura-2026', gen_salt('bf', 10)), 1520),
    ('M-1003', '鈴木 一郎', 'ichiro.suzuki@example.invalid',  '090-0000-0013', '東京都サンプル区', crypt('demo-Momiji-77',   gen_salt('bf', 10)),  480),
    ('M-1004', '伊藤 美咲', NULL,                             '090-0000-0014', '東京都サンプル区', crypt('demo-Kaede-31',    gen_salt('bf', 10)), 2250),
    ('M-1005', '渡辺 健太', 'kenta.watanabe@example.invalid', '090-0000-0015', '東京都サンプル区', crypt('demo-Tsubaki-58',  gen_salt('bf', 10)),  960),
    ('M-1006', '中村 彩',   'aya.nakamura@example.invalid',   '090-0000-0016', '東京都サンプル区', crypt('demo-Ume-09',      gen_salt('bf', 10)),  130);

INSERT INTO staff_accounts (login_name, role, token_sha256) VALUES
    ('support_demo01',     'support',      encode(digest('tok_staff_support_demo', 'sha256'), 'hex')),
    ('auditor_demo01',     'auditor',      encode(digest('tok_staff_auditor_demo', 'sha256'), 'hex')),
    ('dataofficer_demo01', 'data_officer', encode(digest('tok_staff_dataofficer_demo', 'sha256'), 'hex'));

-- 層3：パスワードの照合は DB 内の関数だけで行う。アプリ接続ロールはハッシュ列そのものを読めない。
-- 存在しない会員コードでも同等のコスト（bcrypt cost 10）のダミー照合を実行し、応答時間差を抑える。
CREATE FUNCTION lab_verify_member_password(p_member_code TEXT, p_password TEXT)
RETURNS BOOLEAN
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_hash TEXT;
    v_dummy CONSTANT TEXT := '$2a$10$N9qo8uLOickgx2ZMRZoMy.IjZAgcfl7p92ldGxad68LJZdL17lhWy';
BEGIN
    SELECT m.password_hash INTO v_hash
      FROM public.members m
     WHERE m.member_code = p_member_code;
    IF v_hash IS NULL THEN
        PERFORM public.crypt(p_password, v_dummy);
        RETURN false;
    END IF;
    RETURN v_hash = public.crypt(p_password, v_hash);
END;
$$;

-- 最小権限（層3・層4）
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO lab_app;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;

-- 会員：書き出しと画面表示に要る列だけ。password_hash・phone・region は読めない
GRANT SELECT (member_id, member_code, display_name, email, point_balance) ON members TO lab_app;
-- 担当者：照合に要る列だけ
GRANT SELECT (staff_id, role, token_sha256) ON staff_accounts TO lab_app;
-- 監査記録：追記だけ（参照・更新・削除・TRUNCATE は不可）
GRANT INSERT (actor_ref, action, decision, row_count) ON admin_audit_logs TO lab_app;
GRANT USAGE ON SEQUENCE admin_audit_logs_log_id_seq TO lab_app;

REVOKE EXECUTE ON FUNCTION lab_verify_member_password(TEXT, TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION lab_verify_member_password(TEXT, TEXT) TO lab_app;
