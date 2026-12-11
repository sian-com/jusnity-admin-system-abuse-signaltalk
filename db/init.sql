-- 教材用の架空データのみ。実在の人物・会社・サービスとは関係ありません。

CREATE ROLE lab_app LOGIN PASSWORD 'lab_app_demo_pass';

-- 会員（メールアドレスの登録は任意）
CREATE TABLE members (
    member_id      SERIAL PRIMARY KEY,
    member_code    TEXT UNIQUE NOT NULL,
    display_name   TEXT NOT NULL,
    email          TEXT,
    phone          TEXT,
    region         TEXT NOT NULL,
    password       TEXT NOT NULL,          -- 脆弱：平文のまま保存している
    point_balance  INTEGER NOT NULL DEFAULT 0,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 管理システムの担当者アカウント（role: support / auditor / data_officer）
CREATE TABLE staff_accounts (
    staff_id    SERIAL PRIMARY KEY,
    login_name  TEXT UNIQUE NOT NULL,
    role        TEXT NOT NULL CHECK (role IN ('support', 'auditor', 'data_officer')),
    api_token   TEXT UNIQUE NOT NULL       -- デモ用の固定トークン
);

-- 管理操作の監査記録（main では使われていない）
CREATE TABLE admin_audit_logs (
    log_id      BIGSERIAL PRIMARY KEY,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor_ref   TEXT,
    action      TEXT,
    decision    TEXT,
    row_count   INTEGER
);

INSERT INTO members (member_code, display_name, email, phone, region, password, point_balance) VALUES
    ('M-1001', '山田 太郎', 'taro.yamada@example.invalid',    '090-0000-0011', '東京都サンプル区', 'demo-Sakura-2026', 3010),
    ('M-1002', '佐藤 花子', 'hanako.sato@example.invalid',    '090-0000-0012', '東京都サンプル区', 'demo-Sakura-2026', 1520),
    ('M-1003', '鈴木 一郎', 'ichiro.suzuki@example.invalid',  '090-0000-0013', '東京都サンプル区', 'demo-Momiji-77',    480),
    ('M-1004', '伊藤 美咲', NULL,                             '090-0000-0014', '東京都サンプル区', 'demo-Kaede-31',    2250),
    ('M-1005', '渡辺 健太', 'kenta.watanabe@example.invalid', '090-0000-0015', '東京都サンプル区', 'demo-Tsubaki-58',   960),
    ('M-1006', '中村 彩',   'aya.nakamura@example.invalid',   '090-0000-0016', '東京都サンプル区', 'demo-Ume-09',       130);

INSERT INTO staff_accounts (login_name, role, api_token) VALUES
    ('support_demo01',     'support',      'tok_staff_support_demo'),
    ('auditor_demo01',     'auditor',      'tok_staff_auditor_demo'),
    ('dataofficer_demo01', 'data_officer', 'tok_staff_dataofficer_demo');

-- 脆弱：アプリ接続ロールに全テーブル・全操作を許している（監査記録の削除・改ざんも可能）
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO lab_app;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO lab_app;
