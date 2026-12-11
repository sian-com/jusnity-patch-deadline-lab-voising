-- Fictional data only. Every name, address, phone number and e-mail below is made up.

-- Layer 4: the application role is not a superuser and gets only the grants listed at the end.
CREATE ROLE lab_bi_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD 'lab_bi_app_demo_pass';
REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON DATABASE lab_bi FROM PUBLIC;

-- Member data copied into the BI tool for analysis
CREATE TABLE lab_customers (
    customer_id   INTEGER PRIMARY KEY,
    full_name     TEXT NOT NULL,
    email         TEXT NOT NULL,
    phone         TEXT NOT NULL,
    address       TEXT NOT NULL,
    birth_date    DATE NOT NULL,
    favorite_unit TEXT NOT NULL,
    member_status TEXT NOT NULL
);

CREATE TABLE lab_orders (
    order_id    INTEGER PRIMARY KEY,
    customer_id INTEGER NOT NULL REFERENCES lab_customers(customer_id),
    ordered_at  TIMESTAMPTZ NOT NULL,
    item_name   TEXT NOT NULL,
    amount      INTEGER NOT NULL
);

-- BI tool accounts and API keys
CREATE TABLE lab_accounts (
    account_id SERIAL PRIMARY KEY,
    username   TEXT NOT NULL UNIQUE,
    role       TEXT NOT NULL,
    owner_name TEXT,
    created_by TEXT NOT NULL,
    disabled   BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE lab_api_keys (
    key_id     SERIAL PRIMARY KEY,
    key_value  TEXT NOT NULL UNIQUE,
    account_id INTEGER NOT NULL REFERENCES lab_accounts(account_id),
    scope      TEXT NOT NULL,
    owner_name TEXT,
    created_by TEXT NOT NULL,
    revoked    BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE lab_engine_settings (
    setting_id      INTEGER PRIMARY KEY,
    setup_completed BOOLEAN NOT NULL
);

-- Layer 2: response deadline and decision owner per severity (teaching values, not taken from any announcement)
CREATE TABLE lab_sla_policy (
    severity       TEXT PRIMARY KEY,
    response_hours INTEGER NOT NULL CHECK (response_hours > 0),
    owner_role     TEXT NOT NULL CHECK (owner_role <> '')
);

-- Vulnerability advisories received for the components this lab runs
CREATE TABLE lab_advisories (
    advisory_id    TEXT PRIMARY KEY,
    component      TEXT NOT NULL,
    affected_below TEXT NOT NULL,
    severity       TEXT NOT NULL REFERENCES lab_sla_policy(severity),
    published_at   TIMESTAMPTZ NOT NULL,
    summary        TEXT,
    received_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO lab_customers VALUES
    (1, '山田 太郎', 'taro.yamada@example.invalid',    '090-0000-0011', '東京都サンプル区1-1-1', '1990-04-01', 'サンプルユニットA', 'active'),
    (2, '佐藤 花子', 'hanako.sato@example.invalid',    '090-0000-0012', '東京都サンプル区2-2-2', '1995-08-15', 'サンプルユニットB', 'active'),
    (3, '鈴木 一郎', 'ichiro.suzuki@example.invalid',  '090-0000-0013', '東京都サンプル区3-3-3', '1988-12-03', 'サンプルユニットA', 'active'),
    (4, '高橋 美咲', 'misaki.takahashi@example.invalid','090-0000-0014', '東京都サンプル区4-4-4', '2001-02-20', 'サンプルユニットC', 'dormant'),
    (5, '田中 健太', 'kenta.tanaka@example.invalid',   '090-0000-0015', '東京都サンプル区5-5-5', '1999-07-07', 'サンプルユニットB', 'active'),
    (6, '伊藤 彩',   'aya.ito@example.invalid',        '090-0000-0016', '東京都サンプル区6-6-6', '2003-11-30', 'サンプルユニットC', 'withdrawn');

INSERT INTO lab_orders VALUES
    (101, 1, '2026-03-02 10:00:00+09', 'サンプルグッズ1', 3200),
    (102, 1, '2026-04-11 21:15:00+09', 'サンプルグッズ2', 5800),
    (103, 2, '2026-03-20 12:30:00+09', 'サンプルグッズ1', 4500),
    (104, 3, '2026-02-14 09:45:00+09', 'サンプルグッズ3', 1200),
    (105, 3, '2026-05-01 18:00:00+09', 'サンプルグッズ2', 2400),
    (106, 3, '2026-06-09 20:10:00+09', 'サンプルグッズ4', 3600),
    (107, 4, '2026-01-25 15:00:00+09', 'サンプルグッズ5', 9800),
    (108, 6, '2025-12-24 19:00:00+09', 'サンプルグッズ1', 2500);

INSERT INTO lab_accounts (account_id, username, role, owner_name, created_by) VALUES
    (1, 'ops_admin',    'admin',   '運用担当 山本（架空）', 'initial_setup'),
    (2, 'analyst_01',   'analyst', '分析担当 小林（架空）', 'ops_admin'),
    (3, 'svc_sync_tmp', 'admin',   NULL,                    'setup_api');
-- Layer 4: the ownerless account found in the credential inventory is disabled
UPDATE lab_accounts SET disabled = TRUE WHERE owner_name IS NULL;
SELECT setval('lab_accounts_account_id_seq', 3);

INSERT INTO lab_api_keys (key_id, key_value, account_id, scope, owner_name, created_by) VALUES
    (1, 'demo-key-admin-ops', 1, 'admin',   '運用担当 山本（架空）', 'initial_setup'),
    (2, 'demo-key-analyst',   2, 'analyst', '分析担当 小林（架空）', 'ops_admin'),
    (3, 'demo-key-tmp-sync',  3, 'admin',   NULL,                    'setup_api');
SELECT setval('lab_api_keys_key_id_seq', 3);
-- Layer 4: keys without an accountable owner are revoked
UPDATE lab_api_keys SET revoked = TRUE WHERE owner_name IS NULL;

INSERT INTO lab_engine_settings VALUES (1, TRUE);

INSERT INTO lab_sla_policy VALUES
    ('critical', 72,   'security-lead'),
    ('high',     168,  'security-lead'),
    ('medium',   720,  'system-owner'),
    ('low',      2160, 'system-owner');

INSERT INTO lab_advisories (advisory_id, component, affected_below, severity, published_at, summary) VALUES
    ('LAB-ADV-2026-0007', 'lab_bi_engine', '2.4.1', 'critical', '2026-01-05 09:00:00+09',
     'Fictional advisory: the first-run setup API (POST /bi/api/setup/admin) still issues an administrator account and API key without authentication after setup has been completed. Fixed in 2.4.1.');

-- Layer 4: the BI tool reads pseudonymised, minimised customer data only
CREATE VIEW lab_customers_bi AS
SELECT 'C-' || substr(md5('lab-pseudonym-v1:' || c.customer_id::text), 1, 12) AS customer_ref,
       ((extract(year FROM c.birth_date)::int / 10) * 10)::text || 's' AS birth_decade,
       c.favorite_unit,
       c.member_status,
       count(o.order_id)::int AS order_count,
       coalesce(sum(o.amount), 0)::int AS total_amount
FROM lab_customers c LEFT JOIN lab_orders o ON o.customer_id = c.customer_id
GROUP BY c.customer_id;

GRANT CONNECT ON DATABASE lab_bi TO lab_bi_app;
GRANT USAGE ON SCHEMA public TO lab_bi_app;
GRANT SELECT ON lab_customers_bi TO lab_bi_app;
GRANT SELECT (order_id, ordered_at, amount) ON lab_orders TO lab_bi_app;
GRANT SELECT, INSERT ON lab_accounts TO lab_bi_app;
GRANT SELECT, INSERT ON lab_api_keys TO lab_bi_app;
GRANT USAGE ON SEQUENCE lab_accounts_account_id_seq, lab_api_keys_key_id_seq TO lab_bi_app;
GRANT SELECT ON lab_engine_settings TO lab_bi_app;
GRANT SELECT ON lab_sla_policy TO lab_bi_app;
GRANT SELECT, INSERT ON lab_advisories TO lab_bi_app;
