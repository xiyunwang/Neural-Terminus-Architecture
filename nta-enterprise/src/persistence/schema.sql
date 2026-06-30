-- NTA SQLite 数据库Schema
-- 版本: 1.0.0
-- 说明: 规则库持久化与审计日志存储

-- ============================================
-- 规则表结构
-- ============================================

-- 规则库表
CREATE TABLE IF NOT EXISTS rules (
    rule_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT,
    version TEXT NOT NULL,  -- 语义版本 x.y.z
    content TEXT NOT NULL,  -- JSON格式规则内容
    checksum TEXT NOT NULL, -- SHA-256校验和
    enabled BOOLEAN NOT NULL DEFAULT 0,
    priority INTEGER NOT NULL CHECK (priority >= 0 AND priority <= 100),
    tags TEXT,              -- JSON数组
    author TEXT,
    created_at INTEGER NOT NULL, -- Unix时间戳
    updated_at INTEGER NOT NULL,
    valid_from INTEGER,     -- 生效时间
    valid_until INTEGER     -- 失效时间
);

-- 规则历史表（支持回滚）
CREATE TABLE IF NOT EXISTS rule_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id TEXT NOT NULL,
    version TEXT NOT NULL,
    content TEXT NOT NULL,
    checksum TEXT NOT NULL,
    changed_at INTEGER NOT NULL,
    changed_by TEXT,
    change_reason TEXT,
    FOREIGN KEY (rule_id) REFERENCES rules(rule_id) ON DELETE CASCADE
);

-- 规则变更索引
CREATE INDEX IF NOT EXISTS idx_rule_history_rule_id ON rule_history(rule_id, changed_at DESC);
CREATE INDEX IF NOT EXISTS idx_rules_enabled ON rules(enabled, priority DESC);
CREATE INDEX IF NOT EXISTS idx_rules_tags ON rules(tags);

-- ============================================
-- 审计日志表结构（W3C Verifiable Credentials格式）
-- ============================================

-- 审计日志表
CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    log_id TEXT UNIQUE NOT NULL,        -- UUID
    context TEXT NOT NULL,              -- JSON数组 [@context]
    log_type TEXT NOT NULL,             -- JSON数组 ["VerifiableCredential", "NTAAuditLog"]
    issuer TEXT NOT NULL,               -- did:nta:validator:xxx
    issuance_date INTEGER NOT NULL,     -- Unix时间戳（毫秒）
    credential_subject TEXT NOT NULL,   -- JSON（核心审计内容）
    proof_type TEXT NOT NULL,           -- Ed25519Signature2020
    proof_created INTEGER NOT NULL,
    proof_purpose TEXT NOT NULL,
    verification_method TEXT NOT NULL,
    proof_value TEXT NOT NULL,          -- Base64编码签名
    previous_log_hash TEXT,             -- Merkle链：前一条日志哈希
    log_hash TEXT NOT NULL              -- 当前日志哈希（SHA-256）
);

-- 审计日志索引
CREATE INDEX IF NOT EXISTS idx_audit_issuer ON audit_logs(issuer, issuance_date DESC);
CREATE INDEX IF NOT EXISTS idx_audit_date ON audit_logs(issuance_date DESC);

-- ============================================
-- 数据库元数据表
-- ============================================

-- 数据库版本管理
CREATE TABLE IF NOT EXISTS db_metadata (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

-- 初始化数据库版本
INSERT OR REPLACE INTO db_metadata (key, value, updated_at) 
VALUES ('schema_version', '1.0.0', CAST(strftime('%s', 'now') AS INTEGER));
