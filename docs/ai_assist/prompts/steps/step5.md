# Step 5: SQLite持久化层 (Persistence Layer)

## 1. 步骤概览

| 属性 | 值 |
|:---|:---|
| **步骤ID** | STEP-005 |
| **步骤名称** | SQLite持久化层 |
| **目标** | 实现规则库持久化与审计日志存储 |
| **PDF章节** | 第1.1.4节 "SQLite持久化层（Persistence Layer）" |
| **交付位置** | `nta-enterprise/src/persistence/` |
| **前置依赖** | Step 1 (核心类型定义) |
| **预计工时** | 6小时 |

## 2. 任务分解

| 任务ID | 前置依赖 | 输入上下文 | 输出交付物 | 技术约束 | 验证标准 | 预计工时 |
|:---|:---|:---|:---|:---|:---|:---|
| PERS-001 | - | PDF p1.1.4 | `db.rs` 连接管理 | WAL模式 | 连接池<10 | 1h |
| PERS-002 | PERS-001 | PDF p1.1.4 | `rule_store.rs` 规则存储 | 版本控制 | 热更新<100ms | 1.5h |
| PERS-003 | PERS-001 | PDF p1.1.4 | `audit_store.rs` 审计日志 | VC格式 | >10000条/秒 | 1.5h |
| PERS-004 | PERS-003 | PDF p1.1.4 | `merkle.rs` 不可篡改链 | SHA-256 | 链完整性 | 1h |
| PERS-005 | 全部 | PDF p1.1.4 | `pool.rs` 连接池 | 参数化查询 | SQL注入防护 | 1h |

## 3. 数据库Schema

### 3.1 规则表

```sql
-- 规则库表
CREATE TABLE IF NOT EXISTS rules (
    rule_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT,
    version TEXT NOT NULL,  -- 语义版本 x.y.z
    content TEXT NOT NULL,  -- YAML/JSON格式规则内容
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
    FOREIGN KEY (rule_id) REFERENCES rules(rule_id)
);

-- 规则变更索引
CREATE INDEX idx_rule_history_rule_id ON rule_history(rule_id, changed_at DESC);
```

### 3.2 审计日志表

```sql
-- 审计日志表（W3C Verifiable Credentials格式）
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
CREATE INDEX idx_audit_session ON audit_logs(session_id);
CREATE INDEX idx_audit_issuer ON audit_logs(issuer, issuance_date DESC);
CREATE INDEX idx_audit_date ON audit_logs(issuance_date DESC);
```

## 4. 核心实现

### 4.1 数据库连接管理

```rust
use rusqlite::{Connection, OpenFlags};
use std::path::Path;

/// 数据库配置
#[derive(Debug, Clone)]
pub struct DbConfig {
    pub path: String,
    pub wal_mode: bool,
    pub synchronous: SynchronousMode,
    pub cache_size: i32,        // 页数，负数表示KB
    pub temp_store: TempStoreMode,
    pub busy_timeout_ms: u32,
}

impl Default for DbConfig {
    fn default() -> Self {
        Self {
            path: "nta.db".to_string(),
            wal_mode: true,
            synchronous: SynchronousMode::Normal,
            cache_size: -64000,     // 64MB
            temp_store: TempStoreMode::Memory,
            busy_timeout_ms: 5000,
        }
    }
}

/// 数据库连接管理器
pub struct DatabaseManager {
    config: DbConfig,
    connection_pool: r2d2::Pool<SqliteConnectionManager>,
}

impl DatabaseManager {
    /// 初始化数据库（创建表、索引、优化配置）
    pub fn initialize(&self) -> Result<(), PersistenceError> {
        let conn = self.connection_pool.get()?;
        
        // 启用WAL模式
        if self.config.wal_mode {
            conn.execute_batch("PRAGMA journal_mode=WAL;")?;
        }
        
        // 同步模式
        conn.execute_batch(&format!(
            "PRAGMA synchronous={};",
            self.config.synchronous.as_str()
        ))?;
        
        // 缓存大小
        conn.execute_batch(&format!(
            "PRAGMA cache_size={};",
            self.config.cache_size
        ))?;
        
        // 临时表存储
        conn.execute_batch(&format!(
            "PRAGMA temp_store={};",
            self.config.temp_store.as_str()
        ))?;
        
        // 忙碌超时
        conn.execute_batch(&format!(
            "PRAGMA busy_timeout={};",
            self.config.busy_timeout_ms
        ))?;
        
        // 创建表结构
        conn.execute_batch(include_str!("../sql/schema.sql"))?;
        
        tracing::info!("数据库初始化完成");
        Ok(())
    }
    
    /// 获取连接
    pub fn get_connection(&self) -> Result<r2d2::PooledConnection<SqliteConnectionManager>, PersistenceError> {
        self.connection_pool.get()
            .map_err(|e| PersistenceError::PoolError(e.to_string()))
    }
}
```

### 4.2 规则存储

```rust
use sha2::{Sha256, Digest};

/// 规则存储
pub struct RuleStore {
    db: DatabaseManager,
}

impl RuleStore {
    /// 保存规则（带版本控制）
    pub fn save_rule(&self, rule: &Rule) -> Result<(), PersistenceError> {
        let conn = self.db.get_connection()?;
        
        // 计算规则内容校验和
        let content_json = serde_json::to_string(&rule)?;
        let checksum = Self::compute_checksum(&content_json);
        
        let tx = conn.transaction()?;
        
        // 1. 检查规则是否存在
        let exists: bool = tx.query_row(
            "SELECT 1 FROM rules WHERE rule_id = ?",
            [&rule.rule_id],
            |_| Ok(true)
        ).unwrap_or(false);
        
        if exists {
            // 2a. 备份当前版本到历史表
            tx.execute(
                "INSERT INTO rule_history (rule_id, version, content, checksum, changed_at, change_reason)
                 SELECT rule_id, version, content, checksum, updated_at, '更新' FROM rules WHERE rule_id = ?",
                [&rule.rule_id]
            )?;
            
            // 2b. 更新规则
            tx.execute(
                "UPDATE rules SET
                    name = ?, description = ?, version = ?, content = ?, checksum = ?,
                    enabled = ?, priority = ?, tags = ?, updated_at = ?
                 WHERE rule_id = ?",
                params![
                    &rule.name,
                    &rule.description,
                    &rule.version,
                    &content_json,
                    &checksum,
                    rule.enabled,
                    rule.priority,
                    serde_json::to_string(&rule.tags)?,
                    chrono::Utc::now().timestamp(),
                    &rule.rule_id
                ]
            )?;
        } else {
            // 3. 插入新规则
            tx.execute(
                "INSERT INTO rules (rule_id, name, description, version, content, checksum,
                    enabled, priority, tags, author, created_at, updated_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                params![
                    &rule.rule_id,
                    &rule.name,
                    &rule.description,
                    &rule.version,
                    &content_json,
                    &checksum,
                    rule.enabled,
                    rule.priority,
                    serde_json::to_string(&rule.tags)?,
                    &rule.metadata.author,
                    chrono::Utc::now().timestamp(),
                    chrono::Utc::now().timestamp()
                ]
            )?;
        }
        
        tx.commit()?;
        Ok(())
    }
    
    /// 规则热更新（原子切换）
    /// 
    /// 流程：新规则写入临时表 → 校验checksum与语法 → 原子性切换enabled标志
    pub fn hot_update(&self, rules: &[Rule]) -> Result<(), PersistenceError> {
        let conn = self.db.get_connection()?;
        let tx = conn.transaction()?;
        
        // 1. 创建临时表
        tx.execute_batch(
            "CREATE TEMP TABLE temp_rules AS SELECT * FROM rules WHERE 0=1;"
        )?;
        
        // 2. 写入新规则到临时表并校验
        for rule in rules {
            let content = serde_json::to_string(rule)?;
            let checksum = Self::compute_checksum(&content);
            
            // 验证checksum
            if checksum != rule.metadata.checksum {
                return Err(PersistenceError::ChecksumMismatch);
            }
            
            tx.execute(
                "INSERT INTO temp_rules (rule_id, name, version, content, checksum, enabled, priority)
                 VALUES (?, ?, ?, ?, ?, 0, ?)",
                params![&rule.rule_id, &rule.name, &rule.version, &content, &checksum, rule.priority]
            )?;
        }
        
        // 3. 原子性切换：禁用旧规则，启用新规则
        tx.execute("UPDATE rules SET enabled = 0;", [])?;
        tx.execute(
            "INSERT OR REPLACE INTO rules (rule_id, name, version, content, checksum, enabled, priority, updated_at)
             SELECT rule_id, name, version, content, checksum, 1, priority, ? FROM temp_rules",
            [chrono::Utc::now().timestamp()]
        )?;
        
        tx.commit()?;
        
        tracing::info!(updated_rules = rules.len(), "规则热更新完成");
        Ok(())
    }
    
    /// 加载所有启用的规则
    pub fn load_enabled_rules(&self) -> Result<Vec<Rule>, PersistenceError> {
        let conn = self.db.get_connection()?;
        
        let mut stmt = conn.prepare(
            "SELECT content FROM rules WHERE enabled = 1 ORDER BY priority DESC"
        )?;
        
        let rules = stmt.query_map([], |row| {
            let content: String = row.get(0)?;
            let rule: Rule = serde_json::from_str(&content)
                .map_err(|e| rusqlite::Error::InvalidParameterName(e.to_string()))?;
            Ok(rule)
        })?
        .collect::<Result<Vec<_>, _>>()?;
        
        Ok(rules)
    }
    
    /// 回滚到指定版本
    pub fn rollback(&self, rule_id: &str, version: &str) -> Result<(), PersistenceError> {
        let conn = self.db.get_connection()?;
        
        // 从历史表获取指定版本
        let history: String = conn.query_row(
            "SELECT content FROM rule_history 
             WHERE rule_id = ? AND version = ? 
             ORDER BY changed_at DESC LIMIT 1",
            [rule_id, version],
            |row| row.get(0)
        ).map_err(|_| PersistenceError::VersionNotFound)?;
        
        let rule: Rule = serde_json::from_str(&history)?;
        
        // 保存（会创建新的历史记录）
        self.save_rule(&rule)?;
        
        tracing::info!(rule_id, version, "规则回滚完成");
        Ok(())
    }
    
    fn compute_checksum(content: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(content);
        format!("{:x}", hasher.finalize())
    }
}
```

### 4.3 审计日志存储（W3C VC格式）

```rust
/// 审计日志存储
pub struct AuditStore {
    db: DatabaseManager,
    signer: Ed25519Signer,  // 签名器
    merkle: MerkleChain,    // Merkle链
}

impl AuditStore {
    /// 写入审计日志
    /// 
    /// 目标吞吐：>10,000条/秒（批量写入优化）
    pub fn write_log(&self, log: &NTAAuditLog) -> Result<(), PersistenceError> {
        let conn = self.db.get_connection()?;
        
        // 序列化凭证主题
        let credential_subject = serde_json::to_string(&log.credential_subject)?;
        let context = serde_json::to_string(&log.context)?;
        let log_type = serde_json::to_string(&log.log_type)?;
        
        conn.execute(
            "INSERT INTO audit_logs (
                log_id, context, log_type, issuer, issuance_date,
                credential_subject, proof_type, proof_created, proof_purpose,
                verification_method, proof_value, previous_log_hash, log_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params![
                &log.id,
                &context,
                &log_type,
                &log.issuer,
                log.issuance_date,
                &credential_subject,
                &log.proof.proof_type,
                log.proof.created,
                &log.proof.proof_purpose,
                &log.proof.verification_method,
                &log.proof.proof_value,
                &log.previous_log_hash,
                &Self::compute_log_hash(log)
            ]
        )?;
        
        Ok(())
    }
    
    /// 批量写入（优化吞吐）
    pub fn write_batch(&self, logs: &[NTAAuditLog]) -> Result<(), PersistenceError> {
        let conn = self.db.get_connection()?;
        let tx = conn.transaction()?;
        
        // 每100条或100ms触发一次fsync
        let mut count = 0;
        for log in logs {
            // ... 同上insert逻辑
            count += 1;
            
            if count % 100 == 0 {
                tx.execute("PRAGMA wal_checkpoint(PASSIVE);", [])?;
            }
        }
        
        tx.commit()?;
        
        tracing::info!(count, "审计日志批量写入完成");
        Ok(())
    }
    
    /// 创建并签名审计日志
    pub fn create_signed_log(
        &self,
        request: &NTARequest,
        result: &ValidationResult,
    ) -> Result<NTAAuditLog, PersistenceError> {
        let log_id = format!("urn:uuid:{}", Uuid::new_v4());
        let now = chrono::Utc::now();
        
        // 获取前一条日志哈希（Merkle链）
        let previous_hash = self.get_last_log_hash()?;
        
        let credential_subject = CredentialSubject {
            session_id: request.session_id.to_string(),
            request: RequestSummary {
                action_id: result.original_action.action_id.to_string(),
                intent_description: result.original_action.intent_description.clone(),
            },
            decision: DecisionSummary {
                status: format!("{:?}", result.status),
                original_operation: result.original_action.operation.clone(),
                modified_operation: result.modified_action.as_ref().map(|a| a.operation.clone()),
                risk_score: result.risk_score,
                confidence: result.confidence_score,
            },
            rules_matched: result.matched_rules.clone(),
            processing_time_ms: result.processing_time_ms,
        };
        
        // 构造待签名数据
        let canonical_json = self.canonicalize_for_signing(&log_id, &credential_subject);
        
        // Ed25519签名
        let signature = self.signer.sign(canonical_json.as_bytes());
        
        let log = NTAAuditLog {
            context: vec![
                "https://www.w3.org/2018/credentials/v1".to_string(),
                "https://nta.example/audit/v1".to_string(),
            ],
            id: log_id,
            log_type: vec!["VerifiableCredential".to_string(), "NTAAuditLog".to_string()],
            issuer: self.signer.get_did(),
            issuance_date: now.to_rfc3339(),
            credential_subject,
            proof: Proof {
                proof_type: "Ed25519Signature2020".to_string(),
                created: now.to_rfc3339(),
                proof_purpose: "assertionMethod".to_string(),
                verification_method: format!("{}#key-1", self.signer.get_did()),
                proof_value: base64::encode(&signature),
            },
            previous_log_hash: previous_hash,
        };
        
        Ok(log)
    }
    
    /// 查询审计日志（只读视图）
    pub fn query_logs(
        &self,
        session_id: Option<Uuid>,
        start_time: Option<i64>,
        end_time: Option<i64>,
        limit: usize,
    ) -> Result<Vec<NTAAuditLog>, PersistenceError> {
        let conn = self.db.get_connection()?;
        
        let mut sql = String::from(
            "SELECT log_id, context, log_type, issuer, issuance_date, 
                    credential_subject, proof_type, proof_created, proof_purpose,
                    verification_method, proof_value, previous_log_hash
             FROM audit_logs WHERE 1=1"
        );
        
        if session_id.is_some() {
            sql.push_str(" AND credential_subject LIKE ?");
        }
        if start_time.is_some() {
            sql.push_str(" AND issuance_date >= ?");
        }
        if end_time.is_some() {
            sql.push_str(" AND issuance_date <= ?");
        }
        
        sql.push_str(" ORDER BY issuance_date DESC LIMIT ?");
        
        // ... 参数绑定和查询执行
        
        // 注意：此查询仅用于审计分析，禁止用于业务逻辑决策
        // 返回的数据已脱敏处理
        todo!()
    }
    
    fn compute_log_hash(log: &NTAAuditLog) -> String {
        let canonical = format!("{}{}", 
            log.previous_log_hash.as_deref().unwrap_or(""),
            serde_json::to_string(&log.credential_subject).unwrap_or_default()
        );
        let mut hasher = Sha256::new();
        hasher.update(canonical);
        format!("{:x}", hasher.finalize())
    }
}
```

### 4.4 Merkle链实现

```rust
/// Merkle链 - 不可篡改验证
pub struct MerkleChain {
    last_hash: Mutex<Option<String>>,
}

impl MerkleChain {
    /// 计算当前日志哈希
    pub fn compute_hash(&self, log: &NTAAuditLog) -> String {
        let content = format!(
            "{}|{}|{}|{}",
            log.previous_log_hash.as_deref().unwrap_or("genesis"),
            log.issuer,
            log.issuance_date,
            serde_json::to_string(&log.credential_subject).unwrap_or_default()
        );
        
        let mut hasher = Sha256::new();
        hasher.update(content);
        format!("{:x}", hasher.finalize())
    }
    
    /// 验证链完整性
    pub fn verify_chain(&self, db: &DatabaseManager) -> Result<bool, PersistenceError> {
        let conn = db.get_connection()?;
        
        let mut stmt = conn.prepare(
            "SELECT log_id, credential_subject, previous_log_hash, log_hash 
             FROM audit_logs ORDER BY issuance_date ASC"
        )?;
        
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?;
        
        let mut previous_hash: Option<String> = None;
        
        for row in rows {
            let (log_id, content, prev_hash, stored_hash) = row?;
            
            // 验证前向链接
            if prev_hash != previous_hash {
                tracing::error!(log_id, "Merkle链断裂：前向链接不匹配");
                return Ok(false);
            }
            
            // 验证当前哈希
            let computed_hash = self.compute_hash_from_parts(&prev_hash, &content);
            if computed_hash != stored_hash {
                tracing::error!(log_id, "Merkle链断裂：哈希验证失败");
                return Ok(false);
            }
            
            previous_hash = Some(stored_hash);
        }
        
        tracing::info!("Merkle链完整性验证通过");
        Ok(true)
    }
}
```

## 5. 性能优化

### 5.1 WAL模式配置

```rust
impl DatabaseManager {
    /// 优化配置（PDF要求）
    fn apply_optimizations(&self, conn: &Connection) -> Result<(), PersistenceError> {
        // WAL模式 - 读写并发，快速写入
        conn.execute_batch("PRAGMA journal_mode=WAL;")?;
        
        // NORMAL同步 - 平衡性能与持久化
        conn.execute_batch("PRAGMA synchronous=NORMAL;")?;
        
        // 64MB页缓存
        conn.execute_batch("PRAGMA cache_size=-64000;")?;
        
        // 临时表存内存
        conn.execute_batch("PRAGMA temp_store=MEMORY;")?;
        
        // 增加mmap大小（如果支持）
        conn.execute_batch("PRAGMA mmap_size=268435456;")?; // 256MB
        
        Ok(())
    }
}
```

### 5.2 批量写入优化

```rust
/// 审计日志批量写入器
pub struct AuditBatchWriter {
    store: Arc<AuditStore>,
    buffer: Vec<NTAAuditLog>,
    flush_interval: Duration,
    max_batch_size: usize,
    last_flush: Instant,
}

impl AuditBatchWriter {
    /// 添加日志到缓冲区
    pub fn append(&mut self, log: NTAAuditLog) -> Result<(), PersistenceError> {
        self.buffer.push(log);
        
        // 触发条件：缓冲区满 或 超时
        if self.buffer.len() >= self.max_batch_size 
            || self.last_flush.elapsed() >= self.flush_interval {
            self.flush()?;
        }
        
        Ok(())
    }
    
    /// 强制刷盘
    pub fn flush(&mut self) -> Result<(), PersistenceError> {
        if self.buffer.is_empty() {
            return Ok(());
        }
        
        self.store.write_batch(&self.buffer)?;
        self.buffer.clear();
        self.last_flush = Instant::now();
        
        Ok(())
    }
}

impl Drop for AuditBatchWriter {
    fn drop(&mut self) {
        // 确保所有日志写入
        let _ = self.flush();
    }
}
```

## 6. 安全与防护

### 6.1 参数化查询（防SQL注入）

```rust
/// 规则查询示例 - 强制使用参数化查询
pub fn find_rules_by_tag(&self, tag: &str) -> Result<Vec<Rule>, PersistenceError> {
    let conn = self.db.get_connection()?;
    
    // ✅ 正确：使用?占位符
    let mut stmt = conn.prepare(
        "SELECT content FROM rules WHERE tags LIKE ?"
    )?;
    
    let pattern = format!("%{}%", tag);
    let rules = stmt.query_map([&pattern], |row| {
        let content: String = row.get(0)?;
        let rule: Rule = serde_json::from_str(&content)
            .map_err(|e| rusqlite::Error::InvalidParameterName(e.to_string()))?;
        Ok(rule)
    })?
    .collect::<Result<Vec<_>, _>>()?;
    
    Ok(rules)
    
    // ❌ 禁止：字符串拼接SQL
    // let sql = format!("SELECT content FROM rules WHERE tags LIKE '%{}%'", tag);
}
```

### 6.2 只读视图（审计查询）

```rust
/// 审计日志只读查询接口
/// 
/// 安全保证：
/// 1. 仅暴露SELECT接口
/// 2. 返回的数据已脱敏
/// 3. 禁止任何数据修改操作
pub struct AuditLogView {
    db: DatabaseManager,
}

impl AuditLogView {
    /// 查询日志（只读）
    pub fn search(&self, criteria: &SearchCriteria) -> Result<Vec<AuditLogEntry>, PersistenceError> {
        // 仅允许SELECT操作
        // 敏感字段（如具体文件路径）已脱敏
        todo!()
    }
}
```

## 7. 测试要求

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rule_version_control() {
        let store = RuleStore::new(test_db());
        
        // 创建规则v1
        let mut rule = create_test_rule("RULE-001", "1.0.0");
        store.save_rule(&rule).unwrap();
        
        // 更新到v2
        rule.version = "1.1.0".to_string();
        store.save_rule(&rule).unwrap();
        
        // 验证历史记录
        let history = store.get_rule_history("RULE-001").unwrap();
        assert_eq!(history.len(), 1); // v1备份
        
        // 回滚到v1
        store.rollback("RULE-001", "1.0.0").unwrap();
        let rolled_back = store.get_rule("RULE-001").unwrap();
        assert_eq!(rolled_back.version, "1.0.0");
    }

    #[test]
    fn test_audit_log_throughput() {
        let store = AuditStore::new(test_db());
        let logs: Vec<_> = (0..1000).map(|_| create_test_log()).collect();
        
        let start = Instant::now();
        store.write_batch(&logs).unwrap();
        let elapsed = start.elapsed();
        
        let throughput = 1000.0 / elapsed.as_secs_f64();
        assert!(throughput > 10000.0, "审计日志吞吐不足10000条/秒");
    }

    #[test]
    fn test_merkle_chain_integrity() {
        let chain = MerkleChain::new();
        let store = AuditStore::new(test_db());
        
        // 写入多条日志
        for i in 0..10 {
            let log = create_test_log();
            store.write_log(&log).unwrap();
        }
        
        // 验证链完整性
        assert!(chain.verify_chain(&store.db).unwrap());
    }
}
```

## 8. 审查检查点

- [ ] WAL模式启用（journal_mode=WAL）
- [ ] 规则库版本控制（历史表+回滚支持）
- [ ] 规则热更新原子性（临时表+事务）
- [ ] 审计日志W3C VC格式
- [ ] Ed25519签名实现
- [ ] Merkle链不可篡改验证
- [ ] 批量写入>10000条/秒
- [ ] 所有查询参数化（防SQL注入）
- [ ] 审计查询只读视图
- [ ] 无 `unwrap()`/`expect()` 生产代码

## 9. 输出位置

```
nta-enterprise/src/persistence/
├── lib.rs              # 模块导出
├── db.rs               # 数据库连接管理 (PERS-001)
├── rule_store.rs       # 规则存储 (PERS-002)
├── audit_store.rs      # 审计日志存储 (PERS-003)
├── merkle.rs           # Merkle链实现 (PERS-004)
├── pool.rs             # 连接池 (PERS-005)
├── batch.rs            # 批量写入优化
├── schema.sql          # 数据库Schema
└── error.rs            # 错误类型
```

---

*步骤版本: v1.0*
*对应PDF: 执行方案.md 第1.1.4节*
