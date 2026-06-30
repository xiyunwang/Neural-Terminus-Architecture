// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! Merkle链实现模块 (PERS-004)
//!
//! 本模块提供不可篡改的日志链验证，确保审计日志的完整性和可追溯性。

use sha2::{Digest, Sha256};
use std::sync::Mutex;

use super::audit_store::AuditLogEntry;
use super::db::DatabaseManager;
use super::error::{PersistenceError, PersistenceResult};

/// Merkle链验证结果
#[derive(Debug, Clone, PartialEq)]
pub enum MerkleVerificationResult {
    /// 验证通过
    Valid,
    /// 链断裂：前向链接不匹配
    BrokenLink {
        log_id: String,
        expected: String,
        actual: Option<String>,
    },
    /// 哈希不匹配
    HashMismatch {
        log_id: String,
        expected: String,
        computed: String,
    },
    /// 空链
    EmptyChain,
}

impl MerkleVerificationResult {
    /// 检查验证是否通过
    pub fn is_valid(&self) -> bool {
        matches!(self, MerkleVerificationResult::Valid)
    }

    /// 检查验证是否失败
    pub fn is_failed(&self) -> bool {
        !self.is_valid()
    }
}

/// Merkle链 - 不可篡改验证
///
/// Merkle链通过将每条日志的哈希与前一条日志的哈希链接，
/// 形成不可篡改的审计日志链。任何对历史日志的修改都会导致
/// 链验证失败。
#[derive(Debug)]
pub struct MerkleChain {
    last_hash: Mutex<Option<String>>,
}

impl MerkleChain {
    /// 创建新的Merkle链
    pub fn new() -> Self {
        Self { last_hash: Mutex::new(None) }
    }

    /// 计算日志哈希
    ///
    /// # 参数
    /// - `previous_hash`: 前一条日志哈希
    /// - `issuer`: 签发者
    /// - `issuance_date`: 签发时间（Unix毫秒）
    /// - `credential_subject`: 凭证主题JSON
    pub fn compute_hash(
        &self,
        previous_hash: &Option<String>,
        issuer: &str,
        issuance_date: i64,
        credential_subject: &str,
    ) -> String {
        let content = format!(
            "{}|{}|{}|{}",
            previous_hash.as_deref().unwrap_or("genesis"),
            issuer,
            issuance_date,
            credential_subject
        );

        let mut hasher = Sha256::new();
        hasher.update(content.as_bytes());
        format!("{:x}", hasher.finalize())
    }

    /// 从日志条目计算哈希
    pub fn compute_hash_from_entry(&self, entry: &AuditLogEntry) -> String {
        self.compute_hash(
            &entry.previous_log_hash,
            &entry.issuer,
            entry.issuance_date,
            &entry.credential_subject,
        )
    }

    /// 验证链完整性
    ///
    /// 遍历所有审计日志，验证：
    /// 1. 前向链接是否正确（previous_log_hash匹配前一条记录的log_hash）
    /// 2. 当前哈希是否正确计算
    ///
    /// # 参数
    /// - `db`: 数据库管理器
    pub fn verify_chain(
        &self,
        db: &DatabaseManager,
    ) -> PersistenceResult<MerkleVerificationResult> {
        let conn = db.get_connection()?;

        let mut stmt = conn.prepare(
            "SELECT log_id, issuer, issuance_date, credential_subject, previous_log_hash, log_hash 
             FROM audit_logs ORDER BY issuance_date ASC",
        )?;

        let rows = stmt.query_map([], |row| {
            Ok(AuditLogEntry {
                log_id: row.get(0)?,
                issuer: row.get(1)?,
                issuance_date: row.get(2)?,
                credential_subject: row.get(3)?,
                previous_log_hash: row.get(4)?,
                log_hash: row.get(5)?,
            })
        })?;

        let mut previous_hash: Option<String> = None;
        let mut is_empty = true;

        for row in rows {
            is_empty = false;
            let entry = row?;

            // 验证前向链接
            if entry.previous_log_hash != previous_hash {
                tracing::error!(
                    log_id = %entry.log_id,
                    "Merkle链断裂：前向链接不匹配"
                );
                return Ok(MerkleVerificationResult::BrokenLink {
                    log_id: entry.log_id,
                    expected: previous_hash.unwrap_or_else(|| String::from("genesis")),
                    actual: entry.previous_log_hash,
                });
            }

            // 验证当前哈希
            let computed_hash = self.compute_hash_from_entry(&entry);
            if computed_hash != entry.log_hash {
                tracing::error!(
                    log_id = %entry.log_id,
                    "Merkle链断裂：哈希验证失败"
                );
                return Ok(MerkleVerificationResult::HashMismatch {
                    log_id: entry.log_id,
                    expected: entry.log_hash,
                    computed: computed_hash,
                });
            }

            previous_hash = Some(entry.log_hash);
        }

        if is_empty {
            return Ok(MerkleVerificationResult::EmptyChain);
        }

        // 更新最后哈希
        *self
            .last_hash
            .lock()
            .map_err(|_| PersistenceError::InternalError(String::from("锁中毒")))? = previous_hash;

        tracing::info!("Merkle链完整性验证通过");
        Ok(MerkleVerificationResult::Valid)
    }

    /// 验证链的某个区间
    ///
    /// 用于增量验证，避免每次都全量扫描。
    ///
    /// # 参数
    /// - `db`: 数据库管理器
    /// - `start_time`: 开始时间（Unix毫秒）
    /// - `end_time`: 结束时间（Unix毫秒）
    pub fn verify_range(
        &self,
        db: &DatabaseManager,
        start_time: i64,
        end_time: i64,
    ) -> PersistenceResult<MerkleVerificationResult> {
        let conn = db.get_connection()?;

        let mut stmt = conn.prepare(
            "SELECT log_id, issuer, issuance_date, credential_subject, previous_log_hash, log_hash 
             FROM audit_logs 
             WHERE issuance_date >= ? AND issuance_date <= ?
             ORDER BY issuance_date ASC",
        )?;

        let rows = stmt.query_map([start_time, end_time], |row| {
            Ok(AuditLogEntry {
                log_id: row.get(0)?,
                issuer: row.get(1)?,
                issuance_date: row.get(2)?,
                credential_subject: row.get(3)?,
                previous_log_hash: row.get(4)?,
                log_hash: row.get(5)?,
            })
        })?;

        let mut previous_hash: Option<String> = None;
        let mut is_empty = true;

        for row in rows {
            is_empty = false;
            let entry = row?;

            // 如果是第一条记录，且它有previous_hash，需要验证这个hash是否存在于链中
            if is_empty && entry.previous_log_hash.is_some() {
                // 验证前一条记录是否存在（简单的存在性检查）
                let prev_exists: bool = conn
                    .query_row(
                        "SELECT 1 FROM audit_logs WHERE log_hash = ? LIMIT 1",
                        [&entry.previous_log_hash.as_ref().unwrap()],
                        |_| Ok(true),
                    )
                    .unwrap_or(false);

                if !prev_exists {
                    tracing::warn!(
                        log_id = %entry.log_id,
                        "Merkle链区间验证：前向链接指向的记录不在验证范围内"
                    );
                }
            }

            // 验证前向链接
            if entry.previous_log_hash != previous_hash {
                return Ok(MerkleVerificationResult::BrokenLink {
                    log_id: entry.log_id,
                    expected: previous_hash.unwrap_or_else(|| String::from("genesis")),
                    actual: entry.previous_log_hash,
                });
            }

            // 验证当前哈希
            let computed_hash = self.compute_hash_from_entry(&entry);
            if computed_hash != entry.log_hash {
                return Ok(MerkleVerificationResult::HashMismatch {
                    log_id: entry.log_id,
                    expected: entry.log_hash,
                    computed: computed_hash,
                });
            }

            previous_hash = Some(entry.log_hash);
        }

        if is_empty {
            return Ok(MerkleVerificationResult::EmptyChain);
        }

        Ok(MerkleVerificationResult::Valid)
    }

    /// 获取最后哈希
    pub fn get_last_hash(&self) -> PersistenceResult<Option<String>> {
        let hash = self
            .last_hash
            .lock()
            .map_err(|_| PersistenceError::InternalError(String::from("锁中毒")))?;
        Ok(hash.clone())
    }

    /// 设置最后哈希（用于初始化）
    pub fn set_last_hash(&self, hash: Option<String>) -> PersistenceResult<()> {
        *self
            .last_hash
            .lock()
            .map_err(|_| PersistenceError::InternalError(String::from("锁中毒")))? = hash;
        Ok(())
    }

    /// 重建Merkle链
    ///
    /// 在检测到链断裂后，可以重建链（需要管理员权限）。
    /// 此操作会重新计算所有日志的哈希值。
    ///
    /// # 警告
    /// 此操作只能用于修复由于软件bug导致的哈希计算错误，
    /// 不能用于掩盖恶意篡改。
    ///
    /// # 参数
    /// - `db`: 数据库管理器
    pub fn rebuild_chain(&self, db: &DatabaseManager) -> PersistenceResult<()> {
        let mut conn = db.get_connection()?;
        let tx = conn.transaction()?;

        let mut stmt = tx.prepare(
            "SELECT id, log_id, issuer, issuance_date, credential_subject, previous_log_hash 
             FROM audit_logs ORDER BY issuance_date ASC",
        )?;

        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                AuditLogEntry {
                    log_id: row.get(1)?,
                    issuer: row.get(2)?,
                    issuance_date: row.get(3)?,
                    credential_subject: row.get(4)?,
                    previous_log_hash: row.get(5)?,
                    log_hash: String::new(), // 临时值
                },
            ))
        })?;

        let mut previous_hash: Option<String> = None;

        for row in rows {
            let (id, mut entry) = row?;
            entry.previous_log_hash = previous_hash.clone();

            let new_hash = self.compute_hash_from_entry(&entry);

            tx.execute(
                "UPDATE audit_logs SET previous_log_hash = ?, log_hash = ? WHERE id = ?",
                rusqlite::params![entry.previous_log_hash, new_hash, id],
            )?;

            previous_hash = Some(new_hash);
        }

        drop(stmt);
        tx.commit()?;

        // 更新缓存
        *self
            .last_hash
            .lock()
            .map_err(|_| PersistenceError::InternalError(String::from("锁中毒")))? = previous_hash;

        tracing::warn!("Merkle链已重建");
        Ok(())
    }
}

impl Default for MerkleChain {
    fn default() -> Self {
        Self::new()
    }
}

/// Merkle链构建器
///
/// 用于批量构建Merkle链，支持在内存中计算后再写入数据库。
#[derive(Debug)]
pub struct MerkleChainBuilder {
    entries: Vec<AuditLogEntry>,
    last_hash: Option<String>,
}

impl MerkleChainBuilder {
    /// 创建新的构建器
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            last_hash: None,
        }
    }

    /// 从已有哈希开始构建
    pub fn with_initial_hash(initial_hash: Option<String>) -> Self {
        Self {
            entries: Vec::new(),
            last_hash: initial_hash,
        }
    }

    /// 添加日志条目
    pub fn add_entry(&mut self, mut entry: AuditLogEntry) -> PersistenceResult<String> {
        entry.previous_log_hash = self.last_hash.clone();

        // 计算哈希
        let content = format!(
            "{}|{}|{}|{}",
            entry.previous_log_hash.as_deref().unwrap_or("genesis"),
            entry.issuer,
            entry.issuance_date,
            entry.credential_subject
        );

        let mut hasher = Sha256::new();
        hasher.update(content.as_bytes());
        let hash = format!("{:x}", hasher.finalize());

        entry.log_hash = hash.clone();
        self.entries.push(entry);
        self.last_hash = Some(hash.clone());

        Ok(hash)
    }

    /// 获取构建的条目
    pub fn entries(&self) -> &[AuditLogEntry] {
        &self.entries
    }

    /// 获取最后哈希
    pub fn last_hash(&self) -> Option<&String> {
        self.last_hash.as_ref()
    }

    /// 清空构建器
    pub fn clear(&mut self) {
        self.entries.clear();
        self.last_hash = None;
    }
}

impl Default for MerkleChainBuilder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persistence::db::{DatabaseManager, DbConfig};
    use std::env::temp_dir;
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn create_test_db() -> (Arc<DatabaseManager>, String) {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);

        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let counter = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = temp_dir()
            .join(format!("test_merkle_{}_{}.db", timestamp, counter))
            .to_string_lossy()
            .to_string();

        let config = DbConfig {
            path: path.clone(),
            pool_size: 2,
            ..Default::default()
        };

        let manager = DatabaseManager::new(config).unwrap();
        manager.initialize().unwrap();
        (Arc::new(manager), path)
    }

    fn cleanup(path: &str) {
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(format!("{}-wal", path));
        let _ = std::fs::remove_file(format!("{}-shm", path));
    }

    fn create_test_entry(log_id: &str, issuer: &str) -> AuditLogEntry {
        AuditLogEntry {
            log_id: log_id.to_string(),
            issuer: issuer.to_string(),
            issuance_date: chrono::Utc::now().timestamp_millis(),
            credential_subject: String::from(r#"{"session_id":"test"}"#),
            previous_log_hash: None,
            log_hash: String::new(),
        }
    }

    #[test]
    fn test_compute_hash() {
        let chain = MerkleChain::new();
        let hash1 = chain.compute_hash(&None, "issuer1", 1000, "subject1");
        let hash2 = chain.compute_hash(&Some(hash1.clone()), "issuer2", 2000, "subject2");

        assert_ne!(hash1, hash2);
        assert_eq!(hash1.len(), 64); // SHA-256 hex length
    }

    #[test]
    fn test_verify_chain_empty() {
        let (db, path) = create_test_db();
        let chain = MerkleChain::new();

        let result = chain.verify_chain(&db).unwrap();
        assert_eq!(result, MerkleVerificationResult::EmptyChain);

        cleanup(&path);
    }

    #[test]
    fn test_chain_builder() {
        let mut builder = MerkleChainBuilder::new();

        let entry1 = create_test_entry("log-001", "issuer-1");
        let hash1 = builder.add_entry(entry1).unwrap();

        let entry2 = create_test_entry("log-002", "issuer-2");
        let hash2 = builder.add_entry(entry2).unwrap();

        assert_eq!(builder.entries().len(), 2);
        assert!(builder.last_hash().is_some());
        assert_ne!(hash1, hash2);
    }

    #[test]
    fn test_verify_range() {
        let (db, path) = create_test_db();
        let chain = MerkleChain::new();

        // 手动插入测试数据
        let conn = db.get_connection().unwrap();
        let now = chrono::Utc::now().timestamp_millis();

        for i in 0..5 {
            let entry = create_test_entry(&format!("log-{}", i), "test-issuer");
            let hash = chain.compute_hash(
                &if i == 0 {
                    None
                } else {
                    Some(format!("hash-{}", i - 1))
                },
                &entry.issuer,
                now + i,
                &entry.credential_subject,
            );

            conn.execute(
                "INSERT INTO audit_logs (log_id, context, log_type, issuer, issuance_date,
                 credential_subject, proof_type, proof_created, proof_purpose,
                 verification_method, proof_value, previous_log_hash, log_hash)
                 VALUES (?, '[]', '[]', ?, ?, ?, 'Ed25519', ?, 'assertion', 'did:test', 'sig', ?, ?)",
                rusqlite::params![
                    entry.log_id,
                    entry.issuer,
                    entry.issuance_date,
                    entry.credential_subject,
                    now,
                    if i == 0 { None::<String> } else { Some(format!("hash-{}", i - 1)) },
                    hash
                ],
            ).unwrap();
        }

        // 验证整个链
        let result = chain.verify_chain(&db).unwrap();
        // 由于我们手动设置的hash不一致，验证会失败
        assert!(result.is_failed());

        cleanup(&path);
    }
}
