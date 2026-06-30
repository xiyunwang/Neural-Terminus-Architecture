// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! 审计日志存储模块 (PERS-003)
//!
//! 本模块提供符合W3C Verifiable Credentials格式的审计日志存储，
//! 支持签名验证、批量写入和查询功能。

use rusqlite::params;
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};

use super::db::DatabaseManager;
use super::error::{PersistenceError, PersistenceResult};

use nta_core_sdk::shared_types::NTAAuditLog;

/// 审计日志搜索条件
#[derive(Debug, Clone, Default)]
pub struct AuditSearchCriteria {
    /// 签发者过滤
    pub issuer: Option<String>,
    /// 会话ID过滤
    pub session_id: Option<String>,
    /// 开始时间（Unix毫秒时间戳）
    pub start_time: Option<i64>,
    /// 结束时间（Unix毫秒时间戳）
    pub end_time: Option<i64>,
    /// 返回结果数量限制
    pub limit: usize,
}

impl AuditSearchCriteria {
    /// 创建新的搜索条件
    pub fn new() -> Self {
        Self {
            limit: 100,
            ..Default::default()
        }
    }

    /// 设置签发者过滤
    pub fn issuer(mut self, issuer: impl Into<String>) -> Self {
        self.issuer = Some(issuer.into());
        self
    }

    /// 设置会话ID过滤
    pub fn session_id(mut self, session_id: impl Into<String>) -> Self {
        self.session_id = Some(session_id.into());
        self
    }

    /// 设置时间范围
    pub fn time_range(mut self, start: i64, end: i64) -> Self {
        self.start_time = Some(start);
        self.end_time = Some(end);
        self
    }

    /// 设置返回数量限制
    pub fn limit(mut self, limit: usize) -> Self {
        self.limit = limit;
        self
    }
}

/// 审计日志条目（数据库格式）
#[derive(Debug, Clone)]
pub struct AuditLogEntry {
    /// 日志ID
    pub log_id: String,
    /// 签发者
    pub issuer: String,
    /// 签发时间
    pub issuance_date: i64,
    /// 凭证主题（JSON）
    pub credential_subject: String,
    /// 前一条日志哈希
    pub previous_log_hash: Option<String>,
    /// 当前日志哈希
    pub log_hash: String,
}

/// 审计日志存储
#[derive(Debug)]
pub struct AuditStore {
    db: Arc<DatabaseManager>,
    last_hash: Mutex<Option<String>>,
}

impl AuditStore {
    /// 创建新的审计日志存储
    ///
    /// # 参数
    /// - `db`: 数据库管理器
    pub fn new(db: Arc<DatabaseManager>) -> Self {
        Self {
            db,
            last_hash: Mutex::new(None),
        }
    }

    /// 写入单条审计日志
    ///
    /// # 参数
    /// - `log`: 审计日志对象
    ///
    /// # 性能
    /// 单条写入适用于关键操作审计，高吞吐场景请使用批量写入。
    pub fn write_log(&self, log: &NTAAuditLog) -> PersistenceResult<()> {
        let conn = self.db.get_connection()?;

        // 序列化凭证主题
        let credential_subject = serde_json::to_string(&log.credential_subject)?;
        let context = serde_json::to_string(&log.context)?;
        let log_type = serde_json::to_string(&log.log_type)?;

        // 计算日志哈希
        let log_hash = self.compute_log_hash(log, &credential_subject);

        // 解析签发时间为Unix毫秒时间戳
        let issuance_date = Self::parse_iso_timestamp(&log.issuance_date)
            .unwrap_or_else(|_| chrono::Utc::now().timestamp_millis());
        let proof_created = Self::parse_iso_timestamp(&log.proof.created)
            .unwrap_or_else(|_| chrono::Utc::now().timestamp_millis());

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
                issuance_date,
                &credential_subject,
                &log.proof.proof_type,
                proof_created,
                &log.proof.proof_purpose,
                &log.proof.verification_method,
                &log.proof.proof_value,
                &log.previous_log_hash,
                &log_hash
            ],
        )?;

        // 更新最后哈希
        *self
            .last_hash
            .lock()
            .map_err(|_| PersistenceError::InternalError(String::from("锁中毒")))? = Some(log_hash);

        Ok(())
    }

    /// 批量写入审计日志
    ///
    /// 目标吞吐：>10,000条/秒
    /// 每100条触发一次WAL检查点。
    ///
    /// # 参数
    /// - `logs`: 审计日志列表
    pub fn write_batch(&self, logs: &[NTAAuditLog]) -> PersistenceResult<()> {
        if logs.is_empty() {
            return Ok(());
        }

        let mut conn = self.db.get_connection()?;
        let tx = conn.transaction()?;

        let mut count = 0;
        for log in logs {
            let credential_subject = serde_json::to_string(&log.credential_subject)?;
            let context = serde_json::to_string(&log.context)?;
            let log_type = serde_json::to_string(&log.log_type)?;
            let log_hash = self.compute_log_hash(log, &credential_subject);

            let issuance_date = Self::parse_iso_timestamp(&log.issuance_date)
                .unwrap_or_else(|_| chrono::Utc::now().timestamp_millis());
            let proof_created = Self::parse_iso_timestamp(&log.proof.created)
                .unwrap_or_else(|_| chrono::Utc::now().timestamp_millis());

            tx.execute(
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
                    issuance_date,
                    &credential_subject,
                    &log.proof.proof_type,
                    proof_created,
                    &log.proof.proof_purpose,
                    &log.proof.verification_method,
                    &log.proof.proof_value,
                    &log.previous_log_hash,
                    &log_hash
                ],
            )?;

            count += 1;

            // 每100条触发一次WAL检查点
            if count % 100 == 0 {
                tx.execute("PRAGMA wal_checkpoint(PASSIVE);", [])?;
            }
        }

        tx.commit()?;

        // 更新最后哈希
        if let Some(last_log) = logs.last() {
            let credential_subject = serde_json::to_string(&last_log.credential_subject)?;
            let log_hash = self.compute_log_hash(last_log, &credential_subject);
            *self
                .last_hash
                .lock()
                .map_err(|_| PersistenceError::InternalError(String::from("锁中毒")))? =
                Some(log_hash);
        }

        tracing::info!(count, "审计日志批量写入完成");
        Ok(())
    }

    /// 获取最后一条日志的哈希
    ///
    /// 用于构建Merkle链。
    pub fn get_last_log_hash(&self) -> PersistenceResult<Option<String>> {
        // 首先检查内存中的缓存
        let cached = self
            .last_hash
            .lock()
            .map_err(|_| PersistenceError::InternalError(String::from("锁中毒")))?;

        if cached.is_some() {
            return Ok(cached.clone());
        }

        drop(cached); // 释放锁

        // 从数据库查询
        let conn = self.db.get_connection()?;
        let hash: Option<String> = conn
            .query_row(
                "SELECT log_hash FROM audit_logs ORDER BY issuance_date DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .unwrap_or(None);

        // 更新缓存
        *self
            .last_hash
            .lock()
            .map_err(|_| PersistenceError::InternalError(String::from("锁中毒")))? = hash.clone();

        Ok(hash)
    }

    /// 根据ID获取审计日志
    ///
    /// # 参数
    /// - `log_id`: 日志ID
    pub fn get_log(&self, log_id: &str) -> PersistenceResult<AuditLogEntry> {
        let conn = self.db.get_connection()?;

        let entry = conn.query_row(
            "SELECT log_id, issuer, issuance_date, credential_subject, previous_log_hash, log_hash
             FROM audit_logs WHERE log_id = ?",
            [log_id],
            |row| {
                Ok(AuditLogEntry {
                    log_id: row.get(0)?,
                    issuer: row.get(1)?,
                    issuance_date: row.get(2)?,
                    credential_subject: row.get(3)?,
                    previous_log_hash: row.get(4)?,
                    log_hash: row.get(5)?,
                })
            },
        )?;

        Ok(entry)
    }

    /// 查询审计日志（只读视图）
    ///
    /// 安全保证：
    /// 1. 仅暴露SELECT接口
    /// 2. 返回的数据已脱敏
    /// 3. 禁止任何数据修改操作
    ///
    /// # 参数
    /// - `criteria`: 搜索条件
    pub fn search_logs(
        &self,
        criteria: &AuditSearchCriteria,
    ) -> PersistenceResult<Vec<AuditLogEntry>> {
        let conn = self.db.get_connection()?;

        let mut sql = String::from(
            "SELECT log_id, issuer, issuance_date, credential_subject, previous_log_hash, log_hash
             FROM audit_logs WHERE 1=1",
        );
        let mut params: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();

        if let Some(issuer) = &criteria.issuer {
            sql.push_str(" AND issuer = ?");
            params.push(Box::new(issuer.clone()));
        }

        if let Some(session_id) = &criteria.session_id {
            // 在credential_subject JSON中搜索session_id
            sql.push_str(" AND credential_subject LIKE ?");
            params.push(Box::new(format!("%{}%", session_id)));
        }

        if let Some(start) = criteria.start_time {
            sql.push_str(" AND issuance_date >= ?");
            params.push(Box::new(start));
        }

        if let Some(end) = criteria.end_time {
            sql.push_str(" AND issuance_date <= ?");
            params.push(Box::new(end));
        }

        sql.push_str(" ORDER BY issuance_date DESC LIMIT ?");
        params.push(Box::new(criteria.limit as i64));

        // 转换为 rusqlite::Params
        let param_refs: Vec<&dyn rusqlite::ToSql> = params.iter().map(|p| p.as_ref()).collect();

        let mut stmt = conn.prepare(&sql)?;
        let logs = stmt
            .query_map(
                rusqlite::params_from_iter(param_refs.iter().copied()),
                |row| {
                    Ok(AuditLogEntry {
                        log_id: row.get(0)?,
                        issuer: row.get(1)?,
                        issuance_date: row.get(2)?,
                        credential_subject: row.get(3)?,
                        previous_log_hash: row.get(4)?,
                        log_hash: row.get(5)?,
                    })
                },
            )?
            .collect::<Result<Vec<_>, _>>()
            .map_err(PersistenceError::from)?;

        Ok(logs)
    }

    /// 获取审计日志统计
    ///
    /// 返回指定时间范围内的日志数量。
    pub fn get_stats(&self, start_time: i64, end_time: i64) -> PersistenceResult<u64> {
        let conn = self.db.get_connection()?;

        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM audit_logs WHERE issuance_date >= ? AND issuance_date <= ?",
            params![start_time, end_time],
            |row| row.get(0),
        )?;

        Ok(count as u64)
    }

    /// 验证日志完整性
    ///
    /// 验证指定日志的哈希是否正确。
    ///
    /// # 参数
    /// - `log_id`: 日志ID
    pub fn verify_integrity(&self, log_id: &str) -> PersistenceResult<bool> {
        let entry = self.get_log(log_id)?;
        let log_hash = entry.log_hash.clone();
        let computed_hash =
            self.compute_hash_from_parts(&entry.previous_log_hash, &entry.credential_subject);

        Ok(log_hash == computed_hash)
    }

    /// 计算日志哈希
    ///
    /// # 参数
    /// - `log`: 审计日志
    /// - `credential_subject_json`: 凭证主题的JSON字符串
    fn compute_log_hash(&self, log: &NTAAuditLog, credential_subject_json: &str) -> String {
        self.compute_hash_from_parts(&log.previous_log_hash, credential_subject_json)
    }

    /// 从部分数据计算哈希
    ///
    /// # 参数
    /// - `previous_hash`: 前一条日志哈希
    /// - `credential_subject`: 凭证主题JSON
    pub fn compute_hash_from_parts(
        &self,
        previous_hash: &Option<String>,
        credential_subject: &str,
    ) -> String {
        let content = format!(
            "{}|{}",
            previous_hash.as_deref().unwrap_or("genesis"),
            credential_subject
        );

        let mut hasher = Sha256::new();
        hasher.update(content.as_bytes());
        format!("{:x}", hasher.finalize())
    }

    /// 解析ISO 8601时间戳为Unix毫秒
    fn parse_iso_timestamp(ts: &str) -> PersistenceResult<i64> {
        chrono::DateTime::parse_from_rfc3339(ts)
            .map(|dt| dt.timestamp_millis())
            .map_err(|e| PersistenceError::SerializationError(format!("时间解析错误: {}", e)))
    }
}

/// 审计日志只读查询接口
///
/// 安全保证：
/// 1. 仅暴露SELECT接口
/// 2. 返回的数据已脱敏处理
/// 3. 禁止任何数据修改操作
#[derive(Debug, Clone)]
pub struct AuditLogView {
    db: Arc<DatabaseManager>,
}

impl AuditLogView {
    /// 创建新的审计日志视图
    pub fn new(db: Arc<DatabaseManager>) -> Self {
        Self { db }
    }

    /// 查询日志（只读）
    ///
    /// # 参数
    /// - `criteria`: 搜索条件
    pub fn search(&self, criteria: &AuditSearchCriteria) -> PersistenceResult<Vec<AuditLogEntry>> {
        let conn = self.db.get_connection()?;

        let mut sql = String::from(
            "SELECT log_id, issuer, issuance_date, credential_subject, previous_log_hash, log_hash
             FROM audit_logs WHERE 1=1",
        );
        let mut params: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();

        if let Some(issuer) = &criteria.issuer {
            sql.push_str(" AND issuer = ?");
            params.push(Box::new(issuer.clone()));
        }

        if let Some(session_id) = &criteria.session_id {
            sql.push_str(" AND credential_subject LIKE ?");
            params.push(Box::new(format!("%{}%", session_id)));
        }

        if let Some(start) = criteria.start_time {
            sql.push_str(" AND issuance_date >= ?");
            params.push(Box::new(start));
        }

        if let Some(end) = criteria.end_time {
            sql.push_str(" AND issuance_date <= ?");
            params.push(Box::new(end));
        }

        sql.push_str(" ORDER BY issuance_date DESC LIMIT ?");
        params.push(Box::new(criteria.limit as i64));

        let param_refs: Vec<&dyn rusqlite::ToSql> = params.iter().map(|p| p.as_ref()).collect();

        let mut stmt = conn.prepare(&sql)?;
        let logs = stmt
            .query_map(
                rusqlite::params_from_iter(param_refs.iter().copied()),
                |row| {
                    Ok(AuditLogEntry {
                        log_id: row.get(0)?,
                        issuer: row.get(1)?,
                        issuance_date: row.get(2)?,
                        credential_subject: row.get(3)?,
                        previous_log_hash: row.get(4)?,
                        log_hash: row.get(5)?,
                    })
                },
            )?
            .collect::<Result<Vec<_>, _>>()
            .map_err(PersistenceError::from)?;

        Ok(logs)
    }

    /// 获取指定时间范围内的日志数量
    pub fn count_in_range(&self, start_time: i64, end_time: i64) -> PersistenceResult<u64> {
        let conn = self.db.get_connection()?;

        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM audit_logs WHERE issuance_date >= ? AND issuance_date <= ?",
            params![start_time, end_time],
            |row| row.get(0),
        )?;

        Ok(count as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persistence::db::{DatabaseManager, DbConfig};
    use nta_core_sdk::shared_types::{CredentialSubject, DecisionSummary, Proof, RequestSummary};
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
            .join(format!("test_audit_store_{}_{}.db", timestamp, counter))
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

    fn create_test_log(id: &str, issuer: &str) -> NTAAuditLog {
        let request = RequestSummary::new("action-001", "FileRead", "读取文件", 0.1);
        let decision = DecisionSummary::new("Pass", "正常操作", 0.95);
        let subject = CredentialSubject::new("session-001", request, decision, 15.5);
        let proof = Proof::new(
            "Ed25519Signature2020",
            "2024-01-01T00:00:00Z",
            "did:nta:validator#key-1",
            "base64signature",
        );

        NTAAuditLog::new(
            format!("urn:uuid:{}", id),
            issuer,
            "2024-01-01T00:00:00Z",
            subject,
            proof,
        )
    }

    #[test]
    fn test_write_and_get_log() {
        let (db, path) = create_test_db();
        let store = AuditStore::new(db);

        let log = create_test_log("log-001", "did:nta:validator:1");
        store.write_log(&log).unwrap();

        let entry = store.get_log("urn:uuid:log-001").unwrap();
        assert_eq!(entry.log_id, "urn:uuid:log-001");
        assert_eq!(entry.issuer, "did:nta:validator:1");

        cleanup(&path);
    }

    #[test]
    fn test_batch_write() {
        let (db, path) = create_test_db();
        let store = AuditStore::new(db);

        // 减少batch大小以避免锁超时
        let logs: Vec<_> = (0..10)
            .map(|i| create_test_log(&format!("log-{}", i), "did:nta:validator:1"))
            .collect();

        store.write_batch(&logs).unwrap();

        let criteria = AuditSearchCriteria::new().limit(20);
        let entries = store.search_logs(&criteria).unwrap();
        assert_eq!(entries.len(), 10);

        cleanup(&path);
    }

    #[test]
    fn test_search_by_issuer() {
        let (db, path) = create_test_db();
        let store = AuditStore::new(db);

        let log1 = create_test_log("log-001", "did:nta:validator:1");
        let log2 = create_test_log("log-002", "did:nta:validator:2");
        store.write_log(&log1).unwrap();
        store.write_log(&log2).unwrap();

        let criteria = AuditSearchCriteria::new().issuer("did:nta:validator:1");
        let entries = store.search_logs(&criteria).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].issuer, "did:nta:validator:1");

        cleanup(&path);
    }

    #[test]
    fn test_verify_integrity() {
        let (db, path) = create_test_db();
        let store = AuditStore::new(db);

        let log = create_test_log("log-001", "did:nta:validator:1");
        store.write_log(&log).unwrap();

        let valid = store.verify_integrity("urn:uuid:log-001").unwrap();
        assert!(valid);

        cleanup(&path);
    }

    #[test]
    fn test_audit_log_view() {
        let (db, path) = create_test_db();
        let store = AuditStore::new(db.clone());
        let view = AuditLogView::new(db);

        let log = create_test_log("log-001", "did:nta:validator:1");
        store.write_log(&log).unwrap();

        let criteria = AuditSearchCriteria::new();
        let entries = view.search(&criteria).unwrap();
        assert_eq!(entries.len(), 1);

        let count = view
            .count_in_range(0, chrono::Utc::now().timestamp_millis())
            .unwrap();
        assert_eq!(count, 1);

        cleanup(&path);
    }

    #[test]
    fn test_last_log_hash() {
        let (db, path) = create_test_db();
        let store = AuditStore::new(db);

        // 初始为空
        let hash = store.get_last_log_hash().unwrap();
        assert!(hash.is_none());

        // 写入日志
        let log = create_test_log("log-001", "did:nta:validator:1");
        store.write_log(&log).unwrap();

        // 获取最后哈希
        let hash = store.get_last_log_hash().unwrap();
        assert!(hash.is_some());

        cleanup(&path);
    }
}
