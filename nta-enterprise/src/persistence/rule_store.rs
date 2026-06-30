// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! 规则存储模块 (PERS-002)
//!
//! 本模块提供规则库的持久化存储，支持版本控制、热更新和回滚功能。

use rusqlite::params;
use sha2::{Digest, Sha256};
use std::sync::Arc;

use super::db::DatabaseManager;
use super::error::{PersistenceError, PersistenceResult};

/// 规则历史记录
#[derive(Debug, Clone)]
pub struct RuleHistoryEntry {
    /// 历史记录ID
    pub id: i64,
    /// 规则ID
    pub rule_id: String,
    /// 版本号
    pub version: String,
    /// 规则内容（JSON）
    pub content: String,
    /// 校验和
    pub checksum: String,
    /// 变更时间（Unix时间戳）
    pub changed_at: i64,
    /// 变更者
    pub changed_by: Option<String>,
    /// 变更原因
    pub change_reason: Option<String>,
}

/// 规则摘要（列表视图）
#[derive(Debug, Clone)]
pub struct RuleSummary {
    /// 规则ID
    pub rule_id: String,
    /// 规则名称
    pub name: String,
    /// 版本号
    pub version: String,
    /// 是否启用
    pub enabled: bool,
    /// 优先级
    pub priority: u8,
    /// 标签列表（JSON数组）
    pub tags: String,
    /// 更新时间（Unix时间戳）
    pub updated_at: i64,
}

/// 规则存储
#[derive(Debug)]
pub struct RuleStore {
    db: Arc<DatabaseManager>,
}

impl RuleStore {
    /// 创建新的规则存储
    ///
    /// # 参数
    /// - `db`: 数据库管理器
    pub fn new(db: Arc<DatabaseManager>) -> Self {
        Self { db }
    }

    /// 保存规则（带版本控制）
    ///
    /// 如果规则已存在，会将当前版本备份到历史表，然后更新规则。
    /// 如果规则不存在，则直接插入新规则。
    ///
    /// # 参数
    /// - `rule`: 规则对象（必须可序列化为JSON）
    ///
    /// # 错误
    /// - `PersistenceError::SerializationError`: 序列化失败
    /// - `PersistenceError::LockTimeout`: 数据库锁定超时
    pub fn save_rule<T>(&self, rule: &T) -> PersistenceResult<()>
    where
        T: serde::Serialize,
    {
        let mut conn = self.db.get_connection()?;

        // 序列化规则内容为JSON
        let content = serde_json::to_string(rule)?;
        let checksum = Self::compute_checksum(&content);

        // 提取规则元数据（需要反序列化为中间格式）
        let rule_data: serde_json::Value = serde_json::from_str(&content)
            .map_err(|e| PersistenceError::SerializationError(e.to_string()))?;

        let rule_id = rule_data["rule_id"]
            .as_str()
            .ok_or_else(|| PersistenceError::InvalidRuleSyntax(String::from("缺少rule_id")))?;
        let name = rule_data["name"]
            .as_str()
            .ok_or_else(|| PersistenceError::InvalidRuleSyntax(String::from("缺少name")))?;
        let version = rule_data["metadata"]["version"].as_str().unwrap_or("1.0.0");
        let description = rule_data["description"].as_str();
        let enabled = rule_data["enabled"].as_bool().unwrap_or(true);
        let priority = rule_data["priority"].as_u64().unwrap_or(50) as u8;
        let tags = rule_data["tags"]
            .as_array()
            .map(|t| serde_json::to_string(t).unwrap_or_else(|_| String::from("[]")))
            .unwrap_or_else(|| String::from("[]"));
        let author = rule_data["metadata"]["author"].as_str().unwrap_or("system");

        let tx = conn.transaction()?;

        // 检查规则是否存在
        let exists: bool = tx
            .query_row("SELECT 1 FROM rules WHERE rule_id = ?", [rule_id], |_| {
                Ok(true)
            })
            .unwrap_or(false);

        let now = chrono::Utc::now().timestamp();

        if exists {
            // 备份当前版本到历史表
            tx.execute(
                "INSERT INTO rule_history (rule_id, version, content, checksum, changed_at, changed_by, change_reason)
                 SELECT rule_id, version, content, checksum, updated_at, author, '规则更新' FROM rules WHERE rule_id = ?",
                [rule_id],
            )?;

            // 更新规则
            tx.execute(
                "UPDATE rules SET
                    name = ?, description = ?, version = ?, content = ?, checksum = ?,
                    enabled = ?, priority = ?, tags = ?, updated_at = ?, author = ?
                 WHERE rule_id = ?",
                params![
                    name,
                    description,
                    version,
                    content,
                    checksum,
                    enabled,
                    priority,
                    tags,
                    now,
                    author,
                    rule_id
                ],
            )?;
        } else {
            // 插入新规则
            tx.execute(
                "INSERT INTO rules (rule_id, name, description, version, content, checksum,
                    enabled, priority, tags, author, created_at, updated_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                params![
                    rule_id,
                    name,
                    description,
                    version,
                    content,
                    checksum,
                    enabled,
                    priority,
                    tags,
                    author,
                    now,
                    now
                ],
            )?;
        }

        tx.commit()?;
        tracing::info!(rule_id, version, "规则保存成功");
        Ok(())
    }

    /// 规则热更新（原子切换）
    ///
    /// 流程：新规则写入临时表 → 校验checksum与语法 → 原子性切换enabled标志
    ///
    /// # 参数
    /// - `rules`: 新规则列表
    ///
    /// # 性能
    /// 热更新操作应在100ms内完成。
    pub fn hot_update<T>(&self, rules: &[T]) -> PersistenceResult<()>
    where
        T: serde::Serialize,
    {
        let mut conn = self.db.get_connection()?;
        let tx = conn.transaction()?;

        // 创建临时表
        tx.execute_batch(
            "CREATE TEMP TABLE IF NOT EXISTS temp_rules AS SELECT * FROM rules WHERE 0=1;",
        )?;
        tx.execute_batch("DELETE FROM temp_rules;")?;

        // 写入新规则到临时表并校验
        for rule in rules {
            let content = serde_json::to_string(rule)?;
            let checksum = Self::compute_checksum(&content);

            // 解析规则元数据
            let rule_data: serde_json::Value = serde_json::from_str(&content)
                .map_err(|e| PersistenceError::SerializationError(e.to_string()))?;

            let rule_id = rule_data["rule_id"]
                .as_str()
                .ok_or_else(|| PersistenceError::InvalidRuleSyntax(String::from("缺少rule_id")))?;
            let name = rule_data["name"]
                .as_str()
                .ok_or_else(|| PersistenceError::InvalidRuleSyntax(String::from("缺少name")))?;
            let version = rule_data["metadata"]["version"].as_str().unwrap_or("1.0.0");
            let priority = rule_data["priority"].as_u64().unwrap_or(50) as u8;

            // 验证规则语法
            if let Some(conditions) = rule_data.get("conditions") {
                if conditions.is_null() {
                    return Err(PersistenceError::InvalidRuleSyntax(String::from(
                        "conditions不能为空",
                    )));
                }
            }

            tx.execute(
                "INSERT INTO temp_rules (rule_id, name, description, version, content, checksum, enabled, priority, tags, author, created_at, updated_at)
                 VALUES (?, ?, ?, ?, ?, ?, 0, ?, '[]', 'system', 0, 0)",
                params![
                    rule_id,
                    name,
                    rule_data["description"].as_str(),
                    version,
                    content,
                    checksum,
                    priority
                ],
            )?;
        }

        // 原子性切换：禁用所有旧规则，然后启用新规则
        tx.execute("UPDATE rules SET enabled = 0;", [])?;
        tx.execute(
            "INSERT OR REPLACE INTO rules (rule_id, name, description, version, content, checksum, enabled, priority, tags, author, created_at, updated_at)
             SELECT rule_id, name, description, version, content, checksum, 1, priority, tags, author, 
                    CASE WHEN created_at = 0 THEN ? ELSE created_at END,
                    ?
             FROM temp_rules",
            params![
                chrono::Utc::now().timestamp(),
                chrono::Utc::now().timestamp()
            ],
        )?;

        tx.commit()?;

        tracing::info!(updated_rules = rules.len(), "规则热更新完成");
        Ok(())
    }

    /// 加载所有启用的规则
    ///
    /// 按优先级降序返回规则列表。
    ///
    /// # 类型参数
    /// - `T`: 规则类型，必须实现`DeserializeOwned`
    pub fn load_enabled_rules<T>(&self) -> PersistenceResult<Vec<T>>
    where
        T: serde::de::DeserializeOwned,
    {
        let conn = self.db.get_connection()?;

        let mut stmt =
            conn.prepare("SELECT content FROM rules WHERE enabled = 1 ORDER BY priority DESC")?;

        let rules = stmt
            .query_map([], |row| {
                let content: String = row.get(0)?;
                let rule: T = serde_json::from_str(&content).map_err(|e| {
                    rusqlite::Error::InvalidParameterName(format!("JSON解析错误: {}", e))
                })?;
                Ok(rule)
            })?
            .collect::<Result<Vec<_>, _>>()
            .map_err(PersistenceError::from)?;

        Ok(rules)
    }

    /// 根据ID获取规则
    ///
    /// # 参数
    /// - `rule_id`: 规则ID
    pub fn get_rule<T>(&self, rule_id: &str) -> PersistenceResult<T>
    where
        T: serde::de::DeserializeOwned,
    {
        let conn = self.db.get_connection()?;

        let content: String = conn.query_row(
            "SELECT content FROM rules WHERE rule_id = ?",
            [rule_id],
            |row| row.get(0),
        )?;

        let rule: T = serde_json::from_str(&content)?;
        Ok(rule)
    }

    /// 获取规则列表摘要
    ///
    /// 返回所有规则的摘要信息（不含完整内容），用于管理界面展示。
    pub fn list_rules(&self) -> PersistenceResult<Vec<RuleSummary>> {
        let conn = self.db.get_connection()?;

        let mut stmt = conn.prepare(
            "SELECT rule_id, name, version, enabled, priority, tags, updated_at 
             FROM rules ORDER BY priority DESC, updated_at DESC",
        )?;

        let rules = stmt
            .query_map([], |row| {
                Ok(RuleSummary {
                    rule_id: row.get(0)?,
                    name: row.get(1)?,
                    version: row.get(2)?,
                    enabled: row.get(3)?,
                    priority: row.get(4)?,
                    tags: row.get(5)?,
                    updated_at: row.get(6)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()
            .map_err(PersistenceError::from)?;

        Ok(rules)
    }

    /// 根据标签查找规则
    ///
    /// 使用参数化查询防止SQL注入。
    ///
    /// # 参数
    /// - `tag`: 标签名称
    pub fn find_rules_by_tag<T>(&self, tag: &str) -> PersistenceResult<Vec<T>>
    where
        T: serde::de::DeserializeOwned,
    {
        let conn = self.db.get_connection()?;

        // 使用参数化查询防止SQL注入
        let mut stmt = conn.prepare("SELECT content FROM rules WHERE tags LIKE ?")?;

        let pattern = format!("%{}%", tag);
        let rules = stmt
            .query_map([&pattern], |row| {
                let content: String = row.get(0)?;
                let rule: T = serde_json::from_str(&content).map_err(|e| {
                    rusqlite::Error::InvalidParameterName(format!("JSON解析错误: {}", e))
                })?;
                Ok(rule)
            })?
            .collect::<Result<Vec<_>, _>>()
            .map_err(PersistenceError::from)?;

        Ok(rules)
    }

    /// 启用/禁用规则
    ///
    /// # 参数
    /// - `rule_id`: 规则ID
    /// - `enabled`: 是否启用
    pub fn set_rule_enabled(&self, rule_id: &str, enabled: bool) -> PersistenceResult<()> {
        let mut conn = self.db.get_connection()?;
        let tx = conn.transaction()?;

        // 1. 获取当前content
        let content: String = tx.query_row(
            "SELECT content FROM rules WHERE rule_id = ?",
            [rule_id],
            |row| row.get(0),
        )?;

        // 2. 更新content中的enabled字段
        let mut content_json: serde_json::Value = serde_json::from_str(&content)?;
        if let Some(obj) = content_json.as_object_mut() {
            obj.insert("enabled".to_string(), serde_json::json!(enabled));
        }
        let updated_content = serde_json::to_string(&content_json)?;

        // 3. 同时更新enabled列和content
        let updated = tx.execute(
            "UPDATE rules SET enabled = ?, content = ?, updated_at = ? WHERE rule_id = ?",
            params![
                enabled,
                updated_content,
                chrono::Utc::now().timestamp(),
                rule_id
            ],
        )?;

        if updated == 0 {
            return Err(PersistenceError::RuleNotFound(rule_id.to_string()));
        }

        tx.commit()?;
        tracing::info!(rule_id, enabled, "规则启用状态变更");
        Ok(())
    }

    /// 删除规则
    ///
    /// 删除规则时会级联删除其历史记录（外键约束）。
    ///
    /// # 参数
    /// - `rule_id`: 规则ID
    pub fn delete_rule(&self, rule_id: &str) -> PersistenceResult<()> {
        let conn = self.db.get_connection()?;

        let deleted = conn.execute("DELETE FROM rules WHERE rule_id = ?", [rule_id])?;

        if deleted == 0 {
            return Err(PersistenceError::RuleNotFound(rule_id.to_string()));
        }

        tracing::info!(rule_id, "规则删除成功");
        Ok(())
    }

    /// 获取规则历史记录
    ///
    /// # 参数
    /// - `rule_id`: 规则ID
    pub fn get_rule_history(&self, rule_id: &str) -> PersistenceResult<Vec<RuleHistoryEntry>> {
        let conn = self.db.get_connection()?;

        let mut stmt = conn.prepare(
            "SELECT id, rule_id, version, content, checksum, changed_at, changed_by, change_reason
             FROM rule_history WHERE rule_id = ? ORDER BY changed_at DESC",
        )?;

        let history = stmt
            .query_map([rule_id], |row| {
                Ok(RuleHistoryEntry {
                    id: row.get(0)?,
                    rule_id: row.get(1)?,
                    version: row.get(2)?,
                    content: row.get(3)?,
                    checksum: row.get(4)?,
                    changed_at: row.get(5)?,
                    changed_by: row.get(6)?,
                    change_reason: row.get(7)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()
            .map_err(PersistenceError::from)?;

        Ok(history)
    }

    /// 回滚到指定版本
    ///
    /// 从历史表获取指定版本，恢复到当前规则。
    /// 回滚操作本身也会创建新的历史记录。
    ///
    /// # 参数
    /// - `rule_id`: 规则ID
    /// - `version`: 目标版本号
    pub fn rollback<T>(&self, rule_id: &str, version: &str) -> PersistenceResult<T>
    where
        T: serde::de::DeserializeOwned + serde::Serialize,
    {
        let conn = self.db.get_connection()?;

        // 从历史表获取指定版本
        let history: String = conn
            .query_row(
                "SELECT content FROM rule_history 
                 WHERE rule_id = ? AND version = ? 
                 ORDER BY changed_at DESC LIMIT 1",
                [rule_id, version],
                |row| row.get(0),
            )
            .map_err(|_| {
                PersistenceError::VersionNotFound(rule_id.to_string(), version.to_string())
            })?;

        let rule: T = serde_json::from_str(&history)?;

        // 保存（会创建新的历史记录）
        self.save_rule(&rule)?;

        tracing::info!(rule_id, version, "规则回滚完成");
        Ok(rule)
    }

    /// 验证规则校验和
    ///
    /// # 参数
    /// - `rule_id`: 规则ID
    /// - `expected_checksum`: 期望的校验和
    pub fn verify_checksum(
        &self,
        rule_id: &str,
        expected_checksum: &str,
    ) -> PersistenceResult<bool> {
        let conn = self.db.get_connection()?;

        let stored_checksum: String = conn.query_row(
            "SELECT checksum FROM rules WHERE rule_id = ?",
            [rule_id],
            |row| row.get(0),
        )?;

        Ok(stored_checksum == expected_checksum)
    }

    /// 计算内容校验和（SHA-256）
    fn compute_checksum(content: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(content.as_bytes());
        format!("{:x}", hasher.finalize())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persistence::db::{DatabaseManager, DbConfig};
    use serde::{Deserialize, Serialize};
    use std::env::temp_dir;
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    /// 测试用规则结构
    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
    struct TestRule {
        rule_id: String,
        name: String,
        description: Option<String>,
        priority: u8,
        enabled: bool,
        tags: Vec<String>,
        conditions: serde_json::Value,
        actions: Vec<serde_json::Value>,
        metadata: TestMetadata,
    }

    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
    struct TestMetadata {
        version: String,
        author: String,
    }

    fn create_test_db() -> (Arc<DatabaseManager>, String) {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);

        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let counter = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = temp_dir()
            .join(format!("test_rule_store_{}_{}.db", timestamp, counter))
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

    fn create_test_rule(id: &str, name: &str, version: &str) -> TestRule {
        TestRule {
            rule_id: id.to_string(),
            name: name.to_string(),
            description: Some("测试规则".to_string()),
            priority: 50,
            enabled: true,
            tags: vec!["test".to_string()],
            conditions: serde_json::json!({"type": "true"}),
            actions: vec![serde_json::json!({"type": "pass"})],
            metadata: TestMetadata {
                version: version.to_string(),
                author: "test".to_string(),
            },
        }
    }

    #[test]
    fn test_save_and_load_rule() {
        let (db, path) = create_test_db();
        let store = RuleStore::new(db);

        let rule = create_test_rule("TEST-001", "测试规则", "1.0.0");
        store.save_rule(&rule).unwrap();

        let loaded: TestRule = store.get_rule("TEST-001").unwrap();
        assert_eq!(loaded.rule_id, "TEST-001");
        assert_eq!(loaded.name, "测试规则");

        cleanup(&path);
    }

    #[test]
    fn test_rule_version_control() {
        let (db, path) = create_test_db();
        let store = RuleStore::new(db);

        // 创建规则v1
        let mut rule = create_test_rule("RULE-001", "测试规则", "1.0.0");
        store.save_rule(&rule).unwrap();

        // 更新到v2
        rule.metadata.version = "1.1.0".to_string();
        store.save_rule(&rule).unwrap();

        // 验证历史记录
        let history = store.get_rule_history("RULE-001").unwrap();
        assert_eq!(history.len(), 1); // v1备份

        // 回滚到v1
        let rolled_back: TestRule = store.rollback("RULE-001", "1.0.0").unwrap();
        assert_eq!(rolled_back.metadata.version, "1.0.0");

        // 验证回滚后历史记录增加
        let history_after = store.get_rule_history("RULE-001").unwrap();
        assert_eq!(history_after.len(), 2);

        cleanup(&path);
    }

    #[test]
    fn test_load_enabled_rules() {
        let (db, path) = create_test_db();
        let store = RuleStore::new(db);

        let rule1 = create_test_rule("RULE-001", "规则1", "1.0.0");
        let mut rule2 = create_test_rule("RULE-002", "规则2", "1.0.0");
        rule2.enabled = false;

        store.save_rule(&rule1).unwrap();
        store.save_rule(&rule2).unwrap();

        let enabled: Vec<TestRule> = store.load_enabled_rules().unwrap();
        assert_eq!(enabled.len(), 1);
        assert_eq!(enabled[0].rule_id, "RULE-001");

        cleanup(&path);
    }

    #[test]
    fn test_set_rule_enabled() {
        let (db, path) = create_test_db();
        let store = RuleStore::new(db);

        let rule = create_test_rule("RULE-001", "规则1", "1.0.0");
        store.save_rule(&rule).unwrap();

        store.set_rule_enabled("RULE-001", false).unwrap();

        let loaded: TestRule = store.get_rule("RULE-001").unwrap();
        assert!(!loaded.enabled);

        cleanup(&path);
    }

    #[test]
    fn test_hot_update() {
        let (db, path) = create_test_db();
        let store = RuleStore::new(db);

        // 先保存旧规则
        let old_rule = create_test_rule("OLD-001", "旧规则", "1.0.0");
        store.save_rule(&old_rule).unwrap();

        // 热更新新规则
        let new_rules = vec![
            create_test_rule("NEW-001", "新规则1", "1.0.0"),
            create_test_rule("NEW-002", "新规则2", "1.0.0"),
        ];
        store.hot_update(&new_rules).unwrap();

        // 验证旧规则被禁用
        let loaded: Vec<TestRule> = store.load_enabled_rules().unwrap();
        assert_eq!(loaded.len(), 2);

        cleanup(&path);
    }

    #[test]
    fn test_list_rules() {
        let (db, path) = create_test_db();
        let store = RuleStore::new(db);

        let rule1 = create_test_rule("RULE-001", "规则1", "1.0.0");
        let rule2 = create_test_rule("RULE-002", "规则2", "1.0.0");
        store.save_rule(&rule1).unwrap();
        store.save_rule(&rule2).unwrap();

        let list = store.list_rules().unwrap();
        assert_eq!(list.len(), 2);

        cleanup(&path);
    }

    #[test]
    fn test_verify_checksum() {
        let (db, path) = create_test_db();
        let store = RuleStore::new(db);

        let rule = create_test_rule("RULE-001", "规则1", "1.0.0");
        store.save_rule(&rule).unwrap();

        // 获取存储的校验和
        let content = serde_json::to_string(&rule).unwrap();
        let mut hasher = Sha256::new();
        hasher.update(content.as_bytes());
        let expected_checksum = format!("{:x}", hasher.finalize());

        let valid = store
            .verify_checksum("RULE-001", &expected_checksum)
            .unwrap();
        assert!(valid);

        let invalid = store.verify_checksum("RULE-001", "invalid").unwrap();
        assert!(!invalid);

        cleanup(&path);
    }
}
