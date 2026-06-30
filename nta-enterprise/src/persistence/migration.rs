// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! 数据库迁移管理模块
//!
//! 轻量级迁移系统，支持Schema版本演进。
//!
//! ## 设计原则
//!
//! - **无外部依赖**: 纯SQL实现，不引入第三方迁移框架
//! - **幂等性**: 同一迁移可多次执行而不报错
//! - **向后兼容**: 支持从旧版本自动升级
//! - **可回滚**: 支持降级到旧版本
//!
//! ## 版本命名规范
//!
//! 使用语义化版本号：`主版本.次版本.修订号`
//! - 主版本：重大架构变更
//! - 次版本：功能新增/删除
//! - 修订号：bug修复、索引优化
//!
//! ## 使用示例
//!
//! ```rust,ignore
//! use nta_enterprise::persistence::{DatabaseManager, MigrationManager};
//!
//! let db = DatabaseManager::new(config)?;
//! let mut migrator = MigrationManager::new(db);
//!
//! // 注册迁移
//! migrator.register(Box::new(V1_1_0));
//! migrator.register(Box::new(V1_2_0));
//!
//! // 执行迁移到最新版本
//! migrator.migrate_to_latest()?;
//! ```

use rusqlite::Connection;
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::sync::Arc;

use super::db::{DatabaseManager, DbConfig};
use super::error::{PersistenceError, PersistenceResult};

/// 当前Schema版本
pub const CURRENT_SCHEMA_VERSION: &str = "1.0.0";

/// 迁移 trait
///
/// 每个Schema版本变更都需要实现此trait
pub trait Migration: Send + Sync {
    /// 版本号（语义化版本）
    fn version(&self) -> &'static str;

    /// 迁移描述
    fn description(&self) -> &'static str;

    /// 升级操作
    ///
    /// # 参数
    /// - `conn`: 数据库连接
    fn up(&self, conn: &Connection) -> PersistenceResult<()>;

    /// 降级操作（回滚）
    ///
    /// # 参数
    /// - `conn`: 数据库连接
    fn down(&self, conn: &Connection) -> PersistenceResult<()>;
}

/// 迁移管理器
pub struct MigrationManager {
    db: Arc<DatabaseManager>,
    migrations: BTreeMap<String, Box<dyn Migration>>,
}

impl MigrationManager {
    /// 创建新的迁移管理器
    pub fn new(db: Arc<DatabaseManager>) -> Self {
        Self {
            db,
            migrations: BTreeMap::new(),
        }
    }

    /// 注册迁移
    ///
    /// # 参数
    /// - `migration`: 迁移实例
    pub fn register(&mut self, migration: Box<dyn Migration>) {
        let version = migration.version().to_string();
        self.migrations.insert(version, migration);
    }

    /// 获取当前数据库版本
    pub fn current_version(&self) -> PersistenceResult<String> {
        let conn = self.db.get_connection()?;

        let version: Option<String> = conn
            .query_row(
                "SELECT value FROM db_metadata WHERE key = 'schema_version'",
                [],
                |row| row.get(0),
            )
            .ok();

        Ok(version.unwrap_or_else(|| "0.0.0".to_string()))
    }

    /// 设置数据库版本
    fn set_version(&self, version: &str) -> PersistenceResult<()> {
        let conn = self.db.get_connection()?;

        conn.execute(
            "INSERT OR REPLACE INTO db_metadata (key, value, updated_at) 
             VALUES ('schema_version', ?, ?)",
            rusqlite::params![version, chrono::Utc::now().timestamp()],
        )?;

        Ok(())
    }

    /// 迁移到最新版本
    pub fn migrate_to_latest(&self) -> PersistenceResult<()> {
        let current = self.current_version()?;
        let target = self
            .latest_version()
            .unwrap_or_else(|| CURRENT_SCHEMA_VERSION.to_string());

        if current == target {
            tracing::info!("数据库已是最新版本: {}", target);
            return Ok(());
        }

        self.migrate_to(&target)
    }

    /// 迁移到指定版本
    ///
    /// # 参数
    /// - `target_version`: 目标版本号
    pub fn migrate_to(&self, target_version: &str) -> PersistenceResult<()> {
        let current = self.current_version()?;

        if current == target_version {
            return Ok(());
        }

        // 比较版本号决定升级还是降级
        match Self::compare_versions(&current, target_version) {
            Ordering::Less => self.upgrade(&current, target_version),
            Ordering::Greater => self.downgrade(&current, target_version),
            Ordering::Equal => Ok(()),
        }
    }

    /// 升级操作
    fn upgrade(&self, from: &str, to: &str) -> PersistenceResult<()> {
        tracing::info!("开始升级: {} -> {}", from, to);

        let mut conn = self.db.get_connection()?;
        let tx = conn.transaction()?;

        for (version, migration) in &self.migrations {
            // 跳过已应用的迁移
            if Self::compare_versions(version, from) != Ordering::Greater {
                continue;
            }
            // 跳过超过目标的迁移
            if Self::compare_versions(version, to) == Ordering::Greater {
                continue;
            }

            tracing::info!(
                version = %version,
                description = %migration.description(),
                "应用迁移"
            );

            migration.up(&tx)?;
        }

        tx.commit()?;
        drop(conn);

        self.set_version(to)?;
        tracing::info!("升级完成: {} -> {}", from, to);

        Ok(())
    }

    /// 降级操作
    fn downgrade(&self, from: &str, to: &str) -> PersistenceResult<()> {
        tracing::warn!("开始降级: {} -> {}", from, to);

        let mut conn = self.db.get_connection()?;
        let tx = conn.transaction()?;

        // 按版本号降序处理
        for (version, migration) in self.migrations.iter().rev() {
            // 只降级目标版本之后的迁移
            if Self::compare_versions(version, to) != Ordering::Greater {
                continue;
            }
            // 只降级当前版本及之前的迁移
            if Self::compare_versions(version, from) == Ordering::Greater {
                continue;
            }

            tracing::warn!(
                version = %version,
                description = %migration.description(),
                "回滚迁移"
            );

            migration.down(&tx)?;
        }

        tx.commit()?;
        drop(conn);

        self.set_version(to)?;
        tracing::warn!("降级完成: {} -> {}", from, to);

        Ok(())
    }

    /// 获取最新版本号
    fn latest_version(&self) -> Option<String> {
        self.migrations.keys().last().cloned()
    }

    /// 比较版本号
    ///
    /// 返回：`current` 相对于 `target` 的顺序
    fn compare_versions(current: &str, target: &str) -> Ordering {
        let current_parts: Vec<u32> = current.split('.').map(|p| p.parse().unwrap_or(0)).collect();
        let target_parts: Vec<u32> = target.split('.').map(|p| p.parse().unwrap_or(0)).collect();

        for i in 0..3 {
            let c = current_parts.get(i).copied().unwrap_or(0);
            let t = target_parts.get(i).copied().unwrap_or(0);

            match c.cmp(&t) {
                Ordering::Equal => continue,
                other => return other,
            }
        }

        Ordering::Equal
    }

    /// 获取迁移历史
    pub fn migration_history(&self) -> Vec<(&str, &str)> {
        self.migrations
            .iter()
            .map(|(v, m)| (v.as_str(), m.description()))
            .collect()
    }

    /// 验证数据库完整性
    ///
    /// 检查所有表和索引是否存在
    pub fn verify_integrity(&self) -> PersistenceResult<bool> {
        let conn = self.db.get_connection()?;

        let expected_tables = vec!["rules", "rule_history", "audit_logs", "db_metadata"];

        for table in expected_tables {
            let exists: bool = conn
                .query_row(
                    "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
                    [table],
                    |_| Ok(true),
                )
                .unwrap_or(false);

            if !exists {
                tracing::error!("缺少表: {}", table);
                return Ok(false);
            }
        }

        Ok(true)
    }
}

// ==================== 内置迁移实现 ====================

/// V1.0.0 - 初始Schema
pub struct V1_0_0;

impl Migration for V1_0_0 {
    fn version(&self) -> &'static str {
        "1.0.0"
    }

    fn description(&self) -> &'static str {
        "初始Schema：规则表、规则历史表、审计日志表"
    }

    fn up(&self, conn: &Connection) -> PersistenceResult<()> {
        // 执行初始Schema
        conn.execute_batch(include_str!("./schema.sql"))?;
        Ok(())
    }

    fn down(&self, _conn: &Connection) -> PersistenceResult<()> {
        // 初始版本不支持降级（会删除所有数据）
        tracing::error!("V1.0.0 不支持降级操作");
        Err(PersistenceError::InternalError(
            "无法降级到V1.0.0之前".to_string(),
        ))
    }
}

/// V1.1.0 - 添加规则标签索引
pub struct V1_1_0;

impl Migration for V1_1_0 {
    fn version(&self) -> &'static str {
        "1.1.0"
    }

    fn description(&self) -> &'static str {
        "添加规则标签索引，优化按标签查询性能"
    }

    fn up(&self, conn: &Connection) -> PersistenceResult<()> {
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_rules_tags_gin ON rules(tags)",
            [],
        )?;
        Ok(())
    }

    fn down(&self, conn: &Connection) -> PersistenceResult<()> {
        conn.execute("DROP INDEX IF EXISTS idx_rules_tags_gin", [])?;
        Ok(())
    }
}

/// V1.2.0 - 审计日志分区支持
pub struct V1_2_0;

impl Migration for V1_2_0 {
    fn version(&self) -> &'static str {
        "1.2.0"
    }

    fn description(&self) -> &'static str {
        "添加审计日志按日期分区表"
    }

    fn up(&self, conn: &Connection) -> PersistenceResult<()> {
        // 创建分区表（SQLite不支持原生分区，使用视图模拟）
        conn.execute_batch(
            "-- 创建审计日志归档表
             CREATE TABLE IF NOT EXISTS audit_logs_archive (
                 LIKE audit_logs INCLUDING ALL
             );
             
             -- 创建归档触发器
             CREATE TRIGGER IF NOT EXISTS audit_logs_archive_trigger
             AFTER INSERT ON audit_logs
             WHEN NEW.issuance_date < CAST(strftime('%s', 'now', '-30 days') AS INTEGER) * 1000
             BEGIN
                 INSERT INTO audit_logs_archive SELECT * FROM audit_logs WHERE id = NEW.id;
                 DELETE FROM audit_logs WHERE id = NEW.id;
             END;",
        )?;
        Ok(())
    }

    fn down(&self, conn: &Connection) -> PersistenceResult<()> {
        conn.execute("DROP TRIGGER IF EXISTS audit_logs_archive_trigger", [])?;
        conn.execute("DROP TABLE IF EXISTS audit_logs_archive", [])?;
        Ok(())
    }
}

// ==================== 便捷函数 ====================

/// 创建配置好的迁移管理器
///
/// 自动注册所有内置迁移
pub fn create_migration_manager(db: Arc<DatabaseManager>) -> MigrationManager {
    let mut manager = MigrationManager::new(db);

    // 注册内置迁移
    manager.register(Box::new(V1_0_0));
    manager.register(Box::new(V1_1_0));
    manager.register(Box::new(V1_2_0));

    manager
}

/// 初始化数据库（带迁移）
///
/// 便捷函数：创建数据库管理器并执行迁移到最新版本
pub fn initialize_with_migration(config: DbConfig) -> PersistenceResult<Arc<DatabaseManager>> {
    let db = Arc::new(DatabaseManager::new(config)?);

    // 确保db_metadata表存在（用于版本记录）
    let conn = db.get_connection()?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS db_metadata (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL,
            updated_at INTEGER NOT NULL
        );",
    )?;
    drop(conn);

    // 执行迁移
    let migrator = create_migration_manager(db.clone());
    migrator.migrate_to_latest()?;

    Ok(db)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env::temp_dir;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn create_test_db() -> (Arc<DatabaseManager>, String) {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = temp_dir()
            .join(format!("test_migration_{}.db", timestamp))
            .to_string_lossy()
            .to_string();

        let config = DbConfig {
            path: path.clone(),
            pool_size: 2,
            ..Default::default()
        };

        let manager = DatabaseManager::new(config).unwrap();
        (Arc::new(manager), path)
    }

    fn cleanup(path: &str) {
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(format!("{}-wal", path));
        let _ = std::fs::remove_file(format!("{}-shm", path));
    }

    #[test]
    fn test_version_comparison() {
        assert_eq!(
            MigrationManager::compare_versions("1.0.0", "1.0.0"),
            Ordering::Equal
        );
        assert_eq!(
            MigrationManager::compare_versions("1.0.0", "1.1.0"),
            Ordering::Less
        );
        assert_eq!(
            MigrationManager::compare_versions("1.2.0", "1.1.0"),
            Ordering::Greater
        );
        assert_eq!(
            MigrationManager::compare_versions("2.0.0", "1.9.9"),
            Ordering::Greater
        );
    }

    #[test]
    fn test_migration_registration() {
        let (db, path) = create_test_db();
        let mut manager = MigrationManager::new(db);

        manager.register(Box::new(V1_0_0));
        manager.register(Box::new(V1_1_0));

        let history = manager.migration_history();
        assert_eq!(history.len(), 2);
        assert_eq!(history[0].0, "1.0.0");
        assert_eq!(history[1].0, "1.1.0");

        cleanup(&path);
    }

    #[test]
    fn test_initial_migration() {
        let (db, path) = create_test_db();

        // 先创建元数据表
        let conn = db.get_connection().unwrap();
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS db_metadata (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );",
        )
        .unwrap();
        drop(conn);

        let mut manager = MigrationManager::new(db);
        manager.register(Box::new(V1_0_0));

        // 初始版本应为 0.0.0
        let version = manager.current_version().unwrap();
        assert_eq!(version, "0.0.0");

        // 执行迁移
        manager.migrate_to_latest().unwrap();

        // 验证版本更新
        let version = manager.current_version().unwrap();
        assert_eq!(version, "1.0.0");

        cleanup(&path);
    }
}
