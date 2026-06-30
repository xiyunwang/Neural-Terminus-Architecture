// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! 连接池管理模块 (PERS-005)
//!
//! 本模块提供SQLite连接池的高级管理功能，包括连接健康检查、
//! 连接池统计和SQL注入防护。

use std::sync::Arc;
use std::time::Duration;

use super::db::{DatabaseManager, DbConfig};
use super::error::{PersistenceError, PersistenceResult};

/// 连接池统计信息
#[derive(Debug, Clone)]
pub struct PoolStats {
    /// 连接池大小
    pub pool_size: u32,
    /// 活跃连接数
    pub active_connections: u32,
    /// 空闲连接数
    pub idle_connections: u32,
    /// 等待获取连接的请求数
    pub wait_count: u32,
}

/// 连接池管理器
///
/// 封装r2d2连接池，提供额外的健康检查和统计功能。
#[derive(Debug)]
pub struct ConnectionPool {
    db: Arc<DatabaseManager>,
    config: DbConfig,
}

impl ConnectionPool {
    /// 创建新的连接池管理器
    ///
    /// # 参数
    /// - `config`: 数据库配置
    pub fn new(config: DbConfig) -> PersistenceResult<Self> {
        let db = Arc::new(DatabaseManager::new(config.clone())?);
        Ok(Self { db, config })
    }

    /// 初始化数据库
    ///
    /// 创建表结构、索引和优化配置。
    pub fn initialize(&self) -> PersistenceResult<()> {
        self.db.initialize()
    }

    /// 获取底层数据库管理器
    pub fn db(&self) -> &DatabaseManager {
        &self.db
    }

    /// 获取数据库管理器的Arc引用
    pub fn db_arc(&self) -> Arc<DatabaseManager> {
        self.db.clone()
    }

    /// 获取连接池统计
    ///
    /// 由于r2d2不直接暴露统计信息，这里返回基于配置的估计值。
    pub fn stats(&self) -> PoolStats {
        // r2d2没有直接提供统计API，这里返回配置值
        PoolStats {
            pool_size: self.config.pool_size,
            active_connections: 0, // 无法直接从r2d2获取
            idle_connections: self.config.pool_size,
            wait_count: 0,
        }
    }

    /// 健康检查
    ///
    /// 验证数据库连接是否正常。
    pub fn health_check(&self) -> PersistenceResult<bool> {
        match self.db.get_connection() {
            Ok(conn) => {
                // 执行简单查询验证连接
                let result: Result<i32, rusqlite::Error> =
                    conn.query_row("SELECT 1", [], |row| row.get(0));
                Ok(result.is_ok())
            }
            Err(_) => Ok(false),
        }
    }

    /// 等待连接可用
    ///
    /// 在指定超时时间内等待获取连接。
    ///
    /// # 参数
    /// - `timeout`: 超时时间
    pub fn wait_for_connection(&self, timeout: Duration) -> PersistenceResult<()> {
        let start = std::time::Instant::now();

        while start.elapsed() < timeout {
            if self.db.get_connection().is_ok() {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(10));
        }

        Err(PersistenceError::PoolExhausted)
    }

    /// 优雅关闭
    ///
    /// 关闭连接池，释放所有连接。
    pub fn shutdown(&self) {
        self.db.close();
    }
}

/// SQL注入防护工具
///
/// 提供SQL注入检测和防护功能。
pub struct SqlInjectionGuard;

impl SqlInjectionGuard {
    /// 检查SQL字符串是否包含可疑模式
    ///
    /// 这是一个辅助检测工具，**不能替代参数化查询**。
    /// 所有用户输入都应该使用参数化查询处理。
    ///
    /// # 参数
    /// - `input`: 用户输入字符串
    pub fn is_suspicious(input: &str) -> bool {
        let suspicious_patterns = [
            ";--",
            "/*",
            "*/",
            "' or '",
            "' and '",
            "1=1",
            "1 = 1",
            "select",
            "union",
            "insert into",
            "delete from",
            "drop table",
            "exec(",
            "execute(",
            "xp_cmdshell",
            "sp_execute",
        ];

        let lower = input.to_lowercase();
        suspicious_patterns
            .iter()
            .any(|&pattern| lower.contains(pattern))
    }

    /// 转义SQL字符串（仅用于日志或展示，不用于实际查询）
    ///
    /// # 警告
    /// 此方法仅用于生成安全的日志信息或错误消息，**绝不应用于构造SQL查询**。
    /// 所有SQL查询必须使用参数化查询。
    pub fn escape_for_display(input: &str) -> String {
        input
            .replace('\\', "\\\\")
            .replace('\'', "\\'")
            .replace('\n', "\\n")
            .replace('\r', "\\r")
            .replace('\t', "\\t")
            .replace('\0', "\\0")
    }

    /// 验证参数名称是否安全
    ///
    /// 参数名称应该只包含字母、数字和下划线。
    pub fn is_safe_identifier(name: &str) -> bool {
        !name.is_empty()
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            && !name.chars().next().unwrap().is_ascii_digit()
    }
}

/// 参数化查询构建器
///
/// 辅助构建参数化查询，确保所有参数都通过占位符传递。
pub struct ParameterizedQuery {
    sql: String,
    params: Vec<Box<dyn rusqlite::ToSql>>,
}

impl ParameterizedQuery {
    /// 创建新的查询构建器
    pub fn new(sql: impl Into<String>) -> Self {
        Self {
            sql: sql.into(),
            params: Vec::new(),
        }
    }

    /// 添加参数
    pub fn bind<T: rusqlite::ToSql + 'static>(mut self, param: T) -> Self {
        self.params.push(Box::new(param));
        self
    }

    /// 获取SQL语句
    pub fn sql(&self) -> &str {
        &self.sql
    }

    /// 获取参数列表
    pub fn params(&self) -> &[Box<dyn rusqlite::ToSql>] {
        &self.params
    }

    /// 转换为rusqlite参数
    pub fn to_rusqlite_params(&self) -> Vec<&dyn rusqlite::ToSql> {
        self.params.iter().map(|p| p.as_ref()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env::temp_dir;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn create_test_config() -> DbConfig {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);

        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let counter = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = temp_dir()
            .join(format!("test_pool_{}_{}.db", timestamp, counter))
            .to_string_lossy()
            .to_string();

        DbConfig {
            path,
            pool_size: 2,
            ..Default::default()
        }
    }

    fn cleanup(path: &str) {
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(format!("{}-wal", path));
        let _ = std::fs::remove_file(format!("{}-shm", path));
    }

    #[test]
    fn test_connection_pool_creation() {
        let config = create_test_config();
        let pool = ConnectionPool::new(config.clone());
        assert!(pool.is_ok());

        let pool = pool.unwrap();
        pool.initialize().unwrap();

        let stats = pool.stats();
        assert_eq!(stats.pool_size, 2);

        cleanup(&config.path);
    }

    #[test]
    fn test_health_check() {
        let config = create_test_config();
        let pool = ConnectionPool::new(config.clone()).unwrap();
        pool.initialize().unwrap();

        let healthy = pool.health_check().unwrap();
        assert!(healthy);

        cleanup(&config.path);
    }

    #[test]
    fn test_sql_injection_guard() {
        // 正常输入
        assert!(!SqlInjectionGuard::is_suspicious("normal_table_name"));
        assert!(!SqlInjectionGuard::is_suspicious("hello world"));

        // 可疑输入
        assert!(SqlInjectionGuard::is_suspicious("table;--"));
        assert!(SqlInjectionGuard::is_suspicious("SELECT * FROM users"));
        assert!(SqlInjectionGuard::is_suspicious("1' OR '1'='1"));
    }

    #[test]
    fn test_safe_identifier() {
        assert!(SqlInjectionGuard::is_safe_identifier("valid_name"));
        assert!(SqlInjectionGuard::is_safe_identifier("name123"));
        assert!(SqlInjectionGuard::is_safe_identifier("_private"));

        assert!(!SqlInjectionGuard::is_safe_identifier(""));
        assert!(!SqlInjectionGuard::is_safe_identifier("123start"));
        assert!(!SqlInjectionGuard::is_safe_identifier("has-dash"));
        assert!(!SqlInjectionGuard::is_safe_identifier("has space"));
        assert!(!SqlInjectionGuard::is_safe_identifier("has;semicolon"));
    }

    #[test]
    fn test_parameterized_query() {
        let query = ParameterizedQuery::new("SELECT * FROM users WHERE id = ? AND name = ?")
            .bind(42i64)
            .bind("Alice");

        assert_eq!(query.sql(), "SELECT * FROM users WHERE id = ? AND name = ?");
        assert_eq!(query.params().len(), 2);
    }

    #[test]
    fn test_escape_for_display() {
        let input = "' OR '1'='1";
        let escaped = SqlInjectionGuard::escape_for_display(input);
        assert!(escaped.contains("\\'"));

        let input = "line1\nline2";
        let escaped = SqlInjectionGuard::escape_for_display(input);
        assert!(escaped.contains("\\n"));
    }
}
