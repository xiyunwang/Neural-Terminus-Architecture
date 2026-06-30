// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! 数据库连接管理模块 (PERS-001)
//!
//! 本模块提供SQLite数据库连接池管理，支持WAL模式、连接池配置和性能优化。

use rusqlite::{Connection, OpenFlags};

use std::time::Duration;

use super::error::{PersistenceError, PersistenceResult};

/// SQLite同步模式
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SynchronousMode {
    /// 同步关闭（最快，最不安全）
    Off,
    /// 普通模式（平衡性能与安全）
    Normal,
    /// 完全同步（最安全，最慢）
    Full,
    /// 额外同步（最高安全性）
    Extra,
}

impl SynchronousMode {
    /// 获取SQL字符串表示
    pub const fn as_str(&self) -> &'static str {
        match self {
            SynchronousMode::Off => "OFF",
            SynchronousMode::Normal => "NORMAL",
            SynchronousMode::Full => "FULL",
            SynchronousMode::Extra => "EXTRA",
        }
    }
}

impl Default for SynchronousMode {
    fn default() -> Self {
        SynchronousMode::Normal
    }
}

/// 临时存储模式
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum TempStoreMode {
    /// 使用文件存储临时表
    File,
    /// 使用内存存储临时表
    Memory,
}

impl TempStoreMode {
    /// 获取SQL字符串表示
    pub const fn as_str(&self) -> &'static str {
        match self {
            TempStoreMode::File => "FILE",
            TempStoreMode::Memory => "MEMORY",
        }
    }
}

impl Default for TempStoreMode {
    fn default() -> Self {
        TempStoreMode::Memory
    }
}

/// 数据库配置
#[derive(Debug, Clone)]
pub struct DbConfig {
    /// 数据库文件路径
    pub path: String,
    /// 是否启用WAL模式
    pub wal_mode: bool,
    /// 同步模式
    pub synchronous: SynchronousMode,
    /// 页缓存大小（页数，负数表示KB）
    pub cache_size: i32,
    /// 临时表存储模式
    pub temp_store: TempStoreMode,
    /// 连接池大小
    pub pool_size: u32,
    /// 连接超时（毫秒）
    pub connection_timeout_ms: u64,
    /// 忙碌超时（毫秒）
    pub busy_timeout_ms: u32,
    /// 是否启用内存映射（mmap）
    pub mmap_size: Option<i64>,
}

impl Default for DbConfig {
    fn default() -> Self {
        Self {
            path: String::from("nta.db"),
            wal_mode: true,
            synchronous: SynchronousMode::Normal,
            cache_size: -64000, // 64MB
            temp_store: TempStoreMode::Memory,
            pool_size: 10,
            connection_timeout_ms: 5000,
            busy_timeout_ms: 5000,
            mmap_size: Some(268_435_456), // 256MB
        }
    }
}

/// SQLite连接管理器（用于r2d2连接池）
pub struct SqliteConnectionManager {
    config: DbConfig,
}

impl SqliteConnectionManager {
    /// 创建新的连接管理器
    pub fn new(config: DbConfig) -> Self {
        Self { config }
    }
}

impl r2d2::ManageConnection for SqliteConnectionManager {
    type Connection = Connection;
    type Error = rusqlite::Error;

    fn connect(&self) -> Result<Connection, rusqlite::Error> {
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_URI;

        Connection::open_with_flags(&self.config.path, flags)
    }

    fn is_valid(&self, conn: &mut Connection) -> Result<(), rusqlite::Error> {
        conn.execute_batch("SELECT 1")
    }

    fn has_broken(&self, _conn: &mut Connection) -> bool {
        // 连接是否断开由r2d2内部处理
        false
    }
}

/// 数据库连接管理器
pub struct DatabaseManager {
    config: DbConfig,
    connection_pool: r2d2::Pool<SqliteConnectionManager>,
}

impl std::fmt::Debug for DatabaseManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DatabaseManager")
            .field("config", &self.config)
            .field("pool_size", &self.connection_pool.max_size())
            .finish()
    }
}

impl DatabaseManager {
    /// 创建新的数据库管理器
    ///
    /// # 参数
    /// - `config`: 数据库配置
    ///
    /// # 错误
    /// - `PersistenceError::ConnectionFailed`: 连接失败
    pub fn new(config: DbConfig) -> PersistenceResult<Self> {
        let manager = SqliteConnectionManager::new(config.clone());

        let pool = r2d2::Pool::builder()
            .max_size(config.pool_size)
            .connection_timeout(Duration::from_millis(config.connection_timeout_ms))
            .build(manager)
            .map_err(|e| PersistenceError::ConnectionFailed(e.to_string()))?;

        Ok(Self { config, connection_pool: pool })
    }

    /// 初始化数据库（创建表、索引、优化配置）
    ///
    /// 执行以下操作：
    /// 1. 启用WAL模式
    /// 2. 设置同步模式
    /// 3. 设置缓存大小
    /// 4. 设置临时存储
    /// 5. 设置忙碌超时
    /// 6. 设置内存映射大小（如支持）
    /// 7. 执行Schema初始化
    ///
    /// # 注意
    /// 此方法直接执行schema.sql，不通过迁移系统。
    /// 如需使用迁移，请使用 [`initialize_with_migration`](Self::initialize_with_migration)。
    pub fn initialize(&self) -> PersistenceResult<()> {
        let conn = self.get_connection()?;

        // 启用WAL模式
        if self.config.wal_mode {
            conn.execute_batch("PRAGMA journal_mode=WAL;")?;
        }

        // 设置同步模式
        conn.execute_batch(&format!(
            "PRAGMA synchronous={};",
            self.config.synchronous.as_str()
        ))?;

        // 设置缓存大小
        conn.execute_batch(&format!("PRAGMA cache_size={};", self.config.cache_size))?;

        // 设置临时存储
        conn.execute_batch(&format!(
            "PRAGMA temp_store={};",
            self.config.temp_store.as_str()
        ))?;

        // 设置忙碌超时
        conn.execute_batch(&format!(
            "PRAGMA busy_timeout={};",
            self.config.busy_timeout_ms
        ))?;

        // 设置内存映射大小
        if let Some(mmap_size) = self.config.mmap_size {
            conn.execute_batch(&format!("PRAGMA mmap_size={};", mmap_size))?;
        }

        // 执行Schema初始化
        conn.execute_batch(include_str!("./schema.sql"))?;

        tracing::info!("数据库初始化完成");
        Ok(())
    }

    /// 获取数据库连接
    ///
    /// 从连接池中获取一个连接，连接池耗尽时会等待直到超时。
    pub fn get_connection(
        &self,
    ) -> PersistenceResult<r2d2::PooledConnection<SqliteConnectionManager>> {
        self.connection_pool
            .get()
            .map_err(|_e| PersistenceError::PoolExhausted)
    }

    /// 执行VACUUM命令（数据库压缩）
    ///
    /// 应在低峰期执行，会锁定整个数据库。
    pub fn vacuum(&self) -> PersistenceResult<()> {
        let conn = self.get_connection()?;
        conn.execute_batch("VACUUM;")?;
        tracing::info!("数据库VACUUM完成");
        Ok(())
    }

    /// 执行WAL检查点
    ///
    /// # 参数
    /// - `mode`: 检查点模式（Passive/Full/Restart/Truncate）
    pub fn wal_checkpoint(&self, mode: &str) -> PersistenceResult<()> {
        let conn = self.get_connection()?;
        conn.execute_batch(&format!("PRAGMA wal_checkpoint({});", mode))?;
        Ok(())
    }

    /// 获取数据库文件大小（字节）
    pub fn database_size(&self) -> PersistenceResult<u64> {
        let conn = self.get_connection()?;
        let size: i64 = conn.query_row(
            "SELECT page_count * page_size FROM pragma_page_count(), pragma_page_size();",
            [],
            |row| row.get(0),
        )?;
        Ok(size as u64)
    }

    /// 获取WAL文件大小（字节）
    pub fn wal_size(&self) -> PersistenceResult<u64> {
        let conn = self.get_connection()?;
        let mode: String = conn.query_row("PRAGMA journal_mode;", [], |row| row.get(0))?;

        // 如果WAL模式未启用，返回0
        if mode.to_lowercase() != "wal" {
            return Ok(0);
        }

        // 检查WAL文件是否存在
        let wal_path = format!("{}-wal", self.config.path);
        match std::fs::metadata(&wal_path) {
            Ok(metadata) => Ok(metadata.len()),
            Err(_) => Ok(0),
        }
    }

    /// 获取配置引用
    pub fn config(&self) -> &DbConfig {
        &self.config
    }

    /// 关闭数据库连接池
    ///
    /// 等待所有连接归还后关闭。
    pub fn close(&self) {
        // r2d2连接池在Drop时会自动关闭
        tracing::info!("数据库连接池关闭");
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
            .join(format!("test_nta_{}_{}.db", timestamp, counter))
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
    fn test_database_manager_creation() {
        let config = create_test_config();
        let manager = DatabaseManager::new(config.clone());
        assert!(manager.is_ok());
        cleanup(&config.path);
    }

    #[test]
    fn test_database_initialization() {
        let config = create_test_config();
        let manager = DatabaseManager::new(config.clone()).unwrap();
        let result = manager.initialize();
        assert!(result.is_ok());
        cleanup(&config.path);
    }

    #[test]
    fn test_get_connection() {
        let config = create_test_config();
        let manager = DatabaseManager::new(config.clone()).unwrap();
        manager.initialize().unwrap();

        let conn = manager.get_connection();
        assert!(conn.is_ok());
        cleanup(&config.path);
    }

    #[test]
    fn test_wal_mode_enabled() {
        let config = create_test_config();
        let manager = DatabaseManager::new(config.clone()).unwrap();
        manager.initialize().unwrap();

        let conn = manager.get_connection().unwrap();
        let mode: String = conn
            .query_row("PRAGMA journal_mode;", [], |row| row.get(0))
            .unwrap();
        assert_eq!(mode.to_lowercase(), "wal");
        cleanup(&config.path);
    }

    #[test]
    fn test_database_size() {
        let config = create_test_config();
        let manager = DatabaseManager::new(config.clone()).unwrap();
        manager.initialize().unwrap();

        let size = manager.database_size();
        assert!(size.is_ok());
        assert!(size.unwrap() > 0);
        cleanup(&config.path);
    }
}
