// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! SQLite持久化层 (Persistence Layer)
//!
//! 本模块提供NTA系统的持久化存储功能，包括：
//!
//! ## 功能模块
//!
//! - [`db`]: 数据库连接管理（PERS-001）
//!   - SQLite连接池配置
//!   - WAL模式管理
//!   - 性能优化（缓存、内存映射）
//! - [`rule_store`]: 规则存储（PERS-002）
//!   - 规则CRUD操作
//!   - 版本控制与历史记录
//!   - 热更新支持
//!   - 回滚功能
//! - [`audit_store`]: 审计日志存储（PERS-003）
//!   - W3C Verifiable Credentials格式存储
//!   - 批量写入优化
//!   - 签名验证
//! - [`merkle`]: Merkle链实现（PERS-004）
//!   - 不可篡改验证
//!   - 链完整性检查
//! - [`pool`]: 连接池管理（PERS-005）
//!   - SQL注入防护
//!   - 参数化查询工具
//! - [`batch`]: 批量写入优化
//!   - 自动刷盘
//!   - 超时触发
//! - [`error`]: 错误类型定义
//!   - E04系列持久化错误
//!
//! ## 架构设计
//!
//! ### 数据库Schema
//!
//! ```sql
//! -- 规则表
//! CREATE TABLE rules (
//!     rule_id TEXT PRIMARY KEY,
//!     name TEXT NOT NULL,
//!     version TEXT NOT NULL,
//!     content TEXT NOT NULL,  -- JSON格式
//!     checksum TEXT NOT NULL, -- SHA-256
//!     enabled BOOLEAN DEFAULT 0,
//!     priority INTEGER CHECK (priority >= 0 AND priority <= 100),
//!     ...
//! );
//!
//! -- 规则历史表（支持回滚）
//! CREATE TABLE rule_history (
//!     id INTEGER PRIMARY KEY AUTOINCREMENT,
//!     rule_id TEXT NOT NULL,
//!     version TEXT NOT NULL,
//!     content TEXT NOT NULL,
//!     ...
//! );
//!
//! -- 审计日志表（W3C VC格式）
//! CREATE TABLE audit_logs (
//!     id INTEGER PRIMARY KEY AUTOINCREMENT,
//!     log_id TEXT UNIQUE NOT NULL,
//!     issuer TEXT NOT NULL,
//!     issuance_date INTEGER NOT NULL,
//!     credential_subject TEXT NOT NULL,
//!     previous_log_hash TEXT, -- Merkle链
//!     log_hash TEXT NOT NULL, -- SHA-256
//!     ...
//! );
//! ```
//!
//! ## 性能目标
//!
//! | 指标 | 目标值 |
//! |:---|:---|
//! | 连接池大小 | < 10 |
//! | 热更新时间 | < 100ms |
//! | 审计日志吞吐 | > 10,000条/秒 |
//! | WAL检查点间隔 | 每100条 |
//!
//! ## 安全特性
//!
//! - **参数化查询**: 所有SQL查询使用参数化，防止SQL注入
//! - **Merkle链**: 审计日志不可篡改验证
//! - **校验和**: 规则内容SHA-256校验
//! - **WAL模式**: 写前日志确保数据一致性
//!
//! ## 使用示例
//!
//! ```rust,no_run
//! use nta_enterprise::persistence::{
//!     DatabaseManager, DbConfig,
//!     RuleStore, AuditStore,
//!     AuditBatchWriter, ConnectionPool,
//! };
//! use std::sync::Arc;
//!
//! // 创建连接池
//! let config = DbConfig::default();
//! let pool = ConnectionPool::new(config).unwrap();
//! pool.initialize().unwrap();
//!
//! // 规则存储
//! let rule_store = RuleStore::new(pool.db_arc());
//!
//! // 审计日志存储
//! let audit_store = Arc::new(AuditStore::new(pool.db_arc()));
//! let mut batch_writer = AuditBatchWriter::with_defaults(audit_store);
//! ```

pub mod audit_store;
pub mod batch;
pub mod db;
pub mod error;
pub mod merkle;
pub mod migration;
pub mod pool;
pub mod rule_store;

// 重新导出常用类型
pub use audit_store::{AuditLogEntry, AuditSearchCriteria, AuditStore};

// 从nta-core-sdk重新导出NTAAuditLog
pub use batch::{AuditBatchWriter, BatchConfig, InstrumentedBatchWriter};
pub use db::{DatabaseManager, DbConfig, SynchronousMode, TempStoreMode};
pub use error::{PersistenceError, PersistenceResult};
pub use merkle::{MerkleChain, MerkleChainBuilder, MerkleVerificationResult};
pub use migration::{
    create_migration_manager, initialize_with_migration, Migration, MigrationManager,
    CURRENT_SCHEMA_VERSION,
};
pub use nta_core_sdk::shared_types::NTAAuditLog;
pub use pool::{ConnectionPool, ParameterizedQuery, PoolStats, SqlInjectionGuard};
pub use rule_store::{RuleHistoryEntry, RuleStore, RuleSummary};

/// 持久化层版本
pub const PERSISTENCE_VERSION: &str = "1.0.0";

/// 初始化持久化层
///
/// 创建所有必要的表和索引。
///
/// # 参数
/// - `db`: 数据库管理器
///
/// # 错误
/// - `PersistenceError::InitializationFailed`: 初始化失败
pub fn initialize(db: &DatabaseManager) -> PersistenceResult<()> {
    db.initialize()?;
    tracing::info!("持久化层初始化完成，版本: {}", PERSISTENCE_VERSION);
    Ok(())
}

/// 创建默认配置的数据库管理器
///
/// 使用默认配置创建数据库连接池。
///
/// # 参数
/// - `path`: 数据库文件路径
pub fn create_default_manager(path: impl Into<String>) -> PersistenceResult<DatabaseManager> {
    let config = DbConfig {
        path: path.into(),
        ..Default::default()
    };
    DatabaseManager::new(config)
}
