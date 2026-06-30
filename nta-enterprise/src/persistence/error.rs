// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! 持久化层错误类型定义
//!
//! 本模块定义SQLite持久化层的错误类型，完整覆盖E04系列错误码。

use thiserror::Error;

/// 持久化错误枚举 - 符合NTA错误码体系
#[derive(Error, Debug, Clone, PartialEq)]
pub enum PersistenceError {
    // E04系列：持久化层错误
    /// E0401: SQLite锁定超时
    #[error("E0401: SQLite锁定超时 - {0}")]
    LockTimeout(String),

    /// E0402: 磁盘空间不足
    #[error("E0402: 磁盘空间不足")]
    DiskFull,

    /// E0403: WAL日志损坏
    #[error("E0403: WAL日志损坏 - {0}")]
    WalCorruption(String),

    /// E0404: 审计日志写入失败
    #[error("E0404: 审计日志写入失败 - {0}")]
    AuditLogWriteFailed(String),

    /// E0405: 数据库连接池耗尽
    #[error("E0405: 数据库连接池耗尽")]
    PoolExhausted,

    /// E0406: 数据库连接失败
    #[error("E0406: 数据库连接失败 - {0}")]
    ConnectionFailed(String),

    /// E0407: 数据库初始化失败
    #[error("E0407: 数据库初始化失败 - {0}")]
    InitializationFailed(String),

    /// E0408: 规则不存在
    #[error("E0408: 规则不存在 - {0}")]
    RuleNotFound(String),

    /// E0409: 版本不存在（无法回滚）
    #[error("E0409: 版本不存在 - rule_id: {0}, version: {1}")]
    VersionNotFound(String, String),

    /// E0410: 校验和不匹配
    #[error("E0410: 校验和不匹配")]
    ChecksumMismatch,

    /// E0411: 规则语法错误
    #[error("E0411: 规则语法错误 - {0}")]
    InvalidRuleSyntax(String),

    /// E0412: Merkle链断裂
    #[error("E0412: Merkle链断裂 - 日志ID: {0}")]
    MerkleChainBroken(String),

    /// E0413: 签名验证失败
    #[error("E0413: 签名验证失败 - {0}")]
    SignatureVerificationFailed(String),

    /// E0414: 序列化/反序列化错误
    #[error("E0414: 序列化错误 - {0}")]
    SerializationError(String),

    /// E0415: 查询参数错误
    #[error("E0415: 查询参数错误 - {0}")]
    InvalidQueryParameter(String),

    /// E09系列：未知系统错误
    /// E0901: 意外的内部错误
    #[error("E0901: 意外的内部错误 - {0}")]
    InternalError(String),
}

impl From<rusqlite::Error> for PersistenceError {
    fn from(err: rusqlite::Error) -> Self {
        match err {
            rusqlite::Error::SqliteFailure(code, Some(msg)) => {
                let code_i32: i32 = code.extended_code.into();
                match code_i32 {
                    5 | 6 => PersistenceError::LockTimeout(msg.to_string()),
                    13 => PersistenceError::DiskFull,
                    26 | 11 => PersistenceError::WalCorruption(msg.to_string()),
                    1 => PersistenceError::InitializationFailed(msg.to_string()),
                    _ => PersistenceError::InternalError(format!("SQLite错误: {}", msg)),
                }
            }
            rusqlite::Error::QueryReturnedNoRows => {
                PersistenceError::RuleNotFound(String::from("查询无结果"))
            }
            rusqlite::Error::InvalidParameterName(msg) => {
                PersistenceError::InvalidQueryParameter(msg)
            }
            _ => PersistenceError::InternalError(format!("SQLite错误: {}", err)),
        }
    }
}

impl From<serde_json::Error> for PersistenceError {
    fn from(err: serde_json::Error) -> Self {
        PersistenceError::SerializationError(err.to_string())
    }
}

impl From<r2d2::Error> for PersistenceError {
    fn from(_err: r2d2::Error) -> Self {
        PersistenceError::PoolExhausted
    }
}

/// 结果类型别名
pub type PersistenceResult<T> = Result<T, PersistenceError>;
