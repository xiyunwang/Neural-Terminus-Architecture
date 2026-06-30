// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! 输入解析器错误类型定义
//!
//! 本模块定义输入解析过程中的错误类型，完整覆盖E01-E02系列错误码。

use thiserror::Error;

/// 解析错误枚举 - 符合NTA错误码体系
#[derive(Error, Debug, Clone, PartialEq)]
pub enum ParseError {
    // E01系列：输入格式错误
    /// E0101: JSON Schema验证失败
    #[error("E0101: JSON Schema验证失败 - {0}")]
    SchemaValidationFailed(String),

    /// E0102: MessagePack解析错误
    #[error("E0102: MessagePack解析错误")]
    MessagePackParseError,

    /// E0103: 必填字段缺失
    #[error("E0103: 必填字段缺失 - {0}")]
    MissingRequiredField(&'static str),

    /// E0104: 字段类型不匹配
    #[error("E0104: 字段类型不匹配 - {0}")]
    TypeMismatch(&'static str),

    /// E0105: 字段长度超限
    #[error("E0105: 字段长度超限 - {0}")]
    LengthExceeded(&'static str),

    // E02系列：签名验证失败
    /// E0201: HMAC签名不匹配
    #[error("E0201: HMAC签名不匹配")]
    HmacMismatch,

    /// E0202: 序列号异常（可能的重放攻击）
    #[error("E0202: 序列号异常（可能的重放攻击）")]
    SequenceNumberAnomaly,

    /// E0203: 密钥过期或轮换失败
    #[error("E0203: 密钥过期或轮换失败")]
    KeyExpired,

    // E05系列：通信超时
    /// E0501: 输入读取超时
    #[error("E0501: 输入读取超时")]
    ReadTimeout,

    /// 无效的魔数
    #[error("无效的魔数: 期望0x4E54, 实际0x{0:04X}")]
    InvalidMagic(u16),

    /// 不支持的协议版本
    #[error("不支持的协议版本: {0}")]
    UnsupportedVersion(u8),

    /// 无效的请求头长度
    #[error("无效的请求头长度: 期望至少{expected}, 实际{actual}")]
    InvalidHeaderLength { expected: usize, actual: usize },

    /// 负载大小超限
    #[error("负载大小超限: 最大{max}MB, 实际{actual}MB")]
    PayloadTooLarge { max: usize, actual: usize },
}

/// Schema编译错误
#[derive(Error, Debug, Clone, PartialEq)]
pub enum SchemaError {
    /// Schema编译失败
    #[error("Schema编译失败: {0}")]
    CompilationFailed(String),

    /// 无效的JSON格式
    #[error("无效的JSON格式: {0}")]
    InvalidJson(String),

    /// Schema文件不存在
    #[error("Schema文件不存在: {0}")]
    SchemaNotFound(String),
}

impl From<SchemaError> for ParseError {
    fn from(err: SchemaError) -> Self {
        match err {
            SchemaError::InvalidJson(_) => {
                ParseError::SchemaValidationFailed(String::from("Schema JSON格式无效"))
            }
            _ => ParseError::SchemaValidationFailed(String::from("Schema初始化失败")),
        }
    }
}
