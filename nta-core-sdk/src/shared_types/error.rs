// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Apache-2.0

//! 错误类型定义
//!
//! 本模块定义了共享类型模块中使用的错误类型。

use thiserror::Error;

/// 类型错误枚举
#[derive(Error, Debug, Clone, PartialEq)]
pub enum TypeError {
    /// 无效的语义向量维度
    #[error("无效的语义向量维度: 期望384, 实际{0}")]
    InvalidEmbeddingDimension(usize),

    /// 动作序列化失败
    #[error("动作序列化失败: {0}")]
    SerializationFailed(String),

    /// 无效的UUID格式
    #[error("无效的UUID格式: {0}")]
    InvalidUuid(String),

    /// 修正链超出最大长度
    #[error("修正链超出最大长度: {0}")]
    ModificationChainTooLong(usize),

    /// 无效的版本号
    #[error("无效的版本号: 期望1, 实际{0}")]
    InvalidVersion(u16),

    /// 空的组件列表
    #[error("动作组件列表为空")]
    EmptyComponents,

    /// 无效的组件ID
    #[error("无效的组件ID: 期望{expected}, 实际{actual}")]
    InvalidComponentId { expected: u32, actual: u32 },

    /// 无效的验证状态
    #[error("无效的验证状态码: {0}")]
    InvalidValidationStatus(u8),

    /// 无效的JSON格式
    #[error("无效的JSON格式: {0}")]
    InvalidJson(String),
}

/// 修正链最大长度限制（防止无限修正）
#[allow(dead_code)]
pub const MAX_MODIFICATION_CHAIN: usize = 10;
