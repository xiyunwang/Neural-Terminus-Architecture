// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! 规则引擎错误类型定义
//!
//! 本模块定义规则引擎中的错误类型。

use thiserror::Error;

/// 规则引擎错误枚举
#[derive(Error, Debug, Clone, PartialEq)]
pub enum EngineError {
    /// 规则编译错误
    #[error("规则编译错误: {0}")]
    CompileError(String),

    /// 无效的JSON Path
    #[error("无效的JSON Path: {0}")]
    InvalidJsonPath(String),

    /// 无效的正则表达式
    #[error("无效的正则表达式: {0}")]
    InvalidRegex(String),

    /// 不支持的操作符
    #[error("不支持的操作符: {0}")]
    UnsupportedOperator(String),

    /// 无效的值类型
    #[error("无效的值类型: 期望{expected}, 实际{actual}")]
    InvalidValueType { expected: String, actual: String },

    /// 规则未找到
    #[error("规则未找到: {0}")]
    RuleNotFound(String),

    /// 重复的规则ID
    #[error("重复的规则ID: {0}")]
    DuplicateRuleId(String),

    /// 时序存储错误
    #[error("时序存储错误: {0}")]
    TemporalStoreError(String),

    /// RETE网络错误
    #[error("RETE网络错误: {0}")]
    ReteError(String),

    /// 动作执行错误
    #[error("动作执行错误: {0}")]
    ActionExecutionError(String),
}

/// 编译错误
#[derive(Error, Debug, Clone, PartialEq)]
pub enum CompileError {
    /// 无效的规则结构
    #[error("无效的规则结构: {0}")]
    InvalidStructure(String),

    /// 无效的JSON Path
    #[error("无效的JSON Path: {0}")]
    InvalidJsonPath(String),

    /// 无效的正则表达式
    #[error("无效的正则表达式: {0}")]
    InvalidRegex(String),

    /// 无效的值类型
    #[error("无效的值类型")]
    InvalidValueType,

    /// 不支持的操作符
    #[error("不支持的操作符: {0:?}")]
    UnsupportedOperator(Operator),

    /// 循环依赖
    #[error("规则存在循环依赖")]
    CircularDependency,
}

use super::dsl::Operator;
