// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! RETE网络错误类型定义
//!
//! 本模块定义RETE规则引擎中的错误类型，覆盖E03系列错误码。

use thiserror::Error;

/// RETE网络错误枚举
#[derive(Error, Debug, Clone, PartialEq)]
pub enum NetworkError {
    /// E0301: RETE网络故障
    #[error("E0301: RETE网络故障 - {0}")]
    NetworkFailure(String),

    /// E0302: 规则编译错误
    #[error("E0302: 规则编译错误 - {0}")]
    RuleCompilationFailed(String),

    /// E0303: 内存溢出
    #[error("E0303: 内存溢出 - {0}")]
    MemoryOverflow(String),

    /// E0304: 时序算子溢出
    #[error("E0304: 时序算子溢出")]
    TemporalOperatorOverflow,

    /// E0305: 事实对象超限
    #[error("E0305: 事实对象超限 - 最大{max}, 实际{actual}")]
    FactLimitExceeded { max: usize, actual: usize },

    /// 无效的事实ID
    #[error("无效的事实ID: {0}")]
    InvalidFactId(u64),

    /// 事实不存在
    #[error("事实不存在: {0}")]
    FactNotFound(u64),

    /// 无效的节点ID
    #[error("无效的节点ID: {0}")]
    InvalidNodeId(u64),

    /// 条件测试失败
    #[error("条件测试失败: {0}")]
    ConditionTestFailed(String),

    /// 正则表达式编译失败
    #[error("正则表达式编译失败: {0}")]
    RegexCompilationFailed(String),

    /// 绑定变量未找到
    #[error("绑定变量未找到: {0}")]
    BindingNotFound(String),

    /// 规则未找到
    #[error("规则未找到: {0}")]
    RuleNotFound(String),
}

/// 规则操作错误
#[derive(Error, Debug, Clone, PartialEq)]
pub enum ActionError {
    /// 无效的修改变量
    #[error("无效的修改变量: {0}")]
    InvalidModifyVariable(String),

    /// 无效的动作类型
    #[error("无效的动作类型: {0}")]
    InvalidActionType(String),

    /// 执行失败
    #[error("执行失败: {0}")]
    ExecutionFailed(String),
}
