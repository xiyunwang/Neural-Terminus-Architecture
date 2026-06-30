// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! 规则引擎公共类型定义

use serde::{Deserialize, Serialize};

use nta_core_sdk::shared_types::{ModificationRecord, ValidationStatus};

use super::dsl::Action;

/// 规则ID
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RuleId(pub String);

impl RuleId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }
}

impl From<String> for RuleId {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl From<&str> for RuleId {
    fn from(s: &str) -> Self {
        Self(s.to_string())
    }
}

/// 编译后的规则
#[derive(Debug, Clone)]
pub struct CompiledRule {
    /// 规则ID
    pub rule_id: String,
    /// 优先级
    pub priority: u8,
    /// Alpha条件列表
    pub alpha_conditions: Vec<crate::rete_network::AlphaCondition>,
    /// 动作列表
    pub actions: Vec<Action>,
}

/// 评估结果
#[derive(Debug, Clone)]
pub struct EvaluationResult {
    /// 验证状态
    pub status: ValidationStatus,
    /// 匹配的规则列表
    pub matched_rules: Vec<String>,
    /// 执行的动作列表
    pub executed_actions: Vec<Action>,
    /// 修正记录
    pub modifications: Vec<ModificationRecord>,
    /// 是否需要确认
    pub requires_confirmation: bool,
    /// 确认消息
    pub confirmation_message: Option<String>,
}

impl EvaluationResult {
    /// 创建新的评估结果
    pub fn new(status: ValidationStatus) -> Self {
        Self {
            status,
            matched_rules: Vec::new(),
            executed_actions: Vec::new(),
            modifications: Vec::new(),
            requires_confirmation: false,
            confirmation_message: None,
        }
    }

    /// 添加匹配的规则
    pub fn add_matched_rule(&mut self, rule_id: impl Into<String>) {
        self.matched_rules.push(rule_id.into());
    }

    /// 添加执行的动作
    pub fn add_executed_action(&mut self, action: Action) {
        self.executed_actions.push(action);
    }

    /// 设置需要确认
    pub fn require_confirmation(&mut self, message: impl Into<String>) {
        self.requires_confirmation = true;
        self.confirmation_message = Some(message.into());
    }
}

/// 规则元数据
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleMetadata {
    /// 作者
    pub author: String,
    /// 创建时间
    pub created_at: String,
    /// 版本
    pub version: String,
    /// 校验和
    pub checksum: Option<String>,
}

impl Default for RuleMetadata {
    fn default() -> Self {
        Self {
            author: String::from("system"),
            created_at: String::from("2024-01-01"),
            version: String::from("1.0.0"),
            checksum: None,
        }
    }
}
