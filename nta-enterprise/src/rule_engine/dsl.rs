// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! 规则DSL定义
//!
//! 本模块定义类YAML语法的规则DSL数据结构。

use serde::{Deserialize, Serialize};
use std::time::Duration;

use super::types::RuleMetadata;

/// 规则定义（DSL内存表示）
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Rule {
    /// 规则ID
    pub rule_id: String,
    /// 规则名称
    pub name: String,
    /// 规则描述
    pub description: Option<String>,
    /// 优先级 0-100
    pub priority: u8,
    /// 是否启用
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// 标签列表
    #[serde(default)]
    pub tags: Vec<String>,
    /// 条件树
    pub conditions: ConditionNode,
    /// 动作列表
    pub actions: Vec<Action>,
    /// 元数据
    #[serde(default)]
    pub metadata: RuleMetadata,
}

fn default_true() -> bool {
    true
}

impl Rule {
    /// 创建新的规则构建器
    pub fn builder(rule_id: impl Into<String>, name: impl Into<String>) -> RuleBuilder {
        RuleBuilder::new(rule_id, name)
    }

    /// 验证规则有效性
    pub fn validate(&self) -> Result<(), String> {
        if self.rule_id.is_empty() {
            return Err(String::from("规则ID不能为空"));
        }
        if self.name.is_empty() {
            return Err(String::from("规则名称不能为空"));
        }
        if self.priority > 100 {
            return Err(String::from("优先级必须在0-100之间"));
        }
        if self.actions.is_empty() {
            return Err(String::from("规则必须至少有一个动作"));
        }
        Ok(())
    }
}

/// 规则构建器
pub struct RuleBuilder {
    rule_id: String,
    name: String,
    description: Option<String>,
    priority: u8,
    enabled: bool,
    tags: Vec<String>,
    conditions: Option<ConditionNode>,
    actions: Vec<Action>,
    metadata: RuleMetadata,
}

impl RuleBuilder {
    /// 创建新的规则构建器
    pub fn new(rule_id: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            rule_id: rule_id.into(),
            name: name.into(),
            description: None,
            priority: 50,
            enabled: true,
            tags: Vec::new(),
            conditions: None,
            actions: Vec::new(),
            metadata: RuleMetadata::default(),
        }
    }

    /// 设置描述
    pub fn description(mut self, desc: impl Into<String>) -> Self {
        self.description = Some(desc.into());
        self
    }

    /// 设置优先级
    pub fn priority(mut self, priority: u8) -> Self {
        self.priority = priority.min(100);
        self
    }

    /// 设置启用状态
    pub fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// 添加标签
    pub fn tag(mut self, tag: impl Into<String>) -> Self {
        self.tags.push(tag.into());
        self
    }

    /// 设置条件
    pub fn conditions(mut self, conditions: ConditionNode) -> Self {
        self.conditions = Some(conditions);
        self
    }

    /// 添加动作
    pub fn action(mut self, action: Action) -> Self {
        self.actions.push(action);
        self
    }

    /// 设置元数据
    pub fn metadata(mut self, metadata: RuleMetadata) -> Self {
        self.metadata = metadata;
        self
    }

    /// 构建规则
    pub fn build(self) -> Rule {
        Rule {
            rule_id: self.rule_id,
            name: self.name,
            description: self.description,
            priority: self.priority,
            enabled: self.enabled,
            tags: self.tags,
            conditions: self.conditions.unwrap_or_else(ConditionNode::always_true),
            actions: self.actions,
            metadata: self.metadata,
        }
    }
}

/// 条件节点（树形结构）
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ConditionNode {
    /// AND逻辑 - 所有子条件满足
    All { conditions: Vec<ConditionNode> },
    /// OR逻辑 - 任一子条件满足
    Any { conditions: Vec<ConditionNode> },
    /// NOT逻辑 - 子条件不满足
    Not { condition: Box<ConditionNode> },
    /// 原子条件
    Atomic { condition: AtomicCondition },
    /// 时序条件
    Temporal { temporal: TemporalCondition },
    /// 始终为真
    True,
    /// 始终为假
    False,
}

impl ConditionNode {
    /// 创建AND条件
    pub fn all(conditions: Vec<ConditionNode>) -> Self {
        ConditionNode::All { conditions }
    }

    /// 创建OR条件
    pub fn any(conditions: Vec<ConditionNode>) -> Self {
        ConditionNode::Any { conditions }
    }

    /// 创建NOT条件
    pub fn negate(condition: ConditionNode) -> Self {
        ConditionNode::Not { condition: Box::new(condition) }
    }

    /// 创建原子条件
    pub fn atomic(field: impl Into<String>, operator: Operator, value: serde_json::Value) -> Self {
        ConditionNode::Atomic {
            condition: AtomicCondition {
                field: field.into(),
                operator,
                value,
            },
        }
    }

    /// 创建时序条件
    pub fn temporal(temporal: TemporalCondition) -> Self {
        ConditionNode::Temporal { temporal }
    }

    /// 始终为真
    pub fn always_true() -> Self {
        ConditionNode::True
    }

    /// 始终为假
    pub fn always_false() -> Self {
        ConditionNode::False
    }
}

/// 原子条件
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
pub struct AtomicCondition {
    /// JSON Path字段引用（如 "$.action.target_path"）
    pub field: String,
    /// 操作符
    pub operator: Operator,
    /// 比较值
    pub value: serde_json::Value,
}

impl AtomicCondition {
    /// 创建新的原子条件
    pub fn new(field: impl Into<String>, operator: Operator, value: serde_json::Value) -> Self {
        Self {
            field: field.into(),
            operator,
            value,
        }
    }
}

/// 操作符枚举
#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum Operator {
    /// ==
    Equals = 0x01,
    /// !=
    NotEquals = 0x02,
    /// >
    GreaterThan = 0x03,
    /// <
    LessThan = 0x04,
    /// >=
    GreaterOrEqual = 0x05,
    /// <=
    LessOrEqual = 0x06,
    /// 包含子串
    Contains = 0x07,
    /// 前缀匹配
    StartsWith = 0x08,
    /// 后缀匹配
    EndsWith = 0x09,
    /// 正则匹配
    Matches = 0x0A,
    /// 在列表中
    In = 0x0B,
    /// 字段存在
    Exists = 0x0C,
}

/// 时序条件
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TemporalCondition {
    /// 最近N分钟内发生M次
    CountWithin {
        window_secs: u64,
        threshold: usize,
        #[serde(default)]
        group_by: Vec<String>,
    },
    /// 连续M次满足条件
    Consecutive {
        count: usize,
        #[serde(default)]
        group_by: Vec<String>,
    },
    /// 首次发生（在会话中）
    FirstInSession,
    /// 末次发生（在会话中）
    LastInSession,
    /// 距离上次超过指定时间
    SinceLast { duration_secs: u64 },
}

impl TemporalCondition {
    /// 创建CountWithin条件
    pub fn count_within(window: Duration, threshold: usize, group_by: Vec<String>) -> Self {
        TemporalCondition::CountWithin {
            window_secs: window.as_secs(),
            threshold,
            group_by,
        }
    }

    /// 创建Consecutive条件
    pub fn consecutive(count: usize, group_by: Vec<String>) -> Self {
        TemporalCondition::Consecutive { count, group_by }
    }

    /// 创建SinceLast条件
    pub fn since_last(duration: Duration) -> Self {
        TemporalCondition::SinceLast {
            duration_secs: duration.as_secs(),
        }
    }
}

/// 动作定义
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Action {
    /// 允许通过
    Pass,
    /// 阻断执行
    Block { reason: String },
    /// 修改动作
    Modify {
        transformations: Vec<Transformation>,
    },
    /// 升级到人工审核
    Escalate { to: String, priority: String },
    /// 要求确认
    RequireConfirmation { message: String, level: AlertLevel },
    /// 审计日志
    AuditLog { level: LogLevel, template: String },
}

impl Action {
    /// 创建Block动作
    pub fn block(reason: impl Into<String>) -> Self {
        Action::Block { reason: reason.into() }
    }

    /// 创建Modify动作
    pub fn modify(transformations: Vec<Transformation>) -> Self {
        Action::Modify { transformations }
    }

    /// 创建Escalate动作
    pub fn escalate(to: impl Into<String>, priority: impl Into<String>) -> Self {
        Action::Escalate {
            to: to.into(),
            priority: priority.into(),
        }
    }

    /// 创建RequireConfirmation动作
    pub fn require_confirmation(message: impl Into<String>, level: AlertLevel) -> Self {
        Action::RequireConfirmation { message: message.into(), level }
    }

    /// 创建AuditLog动作
    pub fn audit_log(level: LogLevel, template: impl Into<String>) -> Self {
        Action::AuditLog {
            level,
            template: template.into(),
        }
    }
}

/// 变换操作
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
pub struct Transformation {
    pub field: String,
    pub operation: TransformOp,
}

impl Transformation {
    /// 创建Set变换
    pub fn set(field: impl Into<String>, value: serde_json::Value) -> Self {
        Self {
            field: field.into(),
            operation: TransformOp::Set { value },
        }
    }

    /// 创建Replace变换
    pub fn replace(
        field: impl Into<String>,
        from: impl Into<String>,
        to: impl Into<String>,
    ) -> Self {
        Self {
            field: field.into(),
            operation: TransformOp::Replace {
                from: from.into(),
                to: to.into(),
            },
        }
    }
}

/// 变换操作类型
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum TransformOp {
    /// 设置值
    Set { value: serde_json::Value },
    /// 替换字符串
    Replace { from: String, to: String },
    /// 追加字符串
    Append { value: String },
    /// 前置字符串
    Prepend { value: String },
}

/// 告警级别
#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum AlertLevel {
    Info = 0x01,
    Warning = 0x02,
    Error = 0x03,
    Critical = 0x04,
}

/// 日志级别
#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum LogLevel {
    Debug = 0x01,
    Info = 0x02,
    Warning = 0x03,
    Error = 0x04,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rule_builder() {
        let rule = Rule::builder("TEST-001", "测试规则")
            .description("这是一个测试规则")
            .priority(80)
            .tag("test")
            .tag("security")
            .conditions(ConditionNode::always_true())
            .action(Action::block("测试阻断"))
            .build();

        assert_eq!(rule.rule_id, "TEST-001");
        assert_eq!(rule.name, "测试规则");
        assert_eq!(rule.priority, 80);
        assert_eq!(rule.tags.len(), 2);
        assert!(rule.enabled);
    }

    #[test]
    fn test_condition_node() {
        let and_cond = ConditionNode::all(vec![
            ConditionNode::atomic("$.type", Operator::Equals, serde_json::json!("file_delete")),
            ConditionNode::atomic("$.path", Operator::Contains, serde_json::json!("/etc")),
        ]);

        match &and_cond {
            ConditionNode::All { conditions } => {
                assert_eq!(conditions.len(), 2);
            }
            _ => panic!("期望All条件"),
        }
    }

    #[test]
    fn test_rule_validation() {
        let valid_rule = Rule::builder("TEST-001", "测试规则")
            .action(Action::Pass)
            .build();

        assert!(valid_rule.validate().is_ok());

        let invalid_rule = Rule {
            rule_id: String::new(),
            name: String::from("测试"),
            description: None,
            priority: 50,
            enabled: true,
            tags: Vec::new(),
            conditions: ConditionNode::True,
            actions: vec![Action::Pass],
            metadata: RuleMetadata::default(),
        };

        assert!(invalid_rule.validate().is_err());
    }

    #[test]
    fn test_temporal_condition() {
        let temporal = TemporalCondition::count_within(
            Duration::from_secs(300),
            3,
            vec!["user_id".to_string()],
        );

        match temporal {
            TemporalCondition::CountWithin {
                window_secs,
                threshold,
                group_by,
            } => {
                assert_eq!(window_secs, 300);
                assert_eq!(threshold, 3);
                assert_eq!(group_by.len(), 1);
            }
            _ => panic!("期望CountWithin"),
        }
    }

    #[test]
    fn test_action_creation() {
        let block_action = Action::block("测试原因");
        let modify_action = Action::modify(vec![Transformation::set(
            "operation",
            serde_json::json!("move_to_trash"),
        )]);

        match block_action {
            Action::Block { reason } => assert_eq!(reason, "测试原因"),
            _ => panic!("期望Block动作"),
        }

        match modify_action {
            Action::Modify { transformations } => assert_eq!(transformations.len(), 1),
            _ => panic!("期望Modify动作"),
        }
    }

    #[test]
    fn test_yaml_deserialization() {
        let yaml = r#"
rule_id: "TEST-YAML-001"
name: "YAML测试规则"
priority: 75
conditions:
  type: atomic
  condition:
    field: "$.type"
    operator: equals
    value: "file_delete"
actions:
  - type: block
    reason: "YAML测试阻断"
"#;

        let rule: Result<Rule, _> = serde_yaml::from_str(yaml);
        assert!(rule.is_ok());
        let rule = rule.unwrap();
        assert_eq!(rule.rule_id, "TEST-YAML-001");
        assert_eq!(rule.priority, 75);
    }
}
