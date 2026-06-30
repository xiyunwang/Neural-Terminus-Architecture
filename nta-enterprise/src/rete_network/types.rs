// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! RETE网络核心类型定义
//!
//! 本模块定义RETE规则引擎的基础数据结构，包括事实对象、事实值类型、节点ID等。

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use super::NetworkError;

/// 事实ID（全局唯一，确定性递增）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct FactId(pub u64);

impl FactId {
    /// 创建新的事实ID（全局原子递增）
    pub fn new() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(1);
        Self(COUNTER.fetch_add(1, Ordering::SeqCst))
    }

    /// 从u64创建（用于反序列化）
    pub const fn from_u64(id: u64) -> Self {
        Self(id)
    }

    /// 获取u64值
    pub const fn as_u64(&self) -> u64 {
        self.0
    }
}

impl Default for FactId {
    fn default() -> Self {
        Self::new()
    }
}

/// 节点ID（RETE网络节点标识）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodeId(pub u64);

impl NodeId {
    /// 创建新的节点ID
    pub fn new() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(1);
        Self(COUNTER.fetch_add(1, Ordering::SeqCst))
    }
}

impl Default for NodeId {
    fn default() -> Self {
        Self::new()
    }
}

/// 规则ID
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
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

/// 事实值类型（支持JSON-like嵌套）
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(untagged)]
pub enum FactValue {
    /// 空值
    Null,
    /// 布尔值
    Bool(bool),
    /// 整数
    Integer(i64),
    /// 字符串
    String(String),
    /// 数组
    Array(Vec<FactValue>),
    /// 对象
    Object(BTreeMap<String, FactValue>),
}

impl FactValue {
    /// 获取布尔值
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            FactValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// 获取整数
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            FactValue::Integer(i) => Some(*i),
            _ => None,
        }
    }

    /// 获取字符串引用
    pub fn as_str(&self) -> Option<&str> {
        match self {
            FactValue::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// 获取数组
    pub fn as_array(&self) -> Option<&Vec<FactValue>> {
        match self {
            FactValue::Array(a) => Some(a),
            _ => None,
        }
    }

    /// 获取对象
    pub fn as_object(&self) -> Option<&BTreeMap<String, FactValue>> {
        match self {
            FactValue::Object(o) => Some(o),
            _ => None,
        }
    }

    /// 类型名称
    pub fn type_name(&self) -> &'static str {
        match self {
            FactValue::Null => "null",
            FactValue::Bool(_) => "bool",
            FactValue::Integer(_) => "integer",
            FactValue::String(_) => "string",
            FactValue::Array(_) => "array",
            FactValue::Object(_) => "object",
        }
    }
}

impl From<bool> for FactValue {
    fn from(v: bool) -> Self {
        FactValue::Bool(v)
    }
}

impl From<i64> for FactValue {
    fn from(v: i64) -> Self {
        FactValue::Integer(v)
    }
}

impl From<i32> for FactValue {
    fn from(v: i32) -> Self {
        FactValue::Integer(v as i64)
    }
}

impl From<String> for FactValue {
    fn from(v: String) -> Self {
        FactValue::String(v)
    }
}

impl From<&str> for FactValue {
    fn from(v: &str) -> Self {
        FactValue::String(v.to_string())
    }
}

/// 事实对象 - RETE网络的基本处理单元
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fact {
    /// 事实ID（全局唯一）
    pub id: FactId,
    /// 事实类型（对应action_type）
    pub fact_type: String,
    /// 属性集合（使用BTreeMap确保确定性）
    pub attributes: BTreeMap<String, FactValue>,
}

impl Fact {
    /// 创建新的事实
    pub fn new(fact_type: impl Into<String>) -> Self {
        Self {
            id: FactId::new(),
            fact_type: fact_type.into(),
            attributes: BTreeMap::new(),
        }
    }

    /// 从ID和类型创建
    pub fn with_id(id: FactId, fact_type: impl Into<String>) -> Self {
        Self {
            id,
            fact_type: fact_type.into(),
            attributes: BTreeMap::new(),
        }
    }

    /// 添加属性
    pub fn with_attribute(mut self, key: impl Into<String>, value: impl Into<FactValue>) -> Self {
        self.attributes.insert(key.into(), value.into());
        self
    }

    /// 获取属性
    pub fn get(&self, key: &str) -> Option<&FactValue> {
        self.attributes.get(key)
    }

    /// 验证事实完整性
    pub fn validate(&self) -> Result<(), NetworkError> {
        if self.fact_type.is_empty() {
            return Err(NetworkError::ConditionTestFailed(
                "事实类型不能为空".to_string(),
            ));
        }
        Ok(())
    }
}

/// 规则定义
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    /// 规则ID
    pub id: RuleId,
    /// 规则名称
    pub name: String,
    /// 规则优先级（0-100，数值高者优先）
    pub priority: u8,
    /// Alpha条件列表
    pub alpha_conditions: Vec<AlphaCondition>,
    /// Beta连接条件
    pub beta_conditions: Vec<JoinCondition>,
    /// 规则动作
    pub actions: Vec<RuleAction>,
}

impl Rule {
    /// 创建新规则
    pub fn new(id: impl Into<RuleId>, name: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            priority: 50, // 默认优先级
            alpha_conditions: Vec::new(),
            beta_conditions: Vec::new(),
            actions: Vec::new(),
        }
    }

    /// 设置优先级
    pub fn with_priority(mut self, priority: u8) -> Self {
        self.priority = priority.min(100);
        self
    }

    /// 添加Alpha条件
    pub fn with_alpha_condition(mut self, condition: AlphaCondition) -> Self {
        self.alpha_conditions.push(condition);
        self
    }

    /// 添加Beta条件
    pub fn with_beta_condition(mut self, condition: JoinCondition) -> Self {
        self.beta_conditions.push(condition);
        self
    }

    /// 添加动作
    pub fn with_action(mut self, action: RuleAction) -> Self {
        self.actions.push(action);
        self
    }
}

/// Alpha条件类型
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum AlphaCondition {
    /// 类型匹配
    TypeEquals(String),
    /// 字段等于常量
    FieldEquals { field: String, value: FactValue },
    /// 字段包含子串（字符串）
    FieldContains { field: String, substring: String },
    /// 字段在范围内（数值）
    FieldInRange { field: String, min: i64, max: i64 },
    /// 正则匹配（模式字符串存储，编译时转换为Regex）
    FieldMatches { field: String, pattern: String },
    /// 字段存在
    FieldExists { field: String },
}

impl AlphaCondition {
    /// 规范化条件（用于节点共享检测）
    pub fn normalize(&self) -> String {
        match self {
            AlphaCondition::TypeEquals(t) => format!("type={}", t),
            AlphaCondition::FieldEquals { field, value } => {
                format!("{}=={}", field, value_to_string(value))
            }
            AlphaCondition::FieldContains { field, substring } => {
                format!("{}contains{}", field, substring)
            }
            AlphaCondition::FieldInRange { field, min, max } => {
                format!("{}in[{},{}]", field, min, max)
            }
            AlphaCondition::FieldMatches { field, pattern } => {
                format!("{}matches{}", field, pattern)
            }
            AlphaCondition::FieldExists { field } => format!("{}exists", field),
        }
    }
}

/// 连接条件
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum JoinCondition {
    /// 等值连接（最优，O(1)哈希查找）
    Equal { left_var: String, right_var: String },
    /// 不等连接
    NotEqual { left_var: String, right_var: String },
    /// 范围连接
    InRange { var: String, min: i64, max: i64 },
}

/// 变量绑定
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VariableBinding {
    /// 变量名
    pub variable: String,
    /// 字段名
    pub field: String,
}

/// 规则动作
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum RuleAction {
    /// 允许通过
    Pass = 0x01,
    /// 修改变量
    Modify { var: String, new_value: FactValue } = 0x02,
    /// 阻断执行
    Block { reason: String } = 0x03,
    /// 升级到人工审核
    Escalate { reason: String } = 0x04,
}

/// Token - Beta网络中的部分匹配
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub struct Token {
    /// 绑定的事实ID列表（使用Vec保证顺序）
    pub fact_ids: Vec<FactId>,
    /// 变量绑定值（使用BTreeMap确保确定性）
    pub bindings: BTreeMap<String, FactValue>,
}

impl Token {
    /// 创建新Token
    pub fn new() -> Self {
        Self::default()
    }

    /// 从单个事实创建
    pub fn from_fact(fact_id: FactId) -> Self {
        Self {
            fact_ids: vec![fact_id],
            bindings: BTreeMap::new(),
        }
    }

    /// 添加事实
    pub fn add_fact(&mut self, fact_id: FactId) {
        self.fact_ids.push(fact_id);
    }

    /// 添加绑定
    pub fn add_binding(&mut self, var: impl Into<String>, value: impl Into<FactValue>) {
        self.bindings.insert(var.into(), value.into());
    }

    /// 合并另一个Token
    pub fn merge(&mut self, other: &Token) {
        for fact_id in &other.fact_ids {
            if !self.fact_ids.contains(fact_id) {
                self.fact_ids.push(*fact_id);
            }
        }
        for (var, value) in &other.bindings {
            self.bindings.insert(var.clone(), value.clone());
        }
    }
}

/// 规则激活
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Activation {
    /// 规则ID
    pub rule_id: RuleId,
    /// 规则优先级
    pub priority: u8,
    /// 加载顺序
    pub load_order: usize,
    /// 匹配的事实ID列表
    pub fact_ids: Vec<FactId>,
    /// 变量绑定
    pub bindings: BTreeMap<String, FactValue>,
}

impl Activation {
    /// 创建新激活
    pub fn new(rule_id: RuleId, priority: u8, load_order: usize) -> Self {
        Self {
            rule_id,
            priority,
            load_order,
            fact_ids: Vec::new(),
            bindings: BTreeMap::new(),
        }
    }
}

/// 冲突消解策略
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[repr(u8)]
pub enum ConflictResolutionStrategy {
    /// 优先级数值（0-100，数值高者优先）
    Priority = 0x01,
    /// 广度优先（先加载的规则优先）
    BreadthFirst = 0x02,
    /// 复合策略：优先级+广度优先
    #[default]
    PriorityThenBreadth = 0x03,
}

/// 辅助函数：将FactValue转换为字符串（用于规范化）
fn value_to_string(value: &FactValue) -> String {
    match value {
        FactValue::Null => "null".to_string(),
        FactValue::Bool(b) => b.to_string(),
        FactValue::Integer(i) => i.to_string(),
        FactValue::String(s) => s.clone(),
        FactValue::Array(_) => "[array]".to_string(),
        FactValue::Object(_) => "{object}".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fact_id_generation() {
        let id1 = FactId::new();
        let id2 = FactId::new();
        assert_ne!(id1, id2);
        assert!(id2.as_u64() > id1.as_u64());
    }

    #[test]
    fn test_fact_creation() {
        let fact = Fact::new("file_delete")
            .with_attribute("path", "/tmp/test.txt")
            .with_attribute("recursive", true);

        assert_eq!(fact.fact_type, "file_delete");
        assert_eq!(
            fact.get("path"),
            Some(&FactValue::String("/tmp/test.txt".to_string()))
        );
    }

    #[test]
    fn test_fact_value_conversions() {
        let bool_val: FactValue = true.into();
        assert_eq!(bool_val.as_bool(), Some(true));

        let int_val: FactValue = 42i64.into();
        assert_eq!(int_val.as_i64(), Some(42));

        let str_val: FactValue = "hello".into();
        assert_eq!(str_val.as_str(), Some("hello"));
    }

    #[test]
    fn test_alpha_condition_normalization() {
        let cond1 = AlphaCondition::TypeEquals("file_delete".to_string());
        assert_eq!(cond1.normalize(), "type=file_delete");

        let cond2 = AlphaCondition::FieldEquals {
            field: "path".to_string(),
            value: FactValue::String("/tmp".to_string()),
        };
        assert_eq!(cond2.normalize(), "path==/tmp");

        let cond3 = AlphaCondition::FieldInRange {
            field: "size".to_string(),
            min: 0,
            max: 100,
        };
        assert_eq!(cond3.normalize(), "sizein[0,100]");
    }

    #[test]
    fn test_token_merge() {
        let mut token1 = Token::from_fact(FactId::from_u64(1));
        token1.add_binding("x", 10i64);

        let mut token2 = Token::from_fact(FactId::from_u64(2));
        token2.add_binding("y", 20i64);

        token1.merge(&token2);

        assert_eq!(token1.fact_ids.len(), 2);
        assert!(token1.bindings.contains_key("x"));
        assert!(token1.bindings.contains_key("y"));
    }

    #[test]
    fn test_rule_builder() {
        let rule = Rule::new("rule-001", "测试规则")
            .with_priority(80)
            .with_alpha_condition(AlphaCondition::TypeEquals("file_read".to_string()))
            .with_action(RuleAction::Pass);

        assert_eq!(rule.id.0, "rule-001");
        assert_eq!(rule.priority, 80);
        assert_eq!(rule.alpha_conditions.len(), 1);
    }

    #[test]
    fn test_activation_creation() {
        let activation = Activation::new(RuleId::new("test-rule"), 50, 1);
        assert_eq!(activation.priority, 50);
        assert_eq!(activation.load_order, 1);
    }
}
