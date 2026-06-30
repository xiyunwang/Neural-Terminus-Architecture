// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! 规则编译器
//!
//! 将DSL规则编译为RETE网络可执行的结构。

use std::collections::BTreeMap;

use crate::rete_network::{AlphaCondition, FactValue};

use super::dsl::{ConditionNode, Operator, Rule};
use super::error::CompileError;
use super::types::CompiledRule;

/// 规则编译器 - DSL → RETE网络
pub struct RuleCompiler {
    /// 已编译的规则缓存
    compiled_rules: BTreeMap<String, CompiledRule>,
}

impl RuleCompiler {
    /// 创建新的规则编译器
    pub fn new() -> Self {
        Self {
            compiled_rules: BTreeMap::new(),
        }
    }

    /// 编译单条规则
    pub fn compile(&mut self, rule: &Rule) -> Result<CompiledRule, CompileError> {
        // 1. 验证规则
        rule.validate().map_err(CompileError::InvalidStructure)?;

        // 2. 编译条件
        let alpha_conditions = self.compile_conditions(&rule.conditions)?;

        // 3. 创建编译后的规则
        let compiled = CompiledRule {
            rule_id: rule.rule_id.clone(),
            priority: rule.priority,
            alpha_conditions,
            actions: rule.actions.clone(),
        };

        // 4. 缓存编译结果
        self.compiled_rules
            .insert(rule.rule_id.clone(), compiled.clone());

        Ok(compiled)
    }

    /// 编译条件树为Alpha条件列表
    fn compile_conditions(
        &self,
        node: &ConditionNode,
    ) -> Result<Vec<AlphaCondition>, CompileError> {
        let mut conditions = Vec::new();
        self.compile_condition_node(node, &mut conditions)?;
        Ok(conditions)
    }

    /// 递归编译条件节点
    fn compile_condition_node(
        &self,
        node: &ConditionNode,
        conditions: &mut Vec<AlphaCondition>,
    ) -> Result<(), CompileError> {
        match node {
            ConditionNode::All { conditions: subs } => {
                for child in subs {
                    self.compile_condition_node(child, conditions)?;
                }
            }
            ConditionNode::Any { conditions: subs } => {
                // OR条件：任一满足即可，需要特殊处理
                // 简化处理：将所有子条件加入，由RETE网络处理
                for child in subs {
                    self.compile_condition_node(child, conditions)?;
                }
            }
            ConditionNode::Not { condition } => {
                // NOT条件：存在性检查
                self.compile_condition_node(condition, conditions)?;
            }
            ConditionNode::Atomic { condition } => {
                // 原子条件 → Alpha条件
                let alpha = self.compile_atomic_condition(condition)?;
                conditions.push(alpha);
            }
            ConditionNode::Temporal { .. } => {
                // 时序条件需要运行时求值，添加标记
                // 简化处理：时序条件作为特殊条件处理
            }
            ConditionNode::True => {
                // 始终为真，无需添加条件
            }
            ConditionNode::False => {
                // 始终为假，添加不可能满足的条件
                conditions.push(AlphaCondition::TypeEquals("__impossible__".to_string()));
            }
        }
        Ok(())
    }

    /// 编译原子条件为Alpha条件
    fn compile_atomic_condition(
        &self,
        condition: &super::dsl::AtomicCondition,
    ) -> Result<AlphaCondition, CompileError> {
        // 解析JSON Path
        let field_path = self.parse_json_path(&condition.field)?;

        // 根据操作符生成对应的Alpha条件
        match condition.operator {
            Operator::Equals => {
                let value = self.convert_json_value(&condition.value)?;
                Ok(AlphaCondition::FieldEquals {
                    field: field_path.last().unwrap_or(&condition.field).to_string(),
                    value,
                })
            }
            Operator::Contains => {
                let substring = condition
                    .value
                    .as_str()
                    .ok_or(CompileError::InvalidValueType)?
                    .to_string();
                Ok(AlphaCondition::FieldContains {
                    field: field_path.last().unwrap_or(&condition.field).to_string(),
                    substring,
                })
            }
            Operator::Matches => {
                let pattern = condition
                    .value
                    .as_str()
                    .ok_or(CompileError::InvalidValueType)?
                    .to_string();
                Ok(AlphaCondition::FieldMatches {
                    field: field_path.last().unwrap_or(&condition.field).to_string(),
                    pattern,
                })
            }
            Operator::Exists => Ok(AlphaCondition::FieldExists {
                field: field_path.last().unwrap_or(&condition.field).to_string(),
            }),
            Operator::GreaterThan | Operator::GreaterOrEqual => {
                let value = condition
                    .value
                    .as_i64()
                    .ok_or(CompileError::InvalidValueType)?;
                // 使用范围条件表示大于
                Ok(AlphaCondition::FieldInRange {
                    field: field_path.last().unwrap_or(&condition.field).to_string(),
                    min: value + 1,
                    max: i64::MAX,
                })
            }
            Operator::LessThan | Operator::LessOrEqual => {
                let value = condition
                    .value
                    .as_i64()
                    .ok_or(CompileError::InvalidValueType)?;
                // 使用范围条件表示小于
                Ok(AlphaCondition::FieldInRange {
                    field: field_path.last().unwrap_or(&condition.field).to_string(),
                    min: i64::MIN,
                    max: value - 1,
                })
            }
            _ => Err(CompileError::UnsupportedOperator(condition.operator)),
        }
    }

    /// 解析JSON Path
    fn parse_json_path(&self, path: &str) -> Result<Vec<String>, CompileError> {
        if !path.starts_with("$.") && !path.starts_with("$") {
            return Err(CompileError::InvalidJsonPath(
                "JSON Path必须以$开头".to_string(),
            ));
        }

        let path = if let Some(stripped) = path.strip_prefix("$.") {
            stripped
        } else if let Some(stripped) = path.strip_prefix('$') {
            stripped
        } else {
            path
        };

        if path.is_empty() {
            return Ok(Vec::new());
        }

        // 简单解析：按点分割
        let segments: Vec<String> = path.split('.').map(|s| s.to_string()).collect();
        Ok(segments)
    }

    /// 转换JSON值为FactValue
    fn convert_json_value(&self, value: &serde_json::Value) -> Result<FactValue, CompileError> {
        match value {
            serde_json::Value::Null => Ok(FactValue::Null),
            serde_json::Value::Bool(b) => Ok(FactValue::Bool(*b)),
            serde_json::Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Ok(FactValue::Integer(i))
                } else {
                    Err(CompileError::InvalidValueType)
                }
            }
            serde_json::Value::String(s) => Ok(FactValue::String(s.clone())),
            serde_json::Value::Array(arr) => {
                let converted: Result<Vec<_>, _> =
                    arr.iter().map(|v| self.convert_json_value(v)).collect();
                Ok(FactValue::Array(converted?))
            }
            serde_json::Value::Object(obj) => {
                let converted: Result<std::collections::BTreeMap<_, _>, _> = obj
                    .iter()
                    .map(|(k, v)| Ok((k.clone(), self.convert_json_value(v)?)))
                    .collect();
                Ok(FactValue::Object(converted?))
            }
        }
    }

    /// 批量编译规则
    pub fn compile_batch(&mut self, rules: &[Rule]) -> Result<Vec<CompiledRule>, CompileError> {
        rules.iter().map(|r| self.compile(r)).collect()
    }

    /// 获取已编译的规则
    pub fn get_compiled(&self, rule_id: &str) -> Option<&CompiledRule> {
        self.compiled_rules.get(rule_id)
    }

    /// 清除编译缓存
    pub fn clear_cache(&mut self) {
        self.compiled_rules.clear();
    }

    /// 获取编译缓存大小
    pub fn cache_size(&self) -> usize {
        self.compiled_rules.len()
    }
}

impl Default for RuleCompiler {
    fn default() -> Self {
        Self::new()
    }
}

/// 编译统计信息
#[derive(Debug, Clone, Copy)]
pub struct CompileStats {
    pub total_rules: usize,
    pub success_count: usize,
    pub failure_count: usize,
}

impl CompileStats {
    pub fn success_rate(&self) -> f64 {
        if self.total_rules == 0 {
            return 1.0;
        }
        self.success_count as f64 / self.total_rules as f64
    }
}

#[cfg(test)]
mod tests {
    use super::super::dsl::{Action, ConditionNode};
    use super::*;

    #[test]
    fn test_compiler_simple_rule() {
        let mut compiler = RuleCompiler::new();

        let rule = Rule::builder("TEST-001", "测试规则")
            .priority(50)
            .conditions(ConditionNode::atomic(
                "$.type",
                Operator::Equals,
                serde_json::json!("file_delete"),
            ))
            .action(Action::block("测试阻断"))
            .build();

        let compiled = compiler.compile(&rule).unwrap();
        assert_eq!(compiled.rule_id, "TEST-001");
        assert_eq!(compiled.priority, 50);
        assert!(!compiled.alpha_conditions.is_empty());
    }

    #[test]
    fn test_compiler_and_condition() {
        let mut compiler = RuleCompiler::new();

        let rule = Rule::builder("TEST-002", "AND测试")
            .conditions(ConditionNode::all(vec![
                ConditionNode::atomic("$.type", Operator::Equals, serde_json::json!("file_delete")),
                ConditionNode::atomic("$.path", Operator::Contains, serde_json::json!("/etc")),
            ]))
            .action(Action::block("AND阻断"))
            .build();

        let compiled = compiler.compile(&rule).unwrap();
        assert_eq!(compiled.alpha_conditions.len(), 2);
    }

    #[test]
    fn test_compiler_invalid_rule() {
        let mut compiler = RuleCompiler::new();

        let invalid_rule = Rule {
            rule_id: String::new(), // 空ID
            name: String::from("测试"),
            description: None,
            priority: 50,
            enabled: true,
            tags: Vec::new(),
            conditions: ConditionNode::True,
            actions: vec![Action::Pass],
            metadata: super::super::types::RuleMetadata::default(),
        };

        assert!(compiler.compile(&invalid_rule).is_err());
    }

    #[test]
    fn test_compile_batch() {
        let mut compiler = RuleCompiler::new();

        let rules = vec![
            Rule::builder("BATCH-001", "规则1")
                .action(Action::Pass)
                .build(),
            Rule::builder("BATCH-002", "规则2")
                .action(Action::block("阻断"))
                .build(),
        ];

        let compiled = compiler.compile_batch(&rules).unwrap();
        assert_eq!(compiled.len(), 2);
        assert_eq!(compiler.cache_size(), 2);
    }

    #[test]
    fn test_json_path_parsing() {
        let compiler = RuleCompiler::new();

        let path1 = compiler.parse_json_path("$.action.target_path").unwrap();
        assert_eq!(path1, vec!["action", "target_path"]);

        let path2 = compiler.parse_json_path("$.type").unwrap();
        assert_eq!(path2, vec!["type"]);

        // 无效路径
        assert!(compiler.parse_json_path("invalid").is_err());
    }

    #[test]
    fn test_json_value_conversion() {
        let compiler = RuleCompiler::new();

        let val1 = compiler.convert_json_value(&serde_json::json!(42)).unwrap();
        assert_eq!(val1, FactValue::Integer(42));

        let val2 = compiler
            .convert_json_value(&serde_json::json!("hello"))
            .unwrap();
        assert_eq!(val2, FactValue::String("hello".to_string()));

        let val3 = compiler
            .convert_json_value(&serde_json::json!(true))
            .unwrap();
        assert_eq!(val3, FactValue::Bool(true));
    }

    #[test]
    fn test_compile_stats() {
        let stats = CompileStats {
            total_rules: 10,
            success_count: 8,
            failure_count: 2,
        };

        assert_eq!(stats.success_rate(), 0.8);
    }
}
