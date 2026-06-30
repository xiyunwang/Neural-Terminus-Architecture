// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! 规则引擎整合
//!
//! 对外提供规则加载、评估等功能的统一接口。

use std::collections::BTreeMap;
use std::time::Instant;

use nta_core_sdk::shared_types::{
    ComponentType, ModificationRecord, ModificationType, NTAAction, ValidationStatus,
};

use crate::rete_network::{Fact, RETEEngine};

use super::compiler::RuleCompiler;
use super::dsl::{Action, Rule};
use super::error::EngineError;

use super::temporal::{TemporalEvaluator, TemporalEvent};
use super::types::EvaluationResult;

/// 规则引擎 - 对外接口
pub struct RuleEngine {
    /// RETE网络实例
    rete: RETEEngine,
    /// 规则编译器
    compiler: RuleCompiler,
    /// 时序求值器
    temporal_evaluator: TemporalEvaluator,
    /// 已加载规则
    rules: BTreeMap<String, Rule>,
}

impl RuleEngine {
    /// 创建新的规则引擎
    pub fn new() -> Self {
        Self {
            rete: RETEEngine::new(),
            compiler: RuleCompiler::new(),
            temporal_evaluator: TemporalEvaluator::new(),
            rules: BTreeMap::new(),
        }
    }

    /// 加载规则（支持热更新）
    pub fn load_rules(&mut self, rules: Vec<Rule>) -> Result<(), EngineError> {
        // 1. 验证并编译规则
        let compiled = self
            .compiler
            .compile_batch(&rules)
            .map_err(|e| EngineError::CompileError(e.to_string()))?;

        // 2. 构建RETE规则
        let rete_rules: Vec<crate::rete_network::Rule> = compiled
            .into_iter()
            .map(|c| crate::rete_network::Rule {
                id: crate::rete_network::RuleId::new(c.rule_id),
                name: String::new(),
                priority: c.priority,
                alpha_conditions: c.alpha_conditions,
                beta_conditions: Vec::new(),
                actions: c.actions.into_iter().map(Self::convert_action).collect(),
            })
            .collect();

        // 3. 重新构建RETE网络
        self.rete = RETEEngine::build_network(&rete_rules)
            .map_err(|e| EngineError::ReteError(e.to_string()))?;

        // 4. 更新规则缓存
        self.rules.clear();
        for rule in rules {
            self.rules.insert(rule.rule_id.clone(), rule);
        }

        tracing::info!(rule_count = self.rules.len(), "规则加载完成");
        Ok(())
    }

    /// 转换DSL动作为RETE动作
    fn convert_action(action: Action) -> crate::rete_network::RuleAction {
        match action {
            Action::Pass => crate::rete_network::RuleAction::Pass,
            Action::Block { reason } => crate::rete_network::RuleAction::Block { reason },
            Action::Modify { transformations } => crate::rete_network::RuleAction::Modify {
                var: String::from("modifications"),
                new_value: crate::rete_network::FactValue::String(
                    serde_json::to_string(&transformations).unwrap_or_else(|_| String::from("[]")),
                ),
            },
            Action::Escalate { to, priority } => crate::rete_network::RuleAction::Escalate {
                reason: format!("升级至 {} 优先级 {}", to, priority),
            },
            Action::RequireConfirmation { message, level } => {
                crate::rete_network::RuleAction::Escalate {
                    reason: format!("需要确认({:?}): {}", level, message),
                }
            }
            Action::AuditLog { level, template } => crate::rete_network::RuleAction::Modify {
                var: String::from("audit_log"),
                new_value: crate::rete_network::FactValue::String(format!(
                    "{:?}: {}",
                    level, template
                )),
            },
        }
    }

    /// 评估动作
    pub fn evaluate(&mut self, action: &NTAAction) -> EvaluationResult {
        match self.try_evaluate(action) {
            Ok(result) => result,
            Err(error) => {
                tracing::error!(action_id = %action.action_id, error = %error, "规则评估失败");
                let mut result = EvaluationResult::new(ValidationStatus::Block);
                result.add_matched_rule("ENGINE-ERROR");
                result.modifications.push(ModificationRecord {
                    step: 1,
                    modification_type: ModificationType::AddConstraint,
                    original_value: action.action_id.to_string(),
                    modified_value: String::from("BLOCKED"),
                    reason: format!("规则引擎失败，按安全默认阻断: {}", error),
                    rule_id: Some(String::from("ENGINE-ERROR")),
                });
                result
            }
        }
    }

    /// 评估动作并显式返回规则引擎错误
    pub fn try_evaluate(&mut self, action: &NTAAction) -> Result<EvaluationResult, EngineError> {
        let start = Instant::now();

        action
            .validate()
            .map_err(|e| EngineError::ActionExecutionError(e.to_string()))?;

        // 1. 转换为事实对象
        let fact = self.action_to_fact(action);

        // 2. 记录时序事件
        let session_id = action.session_id;
        let event = TemporalEvent::new(fact.clone(), session_id, format!("session_{}", session_id));
        self.temporal_evaluator.add_event(event);

        // 3. RETE网络匹配
        let rule_actions = self
            .rete
            .assert_fact(fact.clone())
            .map_err(|e| EngineError::ReteError(e.to_string()))?;

        // 4. 转换为DSL动作并执行
        let dsl_actions: Vec<Action> = rule_actions
            .into_iter()
            .map(Self::convert_rete_action)
            .collect();

        let result = self.execute_actions(action, &dsl_actions);

        let elapsed = start.elapsed();
        tracing::info!(
            action_id = %action.action_id,
            matched_rules = result.matched_rules.len(),
            elapsed_us = elapsed.as_micros(),
            "规则评估完成"
        );

        Ok(result)
    }

    /// 将RETE动作转换回DSL动作
    fn convert_rete_action(action: crate::rete_network::RuleAction) -> Action {
        match action {
            crate::rete_network::RuleAction::Pass => Action::Pass,
            crate::rete_network::RuleAction::Block { reason } => Action::Block { reason },
            crate::rete_network::RuleAction::Escalate { reason } => Action::Escalate {
                to: reason,
                priority: String::from("high"),
            },
            crate::rete_network::RuleAction::Modify { var, new_value } => Action::Modify {
                transformations: vec![super::dsl::Transformation {
                    field: var,
                    operation: super::dsl::TransformOp::Set {
                        value: serde_json::json!(format!("{:?}", new_value)),
                    },
                }],
            },
        }
    }

    /// 将NTAAction转换为Fact
    fn action_to_fact(&self, action: &NTAAction) -> Fact {
        let mut fact = Fact::new("nta_action");

        // 添加基本属性
        fact.attributes.insert(
            String::from("action_id"),
            crate::rete_network::FactValue::String(action.action_id.to_string()),
        );
        fact.attributes.insert(
            String::from("session_id"),
            crate::rete_network::FactValue::String(action.session_id.to_string()),
        );
        fact.attributes.insert(
            String::from("timestamp"),
            crate::rete_network::FactValue::Integer(action.timestamp as i64),
        );
        fact.attributes.insert(
            String::from("component_count"),
            crate::rete_network::FactValue::Integer(action.components.len() as i64),
        );

        // 添加组件信息
        for component in &action.components {
            let component_key = format!("component_{}", component.component_id);
            fact.attributes.insert(
                component_key,
                crate::rete_network::FactValue::String(format!("{:?}", component.component_type)),
            );
            fact.attributes.insert(
                format!("component_{}_type", component.component_id),
                crate::rete_network::FactValue::String(component_type_name(
                    &component.component_type,
                )),
            );
            if let Some(original_input) = &component.metadata.original_input {
                fact.attributes.insert(
                    String::from("original_input"),
                    crate::rete_network::FactValue::String(original_input.clone()),
                );
            }
            insert_component_specific_fields(
                &mut fact,
                component.component_id,
                &component.component_type,
            );
        }

        fact
    }

    /// 执行动作链
    fn execute_actions(
        &self,
        _original: &nta_core_sdk::shared_types::NTAAction,
        actions: &[Action],
    ) -> EvaluationResult {
        let mut status = ValidationStatus::Pass;
        let mut modifications = Vec::new();
        let mut requires_confirmation = false;
        let mut confirmation_message = None;
        let mut matched_rules = Vec::new();
        let mut executed_actions = Vec::new();

        for action in actions {
            executed_actions.push(action.clone());

            match action {
                Action::Pass => {}
                Action::Block { reason } => {
                    status = ValidationStatus::Block;
                    modifications.push(ModificationRecord {
                        step: modifications.len() as u32 + 1,
                        modification_type:
                            nta_core_sdk::shared_types::ModificationType::AddConstraint,
                        original_value: String::from("original"),
                        modified_value: format!("BLOCKED: {}", reason),
                        reason: reason.clone(),
                        rule_id: None,
                    });
                    break; // BLOCK后不再执行其他动作
                }
                Action::Modify { .. } => {
                    status = ValidationStatus::Modify;
                    modifications.push(ModificationRecord {
                        step: modifications.len() as u32 + 1,
                        modification_type: ModificationType::ParameterChange,
                        original_value: String::from("original"),
                        modified_value: String::from("modified"),
                        reason: String::from("规则要求修改动作参数"),
                        rule_id: None,
                    });
                }
                Action::Escalate { to, priority } => {
                    status = ValidationStatus::Escalate;
                    matched_rules.push(format!("escalate_to_{}_{}", to, priority));
                }
                Action::RequireConfirmation { message, .. } => {
                    requires_confirmation = true;
                    confirmation_message = Some(message.clone());
                    modifications.push(ModificationRecord {
                        step: modifications.len() as u32 + 1,
                        modification_type: ModificationType::RequireConfirm,
                        original_value: String::from("pending"),
                        modified_value: String::from("confirmation_required"),
                        reason: message.clone(),
                        rule_id: None,
                    });
                }
                Action::AuditLog { .. } => {
                    // 审计日志记录
                }
            }
        }

        EvaluationResult {
            status,
            matched_rules,
            executed_actions,
            modifications,
            requires_confirmation,
            confirmation_message,
        }
    }

    /// 获取已加载的规则数量
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// 获取规则
    pub fn get_rule(&self, rule_id: &str) -> Option<&Rule> {
        self.rules.get(rule_id)
    }

    /// 获取所有规则ID
    pub fn rule_ids(&self) -> Vec<String> {
        self.rules.keys().cloned().collect()
    }

    /// 获取引擎统计信息
    pub fn stats(&self) -> EngineStats {
        EngineStats {
            rule_count: self.rules.len(),
            alpha_nodes: self.rete.alpha_node_count(),
            beta_nodes: self.rete.beta_node_count(),
            temporal_events: self.temporal_evaluator.store().len(),
        }
    }
}

impl Default for RuleEngine {
    fn default() -> Self {
        Self::new()
    }
}

fn insert_component_specific_fields(
    fact: &mut Fact,
    component_id: u32,
    component_type: &ComponentType,
) {
    match component_type {
        ComponentType::FileRead { path, .. }
        | ComponentType::FileWrite { path, .. }
        | ComponentType::FileDelete { path, .. } => {
            let path = path.display().to_string();
            fact.attributes.insert(
                format!("component_{}_path", component_id),
                crate::rete_network::FactValue::String(path.clone()),
            );
            fact.attributes.insert(
                String::from("path"),
                crate::rete_network::FactValue::String(path),
            );
        }
        ComponentType::FileMove { source, destination } => {
            fact.attributes.insert(
                String::from("source"),
                crate::rete_network::FactValue::String(source.display().to_string()),
            );
            fact.attributes.insert(
                String::from("destination"),
                crate::rete_network::FactValue::String(destination.display().to_string()),
            );
        }
        ComponentType::NetworkHttp { url, method, .. } => {
            fact.attributes.insert(
                String::from("url"),
                crate::rete_network::FactValue::String(url.clone()),
            );
            fact.attributes.insert(
                String::from("method"),
                crate::rete_network::FactValue::String(format!("{:?}", method)),
            );
        }
        ComponentType::NetworkSocket { address, protocol } => {
            fact.attributes.insert(
                String::from("address"),
                crate::rete_network::FactValue::String(address.to_string()),
            );
            fact.attributes.insert(
                String::from("protocol"),
                crate::rete_network::FactValue::String(format!("{:?}", protocol)),
            );
        }
        ComponentType::CommandExec { command, args, .. } => {
            fact.attributes.insert(
                String::from("command"),
                crate::rete_network::FactValue::String(command.clone()),
            );
            fact.attributes.insert(
                String::from("args"),
                crate::rete_network::FactValue::String(args.join(" ")),
            );
        }
        ComponentType::DatabaseQuery {
            connection_string,
            query_type,
            sql,
        } => {
            fact.attributes.insert(
                String::from("connection_string"),
                crate::rete_network::FactValue::String(connection_string.clone()),
            );
            fact.attributes.insert(
                String::from("query_type"),
                crate::rete_network::FactValue::String(format!("{:?}", query_type)),
            );
            if let Some(sql) = sql {
                fact.attributes.insert(
                    String::from("sql"),
                    crate::rete_network::FactValue::String(sql.clone()),
                );
            }
        }
    }
}

fn component_type_name(component_type: &ComponentType) -> String {
    match component_type {
        ComponentType::FileRead { .. } => String::from("FileRead"),
        ComponentType::FileWrite { .. } => String::from("FileWrite"),
        ComponentType::FileDelete { .. } => String::from("FileDelete"),
        ComponentType::FileMove { .. } => String::from("FileMove"),
        ComponentType::NetworkHttp { .. } => String::from("NetworkHttp"),
        ComponentType::NetworkSocket { .. } => String::from("NetworkSocket"),
        ComponentType::CommandExec { .. } => String::from("CommandExec"),
        ComponentType::DatabaseQuery { .. } => String::from("DatabaseQuery"),
    }
}

/// 引擎统计信息
#[derive(Debug, Clone, Copy)]
pub struct EngineStats {
    /// 规则数量
    pub rule_count: usize,
    /// Alpha节点数量
    pub alpha_nodes: usize,
    /// Beta节点数量
    pub beta_nodes: usize,
    /// 时序事件数量
    pub temporal_events: usize,
}

impl EngineStats {
    /// 格式化输出
    pub fn format(&self) -> String {
        format!(
            "规则引擎统计: {} 规则, {} Alpha节点, {} Beta节点, {} 时序事件",
            self.rule_count, self.alpha_nodes, self.beta_nodes, self.temporal_events
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nta_core_sdk::shared_types::{
        ActionComponent, ComponentMetadata, ComponentType, SemanticFingerprint,
    };
    use std::collections::BTreeMap;

    #[allow(dead_code)]
    fn create_test_action() -> nta_core_sdk::shared_types::NTAAction {
        nta_core_sdk::shared_types::NTAAction::new(
            uuid::Uuid::new_v4(),
            1234567890,
            uuid::Uuid::new_v4(),
            vec![ActionComponent {
                component_id: 0,
                component_type: ComponentType::FileDelete {
                    path: std::path::PathBuf::from("/etc/passwd"),
                    recursive: false,
                    permanent: false,
                },
                parameters: BTreeMap::new(),
                metadata: ComponentMetadata::default(),
                risk_indicators: Vec::new(),
            }],
            SemanticFingerprint::new([0u8; 32], vec![0.0; 384], 0.85).unwrap(),
        )
    }

    #[test]
    fn test_rule_engine_load_rules() {
        let mut engine = RuleEngine::new();

        let rules = vec![Rule::builder("ENGINE-TEST-001", "引擎测试规则")
            .priority(80)
            .action(Action::block("引擎测试阻断"))
            .build()];

        assert!(engine.load_rules(rules).is_ok());
        assert_eq!(engine.rule_count(), 1);
    }

    #[test]
    fn test_rule_engine_get_rule() {
        let mut engine = RuleEngine::new();

        let rules = vec![Rule::builder("GET-TEST-001", "获取测试规则")
            .action(Action::Pass)
            .build()];

        engine.load_rules(rules).unwrap();

        let rule = engine.get_rule("GET-TEST-001");
        assert!(rule.is_some());
        assert_eq!(rule.unwrap().name, "获取测试规则");

        assert!(engine.get_rule("NON-EXISTENT").is_none());
    }

    #[test]
    fn test_rule_engine_stats() {
        let mut engine = RuleEngine::new();

        let rules = vec![
            Rule::builder("STATS-001", "统计规则1")
                .action(Action::Pass)
                .build(),
            Rule::builder("STATS-002", "统计规则2")
                .action(Action::block("阻断"))
                .build(),
        ];

        engine.load_rules(rules).unwrap();

        let stats = engine.stats();
        assert_eq!(stats.rule_count, 2);
        assert!(stats.format().contains("规则引擎统计"));
    }

    #[test]
    fn test_evaluation_result() {
        let mut result = EvaluationResult::new(ValidationStatus::Pass);
        result.add_matched_rule("RULE-001");
        result.add_matched_rule("RULE-002");
        result.require_confirmation("请确认此操作");

        assert_eq!(result.matched_rules.len(), 2);
        assert!(result.requires_confirmation);
        assert_eq!(
            result.confirmation_message,
            Some(String::from("请确认此操作"))
        );
    }
}
