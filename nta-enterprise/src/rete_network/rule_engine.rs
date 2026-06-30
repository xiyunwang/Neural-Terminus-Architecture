// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! RETE规则引擎整合
//!
//! 整合Alpha网络、Beta网络、Working Memory和冲突消解器，提供完整的规则匹配功能。

use std::sync::atomic::AtomicUsize;
use std::time::Instant;

use super::alpha_network::{AlphaNetwork, AlphaNetworkBuilder};
use super::beta_network::{BetaNetwork, BetaNetworkBuilder};
use super::conflict_resolver::ConflictResolver;
use super::types::{
    Activation, AlphaCondition, ConflictResolutionStrategy, Fact, FactId, FactValue, JoinCondition,
    NodeId, Rule, RuleAction, RuleId,
};
use super::working_memory::WorkingMemory;
use super::NetworkError;

/// RETE规则引擎
///
/// 提供高性能的规则匹配功能，目标延迟：<5ms P99（1000规则场景）
pub struct RETEEngine {
    /// Alpha网络（根节点）
    alpha_network: AlphaNetwork,
    /// Beta网络
    beta_network: BetaNetwork,
    /// 工作内存
    working_memory: WorkingMemory,
    /// 冲突消解器
    conflict_resolver: ConflictResolver,
    /// 规则加载顺序计数器
    #[allow(dead_code)]
    load_order_counter: AtomicUsize,
    /// 规则ID到加载顺序的映射
    rule_load_orders: std::collections::BTreeMap<RuleId, usize>,
    /// 规则ID到优先级的映射
    rule_priorities: std::collections::BTreeMap<RuleId, u8>,
    /// 规则ID到动作的映射
    rule_actions: std::collections::BTreeMap<RuleId, Vec<RuleAction>>,
    /// Production节点（Alpha结束节点到Beta节点的映射）
    production_nodes: Vec<(NodeId, RuleId)>,
}

impl RETEEngine {
    /// 创建空的RETE引擎
    pub fn new() -> Self {
        let builder = AlphaNetworkBuilder::new();
        Self {
            alpha_network: builder.build(),
            beta_network: BetaNetworkBuilder::new().build(),
            working_memory: WorkingMemory::new(),
            conflict_resolver: ConflictResolver::with_strategy(
                ConflictResolutionStrategy::PriorityThenBreadth,
            ),
            load_order_counter: AtomicUsize::new(0),
            rule_load_orders: std::collections::BTreeMap::new(),
            rule_priorities: std::collections::BTreeMap::new(),
            rule_actions: std::collections::BTreeMap::new(),
            production_nodes: Vec::new(),
        }
    }

    /// 从规则集构建RETE网络
    ///
    /// 要求：零运行时编译开销（所有规则启动时编译完成）
    pub fn build_network(rules: &[Rule]) -> Result<Self, NetworkError> {
        let start = Instant::now();

        let mut alpha_builder = AlphaNetworkBuilder::new();
        let beta_builder = BetaNetworkBuilder::new();
        let mut rule_load_orders = std::collections::BTreeMap::new();
        let mut rule_priorities = std::collections::BTreeMap::new();
        let mut rule_actions = std::collections::BTreeMap::new();
        let mut production_nodes = Vec::new();

        for (idx, rule) in rules.iter().enumerate() {
            let load_order = idx;
            rule_load_orders.insert(rule.id.clone(), load_order);
            rule_priorities.insert(rule.id.clone(), rule.priority);
            rule_actions.insert(rule.id.clone(), rule.actions.clone());

            // 构建Alpha网络
            let alpha_end_nodes = alpha_builder.add_rule(&rule.alpha_conditions)?;

            // 为每个Alpha结束节点创建对应的Beta节点
            for end_node in alpha_end_nodes {
                // 这里简化处理，实际应构建完整的Beta网络
                // 目前只是将Alpha结束节点与规则关联
                let node_id = {
                    let guard = end_node.read();
                    guard.id
                };
                production_nodes.push((node_id, rule.id.clone()));
            }
        }

        // 计算节点复用率
        let reuse_rate = alpha_builder.reuse_rate();
        tracing::info!(
            total_conditions = alpha_builder.total_conditions(),
            shared_nodes = alpha_builder.node_count(),
            reuse_rate = reuse_rate,
            "Alpha网络构建完成"
        );

        // 复用率目标 > 60%
        if reuse_rate < 0.6 && alpha_builder.total_conditions() > 10 {
            tracing::warn!("Alpha节点复用率不足60%: {}", reuse_rate);
        }

        let elapsed = start.elapsed();
        tracing::info!(elapsed_ms = elapsed.as_millis(), "RETE网络构建完成");

        Ok(Self {
            alpha_network: alpha_builder.build(),
            beta_network: beta_builder.build(),
            working_memory: WorkingMemory::new(),
            conflict_resolver: ConflictResolver::with_strategy(
                ConflictResolutionStrategy::PriorityThenBreadth,
            ),
            load_order_counter: AtomicUsize::new(rules.len()),
            rule_load_orders,
            rule_priorities,
            rule_actions,
            production_nodes,
        })
    }

    /// 断言事实（插入并传播）
    ///
    /// 目标延迟：<5ms P99（1000规则场景）
    pub fn assert_fact(&self, fact: Fact) -> Result<Vec<RuleAction>, NetworkError> {
        let start = Instant::now();

        // 验证事实
        fact.validate()?;

        // 插入工作内存
        let fact_id = self.working_memory.insert(fact.clone())?;

        // Alpha网络传播
        let activated_alphas = self.alpha_network.insert_fact(&fact);

        // 收集Production节点激活
        let mut activations = Vec::new();
        for (node_id, rule_id) in &self.production_nodes {
            if activated_alphas.contains(node_id) {
                if let (Some(&load_order), Some(&priority)) = (
                    self.rule_load_orders.get(rule_id),
                    self.rule_priorities.get(rule_id),
                ) {
                    let activation = Activation {
                        rule_id: rule_id.clone(),
                        priority,
                        load_order,
                        fact_ids: vec![fact_id],
                        bindings: std::collections::BTreeMap::new(),
                    };
                    activations.push(activation);
                }
            }
        }

        // 冲突消解
        let resolved = self.conflict_resolver.resolve(activations);

        // 生成动作
        let actions: Vec<RuleAction> = resolved
            .iter()
            .flat_map(|a| {
                self.rule_actions
                    .get(&a.rule_id)
                    .cloned()
                    .unwrap_or_default()
            })
            .collect();

        let elapsed = start.elapsed();
        tracing::info!(
            fact_id = ?fact_id,
            activated_rules = resolved.len(),
            elapsed_us = elapsed.as_micros(),
            "RETE匹配完成"
        );

        Ok(actions)
    }

    /// 批量断言事实
    pub fn assert_facts(&self, facts: Vec<Fact>) -> Result<Vec<Vec<RuleAction>>, NetworkError> {
        facts.into_iter().map(|f| self.assert_fact(f)).collect()
    }

    /// 撤回事实
    pub fn retract_fact(&self, fact_id: FactId) -> Result<(), NetworkError> {
        // 从Alpha网络移除
        self.alpha_network.remove_fact(fact_id);

        // 从工作内存移除
        self.working_memory.remove(fact_id);

        Ok(())
    }

    /// 获取工作内存引用
    pub fn working_memory(&self) -> &WorkingMemory {
        &self.working_memory
    }

    /// 获取冲突消解器引用
    pub fn conflict_resolver(&self) -> &ConflictResolver {
        &self.conflict_resolver
    }

    /// 获取Alpha网络节点数量
    pub fn alpha_node_count(&self) -> usize {
        self.alpha_network.node_count()
    }

    /// 获取Beta网络节点数量
    pub fn beta_node_count(&self) -> usize {
        self.beta_network.node_count()
    }

    /// 获取规则数量
    pub fn rule_count(&self) -> usize {
        self.rule_load_orders.len()
    }

    /// 获取引擎统计信息
    pub fn stats(&self) -> EngineStats {
        EngineStats {
            alpha_nodes: self.alpha_node_count(),
            beta_nodes: self.beta_node_count(),
            rules: self.rule_count(),
            facts: self.working_memory.len(),
        }
    }
}

impl Default for RETEEngine {
    fn default() -> Self {
        Self::new()
    }
}

/// 引擎统计信息
#[derive(Debug, Clone, Copy)]
pub struct EngineStats {
    /// Alpha节点数量
    pub alpha_nodes: usize,
    /// Beta节点数量
    pub beta_nodes: usize,
    /// 规则数量
    pub rules: usize,
    /// 当前事实数量
    pub facts: usize,
}

impl EngineStats {
    /// 格式化输出
    pub fn format(&self) -> String {
        format!(
            "RETE引擎统计: {} Alpha节点, {} Beta节点, {} 规则, {} 事实",
            self.alpha_nodes, self.beta_nodes, self.rules, self.facts
        )
    }
}

/// 规则构建器
pub struct RuleBuilder {
    id: RuleId,
    name: String,
    priority: u8,
    alpha_conditions: Vec<AlphaCondition>,
    beta_conditions: Vec<JoinCondition>,
    actions: Vec<RuleAction>,
}

impl RuleBuilder {
    /// 创建新的规则构建器
    pub fn new(id: impl Into<RuleId>, name: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            priority: 50,
            alpha_conditions: Vec::new(),
            beta_conditions: Vec::new(),
            actions: Vec::new(),
        }
    }

    /// 设置优先级
    pub fn priority(mut self, priority: u8) -> Self {
        self.priority = priority.min(100);
        self
    }

    /// 添加类型条件
    pub fn when_type_equals(mut self, fact_type: impl Into<String>) -> Self {
        self.alpha_conditions
            .push(AlphaCondition::TypeEquals(fact_type.into()));
        self
    }

    /// 添加字段等于条件
    pub fn when_field_equals(
        mut self,
        field: impl Into<String>,
        value: impl Into<FactValue>,
    ) -> Self {
        self.alpha_conditions.push(AlphaCondition::FieldEquals {
            field: field.into(),
            value: value.into(),
        });
        self
    }

    /// 添加字段包含条件
    pub fn when_field_contains(
        mut self,
        field: impl Into<String>,
        substring: impl Into<String>,
    ) -> Self {
        self.alpha_conditions.push(AlphaCondition::FieldContains {
            field: field.into(),
            substring: substring.into(),
        });
        self
    }

    /// 添加动作
    pub fn then(mut self, action: RuleAction) -> Self {
        self.actions.push(action);
        self
    }

    /// 构建规则
    pub fn build(self) -> Rule {
        Rule {
            id: self.id,
            name: self.name,
            priority: self.priority,
            alpha_conditions: self.alpha_conditions,
            beta_conditions: self.beta_conditions,
            actions: self.actions,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_file_delete_rule() -> Rule {
        RuleBuilder::new("rule-001", "删除敏感文件检测")
            .priority(80)
            .when_type_equals("file_delete")
            .when_field_contains("path", "/etc")
            .then(RuleAction::Block {
                reason: "禁止删除系统文件".to_string(),
            })
            .build()
    }

    fn create_file_read_rule() -> Rule {
        RuleBuilder::new("rule-002", "读取敏感文件检测")
            .priority(60)
            .when_type_equals("file_read")
            .when_field_contains("path", "/etc/passwd")
            .then(RuleAction::Escalate {
                reason: "敏感文件访问".to_string(),
            })
            .build()
    }

    #[test]
    fn test_rete_engine_build_network() {
        let rules = vec![create_file_delete_rule(), create_file_read_rule()];
        let engine = RETEEngine::build_network(&rules);
        assert!(engine.is_ok());

        let engine = engine.unwrap();
        assert_eq!(engine.rule_count(), 2);
    }

    #[test]
    fn test_rete_engine_assert_fact() {
        let rules = vec![create_file_delete_rule()];
        let engine = RETEEngine::build_network(&rules).unwrap();

        let fact = Fact::new("file_delete").with_attribute("path", "/etc/passwd");
        let actions = engine.assert_fact(fact).unwrap();

        // 应该触发阻断规则
        assert!(!actions.is_empty());
        assert!(matches!(
            actions[0],
            RuleAction::Block { ref reason } if reason == "禁止删除系统文件"
        ));
    }

    #[test]
    fn test_rete_engine_no_match() {
        let rules = vec![create_file_delete_rule()];
        let engine = RETEEngine::build_network(&rules).unwrap();

        // 不匹配的事实类型
        let fact = Fact::new("file_read").with_attribute("path", "/etc/passwd");
        let actions = engine.assert_fact(fact).unwrap();

        // 不应该触发规则
        assert!(actions.is_empty());
    }

    #[test]
    fn test_rete_engine_multiple_rules() {
        let rules = vec![create_file_delete_rule(), create_file_read_rule()];
        let engine = RETEEngine::build_network(&rules).unwrap();

        // 匹配两个规则的事实
        let fact = Fact::new("file_delete").with_attribute("path", "/etc/shadow");
        let actions = engine.assert_fact(fact).unwrap();

        // 应该只触发删除规则
        assert_eq!(actions.len(), 1);
    }

    #[test]
    fn test_rete_engine_retract_fact() {
        let rules = vec![create_file_delete_rule()];
        let engine = RETEEngine::build_network(&rules).unwrap();

        let fact = Fact::new("file_delete").with_attribute("path", "/etc/passwd");
        let fact_id = fact.id;

        engine.assert_fact(fact).unwrap();
        assert_eq!(engine.working_memory.len(), 1);

        engine.retract_fact(fact_id).unwrap();
        assert_eq!(engine.working_memory.len(), 0);
    }

    #[test]
    fn test_rete_engine_stats() {
        let rules = vec![create_file_delete_rule(), create_file_read_rule()];
        let engine = RETEEngine::build_network(&rules).unwrap();

        let stats = engine.stats();
        assert_eq!(stats.rules, 2);
        assert!(stats.alpha_nodes > 0);
    }

    #[test]
    fn test_rule_builder() {
        let rule = RuleBuilder::new("test-rule", "测试规则")
            .priority(90)
            .when_type_equals("test")
            .when_field_equals("status", "active")
            .then(RuleAction::Pass)
            .build();

        assert_eq!(rule.id.0, "test-rule");
        assert_eq!(rule.priority, 90);
        assert_eq!(rule.alpha_conditions.len(), 2);
        assert_eq!(rule.actions.len(), 1);
    }

    #[test]
    fn test_rete_engine_default() {
        let engine: RETEEngine = Default::default();
        assert_eq!(engine.rule_count(), 0);
        assert_eq!(engine.working_memory.len(), 0);
    }
}
