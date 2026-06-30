// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! 冲突消解器实现
//!
//! 负责消解多个规则同时激活时的冲突，提供确定性的规则执行顺序。

use std::collections::BTreeSet;

use super::types::{Activation, ConflictResolutionStrategy, FactId, RuleId};

/// 冲突消解器
///
/// 使用确定性策略确保相同输入产生相同输出
pub struct ConflictResolver {
    strategy: ConflictResolutionStrategy,
    /// 已处理的激活缓存（用于去重）
    cache: BTreeSet<(RuleId, Vec<FactId>)>,
}

impl ConflictResolver {
    /// 创建新的冲突消解器
    pub fn new() -> Self {
        Self::with_strategy(ConflictResolutionStrategy::default())
    }

    /// 创建指定策略的冲突消解器
    pub fn with_strategy(strategy: ConflictResolutionStrategy) -> Self {
        Self {
            strategy,
            cache: BTreeSet::new(),
        }
    }

    /// 设置消解策略
    pub fn set_strategy(&mut self, strategy: ConflictResolutionStrategy) {
        self.strategy = strategy;
    }

    /// 消解冲突，返回执行顺序
    ///
    /// 要求：行为可复现（确定性）
    pub fn resolve(&self, activations: Vec<Activation>) -> Vec<Activation> {
        let mut sorted = activations;

        match self.strategy {
            ConflictResolutionStrategy::Priority => {
                // 仅按优先级排序（高优先级的在前）
                sorted.sort_by(|a, b| {
                    b.priority
                        .cmp(&a.priority)
                        .then_with(|| a.rule_id.0.cmp(&b.rule_id.0)) // 相同优先级按规则ID排序确保确定性
                });
            }
            ConflictResolutionStrategy::BreadthFirst => {
                // 按加载顺序排序（先加载的优先）
                sorted.sort_by(|a, b| {
                    a.load_order
                        .cmp(&b.load_order)
                        .then_with(|| b.priority.cmp(&a.priority)) // 相同加载顺序按优先级
                });
            }
            ConflictResolutionStrategy::PriorityThenBreadth => {
                // 首先按优先级排序，相同优先级按加载顺序
                sorted.sort_by(|a, b| {
                    b.priority
                        .cmp(&a.priority)
                        .then_with(|| a.load_order.cmp(&b.load_order))
                        .then_with(|| a.rule_id.0.cmp(&b.rule_id.0)) // 最后按规则ID确保确定性
                });
            }
        }

        // 去重：相同规则+相同事实组合只保留一个
        let mut seen = BTreeSet::new();
        sorted
            .into_iter()
            .filter(|a| {
                let key = (a.rule_id.clone(), a.fact_ids.clone());
                seen.insert(key)
            })
            .collect()
    }

    /// 添加已处理的激活到缓存（用于增量匹配去重）
    pub fn mark_processed(&mut self, activation: &Activation) {
        self.cache
            .insert((activation.rule_id.clone(), activation.fact_ids.clone()));
    }

    /// 检查激活是否已处理
    pub fn is_processed(&self, activation: &Activation) -> bool {
        self.cache
            .contains(&(activation.rule_id.clone(), activation.fact_ids.clone()))
    }

    /// 清空处理缓存
    pub fn clear_cache(&mut self) {
        self.cache.clear();
    }

    /// 获取缓存大小
    pub fn cache_size(&self) -> usize {
        self.cache.len()
    }

    /// 获取策略
    pub fn strategy(&self) -> ConflictResolutionStrategy {
        self.strategy
    }
}

impl Default for ConflictResolver {
    fn default() -> Self {
        Self::new()
    }
}

/// 批量冲突消解（用于高性能场景）
pub struct BatchConflictResolver {
    resolver: ConflictResolver,
    batch_size: usize,
}

impl BatchConflictResolver {
    /// 默认批处理大小
    pub const DEFAULT_BATCH_SIZE: usize = 100;

    /// 创建新的批处理消解器
    pub fn new() -> Self {
        Self::with_batch_size(Self::DEFAULT_BATCH_SIZE)
    }

    /// 创建指定批处理大小的消解器
    pub fn with_batch_size(batch_size: usize) -> Self {
        Self {
            resolver: ConflictResolver::new(),
            batch_size,
        }
    }

    /// 设置策略
    pub fn set_strategy(&mut self, strategy: ConflictResolutionStrategy) {
        self.resolver.set_strategy(strategy);
    }

    /// 批量消解
    pub fn resolve_batch(&self, batches: Vec<Vec<Activation>>) -> Vec<Vec<Activation>> {
        batches
            .into_iter()
            .map(|batch| self.resolver.resolve(batch))
            .collect()
    }

    /// 获取批处理大小
    pub fn batch_size(&self) -> usize {
        self.batch_size
    }
}

impl Default for BatchConflictResolver {
    fn default() -> Self {
        Self::new()
    }
}

/// 冲突消解结果
#[derive(Debug, Clone)]
pub struct ResolutionResult {
    /// 消解后的激活列表
    pub activations: Vec<Activation>,
    /// 被过滤的重复数量
    pub duplicates_filtered: usize,
    /// 应用的策略
    pub strategy: ConflictResolutionStrategy,
}

impl ResolutionResult {
    /// 创建新结果
    pub fn new(
        activations: Vec<Activation>,
        duplicates_filtered: usize,
        strategy: ConflictResolutionStrategy,
    ) -> Self {
        Self {
            activations,
            duplicates_filtered,
            strategy,
        }
    }

    /// 获取激活数量
    pub fn len(&self) -> usize {
        self.activations.len()
    }

    /// 是否为空
    pub fn is_empty(&self) -> bool {
        self.activations.is_empty()
    }
}

/// 优先级比较器（用于排序）
#[allow(dead_code)]
pub struct PriorityComparator;

impl PriorityComparator {
    /// 比较两个激活的优先级
    #[allow(dead_code)]
    pub fn compare(a: &Activation, b: &Activation) -> std::cmp::Ordering {
        b.priority
            .cmp(&a.priority)
            .then_with(|| a.load_order.cmp(&b.load_order))
            .then_with(|| a.rule_id.0.cmp(&b.rule_id.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn create_activation(rule_id: &str, priority: u8, load_order: usize) -> Activation {
        Activation {
            rule_id: RuleId::new(rule_id),
            priority,
            load_order,
            fact_ids: vec![FactId::from_u64(load_order as u64)],
            bindings: BTreeMap::new(),
        }
    }

    fn create_activation_with_facts(
        rule_id: &str,
        priority: u8,
        load_order: usize,
        fact_ids: Vec<u64>,
    ) -> Activation {
        Activation {
            rule_id: RuleId::new(rule_id),
            priority,
            load_order,
            fact_ids: fact_ids.into_iter().map(FactId::from_u64).collect(),
            bindings: BTreeMap::new(),
        }
    }

    #[test]
    fn test_conflict_resolver_priority() {
        let resolver = ConflictResolver::with_strategy(ConflictResolutionStrategy::Priority);

        let activations = vec![
            create_activation("rule-a", 50, 1),
            create_activation("rule-b", 80, 2),
            create_activation("rule-c", 30, 3),
        ];

        let result = resolver.resolve(activations);

        // 应按优先级排序：80, 50, 30
        assert_eq!(result[0].priority, 80);
        assert_eq!(result[1].priority, 50);
        assert_eq!(result[2].priority, 30);
    }

    #[test]
    fn test_conflict_resolver_breadth_first() {
        let resolver = ConflictResolver::with_strategy(ConflictResolutionStrategy::BreadthFirst);

        let activations = vec![
            create_activation("rule-a", 50, 3),
            create_activation("rule-b", 80, 1),
            create_activation("rule-c", 30, 2),
        ];

        let result = resolver.resolve(activations);

        // 应按加载顺序排序：1, 2, 3
        assert_eq!(result[0].load_order, 1);
        assert_eq!(result[1].load_order, 2);
        assert_eq!(result[2].load_order, 3);
    }

    #[test]
    fn test_conflict_resolver_priority_then_breadth() {
        let resolver =
            ConflictResolver::with_strategy(ConflictResolutionStrategy::PriorityThenBreadth);

        let activations = vec![
            create_activation("rule-a", 80, 2),
            create_activation("rule-b", 80, 1), // 相同优先级，更早加载
            create_activation("rule-c", 50, 3),
        ];

        let result = resolver.resolve(activations);

        // 首先按优先级，然后按加载顺序
        assert_eq!(result[0].load_order, 1); // 优先级80，加载顺序1
        assert_eq!(result[1].load_order, 2); // 优先级80，加载顺序2
        assert_eq!(result[2].load_order, 3); // 优先级50
    }

    #[test]
    fn test_conflict_resolver_deduplication() {
        let resolver = ConflictResolver::new();

        // 创建重复激活（相同规则+相同事实）
        let activations = vec![
            create_activation_with_facts("rule-a", 50, 1, vec![1, 2]),
            create_activation_with_facts("rule-a", 50, 2, vec![1, 2]), // 重复
            create_activation_with_facts("rule-b", 60, 3, vec![1, 2]),
        ];

        let result = resolver.resolve(activations);

        // 应该去重，只剩2个
        assert_eq!(result.len(), 2);
    }

    #[test]
    fn test_conflict_resolver_determinism() {
        let resolver =
            ConflictResolver::with_strategy(ConflictResolutionStrategy::PriorityThenBreadth);

        let activations = vec![
            create_activation("rule-a", 50, 1),
            create_activation("rule-b", 80, 2),
            create_activation("rule-c", 50, 3),
            create_activation("rule-d", 80, 2), // 与rule-b相同优先级和加载顺序
        ];

        // 多次执行应产生相同结果
        let result1 = resolver.resolve(activations.clone());
        let result2 = resolver.resolve(activations);

        assert_eq!(result1.len(), result2.len());
        for (a, b) in result1.iter().zip(result2.iter()) {
            assert_eq!(a.rule_id.0, b.rule_id.0);
            assert_eq!(a.priority, b.priority);
        }
    }

    #[test]
    fn test_conflict_resolver_cache() {
        let mut resolver = ConflictResolver::new();

        let activation = create_activation("rule-a", 50, 1);

        assert!(!resolver.is_processed(&activation));

        resolver.mark_processed(&activation);

        assert!(resolver.is_processed(&activation));
        assert_eq!(resolver.cache_size(), 1);

        resolver.clear_cache();
        assert_eq!(resolver.cache_size(), 0);
    }

    #[test]
    fn test_priority_comparator() {
        let a = create_activation("rule-a", 80, 2);
        let b = create_activation("rule-b", 80, 1);
        let c = create_activation("rule-c", 50, 3);

        // a.priority == b.priority, a.load_order > b.load_order
        assert_eq!(
            PriorityComparator::compare(&a, &b),
            std::cmp::Ordering::Greater
        );

        // a.priority > c.priority
        assert_eq!(
            PriorityComparator::compare(&a, &c),
            std::cmp::Ordering::Less
        );

        // c.priority < a.priority
        assert_eq!(
            PriorityComparator::compare(&c, &a),
            std::cmp::Ordering::Greater
        );
    }

    #[test]
    fn test_batch_resolver() {
        let resolver = BatchConflictResolver::with_batch_size(10);

        let batch1 = vec![
            create_activation("rule-a", 50, 1),
            create_activation("rule-b", 80, 2),
        ];
        let batch2 = vec![create_activation("rule-c", 30, 3)];

        let results = resolver.resolve_batch(vec![batch1, batch2]);
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].len(), 2);
        assert_eq!(results[1].len(), 1);
    }

    #[test]
    fn test_resolution_result() {
        let activations = vec![create_activation("rule-a", 50, 1)];
        let result = ResolutionResult::new(activations, 2, ConflictResolutionStrategy::Priority);

        assert_eq!(result.len(), 1);
        assert_eq!(result.duplicates_filtered, 2);
        assert!(!result.is_empty());
    }
}
