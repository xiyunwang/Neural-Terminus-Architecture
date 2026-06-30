// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! Alpha网络实现
//!
//! Alpha网络负责单条件过滤，使用树形结构实现节点共享。
//! 目标：节点复用率 > 60%

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use parking_lot::RwLock;
use regex::Regex;

use super::types::{AlphaCondition, Fact, FactId, NodeId};
use super::NetworkError;

/// Alpha节点 - 单条件过滤
pub struct AlphaNode {
    /// 节点ID
    pub id: NodeId,
    /// 父节点
    parent: Option<AlphaNodeRef>,
    /// 子节点列表
    children: Vec<AlphaNodeRef>,
    /// 条件测试
    condition: AlphaCondition,
    /// 满足条件的事实集合（BTreeSet确保确定性）
    memory: BTreeSet<FactId>,
    /// 编译后的正则（缓存）
    regex_cache: Option<Regex>,
}

impl AlphaNode {
    /// 创建根节点（无条件通过）
    pub fn root() -> Self {
        Self {
            id: NodeId::new(),
            parent: None,
            children: Vec::new(),
            condition: AlphaCondition::TypeEquals("__root__".to_string()),
            memory: BTreeSet::new(),
            regex_cache: None,
        }
    }

    /// 创建新的Alpha节点
    pub fn new(condition: AlphaCondition) -> Result<Self, NetworkError> {
        let regex_cache = if let AlphaCondition::FieldMatches { pattern, .. } = &condition {
            Some(
                Regex::new(pattern)
                    .map_err(|e| NetworkError::RegexCompilationFailed(e.to_string()))?,
            )
        } else {
            None
        };

        Ok(Self {
            id: NodeId::new(),
            parent: None,
            children: Vec::new(),
            condition,
            memory: BTreeSet::new(),
            regex_cache,
        })
    }

    /// 设置父节点
    pub fn set_parent(&mut self, parent: AlphaNodeRef) {
        self.parent = Some(parent);
    }

    /// 添加子节点
    pub fn add_child(&mut self, child: AlphaNodeRef) {
        self.children.push(child);
    }

    /// 条件测试
    pub fn test_condition(&self, fact: &Fact) -> bool {
        // 根节点（TypeEquals("__root__")）无条件通过
        if let AlphaCondition::TypeEquals(t) = &self.condition {
            if t == "__root__" {
                return true;
            }
        }

        match &self.condition {
            AlphaCondition::TypeEquals(t) => &fact.fact_type == t,
            AlphaCondition::FieldEquals { field, value } => {
                fact.attributes.get(field) == Some(value)
            }
            AlphaCondition::FieldContains { field, substring } => fact
                .attributes
                .get(field)
                .and_then(|v| v.as_str())
                .map(|s| s.contains(substring))
                .unwrap_or(false),
            AlphaCondition::FieldInRange { field, min, max } => fact
                .attributes
                .get(field)
                .and_then(|v| v.as_i64())
                .map(|v| v >= *min && v <= *max)
                .unwrap_or(false),
            AlphaCondition::FieldMatches { field, .. } => {
                if let Some(ref regex) = self.regex_cache {
                    fact.attributes
                        .get(field)
                        .and_then(|v| v.as_str())
                        .map(|s| regex.is_match(s))
                        .unwrap_or(false)
                } else {
                    false
                }
            }
            AlphaCondition::FieldExists { field } => fact.attributes.contains_key(field),
        }
    }

    /// 插入事实到Alpha网络
    ///
    /// 复杂度：O(d)，d为树深度（通常<10）
    pub fn insert_fact(&mut self, fact: &Fact) -> Vec<NodeId> {
        let mut activated = Vec::new();

        // 测试当前节点条件
        if self.test_condition(fact) {
            // 加入当前节点内存
            self.memory.insert(fact.id);
            activated.push(self.id);

            // 传播到子节点
            for child in &self.children {
                let mut child_guard = child.write();
                activated.extend(child_guard.insert_fact(fact));
            }
        }

        activated
    }

    /// 从内存中移除事实
    pub fn remove_fact(&mut self, fact_id: FactId) -> bool {
        let removed = self.memory.remove(&fact_id);
        if removed {
            // 递归移除子节点中的事实
            for child in &self.children {
                let mut child_guard = child.write();
                child_guard.remove_fact(fact_id);
            }
        }
        removed
    }

    /// 获取内存中的事实数量
    pub fn memory_size(&self) -> usize {
        self.memory.len()
    }

    /// 获取内存中的事实ID列表
    pub fn get_memory(&self) -> &BTreeSet<FactId> {
        &self.memory
    }

    /// 获取子节点列表
    pub fn children(&self) -> &[AlphaNodeRef] {
        &self.children
    }

    /// 获取条件
    pub fn condition(&self) -> &AlphaCondition {
        &self.condition
    }
}

/// Alpha节点引用（共享所有权）
pub type AlphaNodeRef = Arc<RwLock<AlphaNode>>;

/// Alpha网络构建器
pub struct AlphaNetworkBuilder {
    /// 条件规范化 -> 节点 映射（用于节点共享）
    nodes: BTreeMap<String, AlphaNodeRef>,
    /// 根节点（无条件通过）
    root: AlphaNodeRef,
    /// 创建的节点数量（用于统计复用率）
    total_conditions: usize,
}

impl AlphaNetworkBuilder {
    /// 创建新的Alpha网络构建器
    pub fn new() -> Self {
        let root = Arc::new(RwLock::new(AlphaNode::root()));

        Self {
            nodes: BTreeMap::new(),
            root,
            total_conditions: 0,
        }
    }

    /// 添加规则到Alpha网络
    ///
    /// 自动实现节点共享：相同条件的规则共享Alpha节点
    pub fn add_rule(
        &mut self,
        conditions: &[AlphaCondition],
    ) -> Result<Vec<AlphaNodeRef>, NetworkError> {
        self.total_conditions += conditions.len();
        let mut current = self.root.clone();
        let mut end_nodes = Vec::new();

        for condition in conditions {
            // 条件规范化（用于共享检测）
            let normalized = condition.normalize();

            // 检查是否已存在相同条件的节点
            if let Some(existing) = self.nodes.get(&normalized) {
                current = existing.clone();
            } else {
                // 创建新节点
                let new_node = Arc::new(RwLock::new(AlphaNode::new(condition.clone())?));

                // 添加到父节点的子节点列表
                {
                    let mut current_guard = current.write();
                    new_node.write().set_parent(current.clone());
                    current_guard.add_child(new_node.clone());
                }

                // 记录到节点映射
                self.nodes.insert(normalized, new_node.clone());
                current = new_node;
            }

            end_nodes.push(current.clone());
        }

        Ok(end_nodes)
    }

    /// 构建Alpha网络
    pub fn build(self) -> AlphaNetwork {
        AlphaNetwork {
            root: self.root,
            node_count: self.nodes.len(),
        }
    }

    /// 获取节点复用率
    pub fn reuse_rate(&self) -> f64 {
        if self.total_conditions == 0 {
            return 1.0;
        }
        self.nodes.len() as f64 / self.total_conditions as f64
    }

    /// 获取创建的节点数量
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// 获取处理的条件数量
    pub fn total_conditions(&self) -> usize {
        self.total_conditions
    }
}

impl Default for AlphaNetworkBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// Alpha网络（运行时结构）
pub struct AlphaNetwork {
    root: AlphaNodeRef,
    node_count: usize,
}

impl AlphaNetwork {
    /// 插入事实到Alpha网络
    pub fn insert_fact(&self, fact: &Fact) -> Vec<NodeId> {
        let mut root = self.root.write();
        root.insert_fact(fact)
    }

    /// 从Alpha网络移除事实
    pub fn remove_fact(&self, fact_id: FactId) {
        let mut root = self.root.write();
        root.remove_fact(fact_id);
    }

    /// 获取根节点
    pub fn root(&self) -> AlphaNodeRef {
        self.root.clone()
    }

    /// 获取节点数量
    pub fn node_count(&self) -> usize {
        self.node_count
    }
}

/// Alpha内存视图（用于Beta网络连接）
#[allow(dead_code)]
pub struct AlphaMemoryView {
    /// 节点ID
    pub node_id: NodeId,
    /// 事实ID集合
    pub fact_ids: BTreeSet<FactId>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rete_network::FactValue;

    #[test]
    fn test_alpha_node_condition_test() {
        let node = AlphaNode::new(AlphaCondition::TypeEquals("file_delete".to_string())).unwrap();
        let node = node;
        let fact = Fact::new("file_delete").with_attribute("path", "/tmp/test.txt");

        assert!(node.test_condition(&fact));

        let fact2 = Fact::new("file_read");
        assert!(!node.test_condition(&fact2));
    }

    #[test]
    fn test_alpha_node_field_conditions() {
        // 测试字段等于
        let node = AlphaNode::new(AlphaCondition::FieldEquals {
            field: "status".to_string(),
            value: FactValue::String("dangerous".to_string()),
        })
        .unwrap();

        let fact = Fact::new("action").with_attribute("status", "dangerous");
        assert!(node.test_condition(&fact));

        let fact2 = Fact::new("action").with_attribute("status", "safe");
        assert!(!node.test_condition(&fact2));
    }

    #[test]
    fn test_alpha_node_contains() {
        let node = AlphaNode::new(AlphaCondition::FieldContains {
            field: "path".to_string(),
            substring: "/etc".to_string(),
        })
        .unwrap();

        let fact = Fact::new("file_access").with_attribute("path", "/etc/passwd");
        assert!(node.test_condition(&fact));

        let fact2 = Fact::new("file_access").with_attribute("path", "/tmp/test");
        assert!(!node.test_condition(&fact2));
    }

    #[test]
    fn test_alpha_node_range() {
        let node = AlphaNode::new(AlphaCondition::FieldInRange {
            field: "size".to_string(),
            min: 0,
            max: 1024,
        })
        .unwrap();

        let fact = Fact::new("file").with_attribute("size", 512i64);
        assert!(node.test_condition(&fact));

        let fact2 = Fact::new("file").with_attribute("size", 2048i64);
        assert!(!node.test_condition(&fact2));
    }

    #[test]
    fn test_alpha_node_regex() {
        let node = AlphaNode::new(AlphaCondition::FieldMatches {
            field: "email".to_string(),
            pattern: r"^[\w.-]+@[\w.-]+\.\w+$".to_string(),
        })
        .unwrap();

        let fact = Fact::new("user").with_attribute("email", "test@example.com");
        assert!(node.test_condition(&fact));

        let fact2 = Fact::new("user").with_attribute("email", "invalid-email");
        assert!(!node.test_condition(&fact2));
    }

    #[test]
    fn test_alpha_node_insert_fact() {
        let mut node = AlphaNode::new(AlphaCondition::TypeEquals("test".to_string())).unwrap();
        let fact = Fact::new("test");

        let activated = node.insert_fact(&fact);
        assert_eq!(activated.len(), 1);
        assert!(node.memory.contains(&fact.id));
    }

    #[test]
    fn test_network_builder_node_sharing() {
        let mut builder = AlphaNetworkBuilder::new();

        // 添加两个规则，具有相同的第一个条件
        let conditions1 = vec![
            AlphaCondition::TypeEquals("file_delete".to_string()),
            AlphaCondition::FieldContains {
                field: "path".to_string(),
                substring: "/etc".to_string(),
            },
        ];

        let conditions2 = vec![
            AlphaCondition::TypeEquals("file_delete".to_string()),
            AlphaCondition::FieldContains {
                field: "path".to_string(),
                substring: "/home".to_string(),
            },
        ];

        builder.add_rule(&conditions1).unwrap();
        builder.add_rule(&conditions2).unwrap();

        // 应该只创建3个节点：根 + 共享的type=file_delete + 2个不同的path条件
        assert_eq!(builder.node_count(), 3);

        // 复用率 = 3/4 = 0.75
        let reuse_rate = builder.reuse_rate();
        assert!(reuse_rate >= 0.6, "复用率应>=60%, 实际={}", reuse_rate);
    }

    #[test]
    fn test_network_builder_no_sharing() {
        let mut builder = AlphaNetworkBuilder::new();

        // 完全不同的条件
        let conditions1 = vec![AlphaCondition::TypeEquals("type_a".to_string())];
        let conditions2 = vec![AlphaCondition::TypeEquals("type_b".to_string())];

        builder.add_rule(&conditions1).unwrap();
        builder.add_rule(&conditions2).unwrap();

        // 应该创建2个节点
        assert_eq!(builder.node_count(), 2);
        assert_eq!(builder.reuse_rate(), 1.0); // 100% = 无复用
    }

    #[test]
    fn test_alpha_network_insert_and_remove() {
        let mut builder = AlphaNetworkBuilder::new();
        let conditions = vec![AlphaCondition::TypeEquals("test".to_string())];
        builder.add_rule(&conditions).unwrap();

        let network = builder.build();
        let fact = Fact::new("test");

        let activated = network.insert_fact(&fact);
        assert!(!activated.is_empty());

        network.remove_fact(fact.id);
    }
}
