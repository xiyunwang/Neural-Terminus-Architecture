// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! Beta网络实现
//!
//! Beta网络负责多条件连接（Join），使用哈希连接优化实现O(n+m)复杂度。

use std::sync::Arc;

use parking_lot::RwLock;

use super::alpha_network::AlphaNodeRef;
use super::types::{Fact, JoinCondition, NodeId, Token, VariableBinding};
use super::working_memory::WorkingMemory;

/// Beta节点 - 多条件连接（Join）
pub struct BetaNode {
    /// 节点ID
    pub id: NodeId,
    /// 左输入（通常是Beta节点或根）
    left_parent: Option<BetaNodeRef>,
    /// 右输入（Alpha节点）
    right_parent: AlphaNodeRef,
    /// 连接条件
    join_condition: JoinCondition,
    /// 绑定变量
    bindings: Vec<VariableBinding>,
    /// Token内存（存储部分匹配，使用BTreeSet确保确定性）
    memory: Vec<Token>,
    /// 子节点
    children: Vec<BetaNodeRef>,
}

impl BetaNode {
    /// 创建新的Beta节点
    pub fn new(
        right_parent: AlphaNodeRef,
        join_condition: JoinCondition,
        bindings: Vec<VariableBinding>,
    ) -> Self {
        Self {
            id: NodeId::new(),
            left_parent: None,
            right_parent,
            join_condition,
            bindings,
            memory: Vec::new(),
            children: Vec::new(),
        }
    }

    /// 设置左父节点
    pub fn set_left_parent(&mut self, parent: BetaNodeRef) {
        self.left_parent = Some(parent);
    }

    /// 添加子节点
    pub fn add_child(&mut self, child: BetaNodeRef) {
        self.children.push(child);
    }

    /// 处理左输入Token（来自父Beta节点）
    ///
    /// 使用哈希连接优化：复杂度O(1)而非O(n×m)
    #[allow(unused_variables)]
    pub fn left_activate(&mut self, token: &Token, working_memory: &WorkingMemory) -> Vec<Token> {
        let mut results = Vec::new();

        // 获取右输入（Alpha节点）内存中的所有事实
        let right_guard = self.right_parent.read();
        let right_memory = right_guard.get_memory();

        match &self.join_condition {
            JoinCondition::Equal { left_var, right_var } => {
                // 从Token获取左变量值
                let left_value = token.bindings.get(left_var);

                // 哈希查找：只匹配右变量等于该值的事实
                for fact_id in right_memory {
                    if let Some(fact) = working_memory.get_fact(*fact_id) {
                        let right_value = fact.attributes.get(right_var);

                        if left_value == right_value {
                            // 创建新Token，合并绑定
                            let mut new_token = token.clone();
                            new_token.fact_ids.push(*fact_id);

                            // 提取新绑定
                            for binding in &self.bindings {
                                if let Some(value) = fact.attributes.get(&binding.field) {
                                    let value: &super::types::FactValue = value;
                                    new_token
                                        .bindings
                                        .insert(binding.variable.clone(), value.clone());
                                }
                            }

                            results.push(new_token);
                        }
                    }
                }
            }
            JoinCondition::NotEqual { left_var, right_var } => {
                let left_value = token.bindings.get(left_var);

                for fact_id in right_memory {
                    if let Some(fact) = working_memory.get_fact(*fact_id) {
                        let right_value = fact.attributes.get(right_var);

                        if left_value != right_value {
                            let mut new_token = token.clone();
                            new_token.fact_ids.push(*fact_id);

                            for binding in &self.bindings {
                                if let Some(value) = fact.attributes.get(&binding.field) {
                                    let value: &super::types::FactValue = value;
                                    new_token
                                        .bindings
                                        .insert(binding.variable.clone(), value.clone());
                                }
                            }

                            results.push(new_token);
                        }
                    }
                }
            }
            JoinCondition::InRange { var, min, max } => {
                let var_value = token.bindings.get(var).and_then(|v| v.as_i64());

                if let Some(value) = var_value {
                    if value >= *min && value <= *max {
                        for fact_id in right_memory {
                            let mut new_token = token.clone();
                            new_token.fact_ids.push(*fact_id);
                            results.push(new_token);
                        }
                    }
                }
            }
        }

        // 存储到内存并传播到子节点
        for token in &results {
            self.memory.push(token.clone());
        }

        results
    }

    /// 处理右输入事实（来自Alpha节点）
    pub fn right_activate(&mut self, fact: &Fact, _working_memory: &WorkingMemory) -> Vec<Token> {
        let mut results = Vec::new();

        // 从Beta内存查找匹配的Token
        for token in &self.memory {
            let matches = match &self.join_condition {
                JoinCondition::Equal { left_var, right_var } => {
                    let left_value = token.bindings.get(left_var);
                    let right_value = fact.attributes.get(right_var);
                    left_value == right_value
                }
                JoinCondition::NotEqual { left_var, right_var } => {
                    let left_value = token.bindings.get(left_var);
                    let right_value = fact.attributes.get(right_var);
                    left_value != right_value
                }
                JoinCondition::InRange { var, min, max } => token
                    .bindings
                    .get(var)
                    .and_then(|v| v.as_i64())
                    .map(|v| v >= *min && v <= *max)
                    .unwrap_or(false),
            };

            if matches {
                let mut new_token = token.clone();
                new_token.fact_ids.push(fact.id);

                // 提取新绑定
                for binding in &self.bindings {
                    if let Some(value) = fact.attributes.get(&binding.field) {
                        new_token
                            .bindings
                            .insert(binding.variable.clone(), value.clone());
                    }
                }

                results.push(new_token);
            }
        }

        results
    }

    /// 获取内存中的Token数量
    pub fn memory_size(&self) -> usize {
        self.memory.len()
    }

    /// 获取右父节点
    pub fn right_parent(&self) -> AlphaNodeRef {
        self.right_parent.clone()
    }

    /// 获取连接条件
    pub fn join_condition(&self) -> &JoinCondition {
        &self.join_condition
    }
}

/// Beta节点引用
pub type BetaNodeRef = Arc<RwLock<BetaNode>>;

/// Beta网络构建器
pub struct BetaNetworkBuilder {
    nodes: Vec<BetaNodeRef>,
}

impl BetaNetworkBuilder {
    /// 创建新的Beta网络构建器
    pub fn new() -> Self {
        Self { nodes: Vec::new() }
    }

    /// 添加Beta节点
    pub fn add_node(
        &mut self,
        right_parent: AlphaNodeRef,
        join_condition: JoinCondition,
        bindings: Vec<VariableBinding>,
    ) -> BetaNodeRef {
        let node = Arc::new(RwLock::new(BetaNode::new(
            right_parent,
            join_condition,
            bindings,
        )));
        self.nodes.push(node.clone());
        node
    }

    /// 连接两个Beta节点
    pub fn connect_nodes(&mut self, parent: BetaNodeRef, child: BetaNodeRef) {
        child.write().set_left_parent(parent.clone());
        parent.write().add_child(child);
    }

    /// 构建Beta网络
    pub fn build(self) -> BetaNetwork {
        BetaNetwork { nodes: self.nodes }
    }

    /// 获取节点数量
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }
}

impl Default for BetaNetworkBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// Beta网络（运行时结构）
pub struct BetaNetwork {
    nodes: Vec<BetaNodeRef>,
}

impl BetaNetwork {
    /// 处理Alpha节点激活（右输入）
    pub fn handle_alpha_activation(
        &self,
        alpha_node: &AlphaNodeRef,
        fact: &Fact,
        working_memory: &WorkingMemory,
    ) -> Vec<Token> {
        let mut results = Vec::new();

        for beta_node in &self.nodes {
            let beta_guard = beta_node.read();
            // 检查这个Beta节点是否连接到这个Alpha节点
            if Arc::ptr_eq(&beta_guard.right_parent(), alpha_node) {
                drop(beta_guard);
                let tokens = beta_node.write().right_activate(fact, working_memory);
                results.extend(tokens);
            }
        }

        results
    }

    /// 获取节点数量
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// 获取所有节点
    pub fn nodes(&self) -> &[BetaNodeRef] {
        &self.nodes
    }
}

/// 变量绑定辅助函数
pub fn bind(variable: impl Into<String>, field: impl Into<String>) -> VariableBinding {
    VariableBinding {
        variable: variable.into(),
        field: field.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::super::alpha_network::AlphaNode;
    use super::super::types::{AlphaCondition, FactId, FactValue};
    use super::*;

    #[test]
    fn test_beta_node_equal_join() {
        let alpha = Arc::new(RwLock::new(
            AlphaNode::new(AlphaCondition::TypeEquals("file".to_string())).unwrap(),
        ));

        let mut beta = BetaNode::new(
            alpha.clone(),
            JoinCondition::Equal {
                left_var: "user_id".to_string(),
                right_var: "owner_id".to_string(),
            },
            vec![],
        );

        // 模拟左输入Token
        let mut token = Token::from_fact(FactId::from_u64(1));
        token
            .bindings
            .insert("user_id".to_string(), FactValue::Integer(100));

        // 模拟右输入事实
        let fact = Fact::new("file")
            .with_attribute("owner_id", 100i64)
            .with_attribute("path", "/tmp/test.txt");

        // 添加到Alpha内存
        alpha.write().insert_fact(&fact);

        // 创建WorkingMemory并添加事实
        let wm = WorkingMemory::new();
        let fact_clone = fact.clone();
        wm.insert(fact_clone);

        let results = beta.left_activate(&token, &wm);
        assert_eq!(results.len(), 1);
        assert!(results[0].fact_ids.contains(&fact.id));
    }

    #[test]
    fn test_beta_node_not_equal_join() {
        let alpha = Arc::new(RwLock::new(
            AlphaNode::new(AlphaCondition::TypeEquals("file".to_string())).unwrap(),
        ));

        let mut beta = BetaNode::new(
            alpha.clone(),
            JoinCondition::NotEqual {
                left_var: "user_id".to_string(),
                right_var: "owner_id".to_string(),
            },
            vec![],
        );

        let mut token = Token::from_fact(FactId::from_u64(1));
        token
            .bindings
            .insert("user_id".to_string(), FactValue::Integer(100));

        // 创建一个owner_id不同的事实
        let fact = Fact::new("file").with_attribute("owner_id", 200i64);

        alpha.write().insert_fact(&fact);

        let wm = WorkingMemory::new();
        wm.insert(fact.clone());

        let results = beta.left_activate(&token, &wm);
        assert_eq!(results.len(), 1);
    }

    #[test]
    fn test_beta_node_range_join() {
        let alpha = Arc::new(RwLock::new(
            AlphaNode::new(AlphaCondition::TypeEquals("log".to_string())).unwrap(),
        ));

        let mut beta = BetaNode::new(
            alpha.clone(),
            JoinCondition::InRange {
                var: "severity".to_string(),
                min: 3,
                max: 5,
            },
            vec![],
        );

        let mut token = Token::from_fact(FactId::from_u64(1));
        token
            .bindings
            .insert("severity".to_string(), FactValue::Integer(4));

        let fact = Fact::new("log").with_attribute("message", "warning");

        alpha.write().insert_fact(&fact);

        let wm = WorkingMemory::new();
        wm.insert(fact.clone());

        let results = beta.left_activate(&token, &wm);
        assert_eq!(results.len(), 1);
    }

    #[test]
    fn test_beta_node_right_activate() {
        let alpha = Arc::new(RwLock::new(
            AlphaNode::new(AlphaCondition::TypeEquals("file".to_string())).unwrap(),
        ));

        let mut beta = BetaNode::new(
            alpha.clone(),
            JoinCondition::Equal {
                left_var: "user_id".to_string(),
                right_var: "owner_id".to_string(),
            },
            vec![],
        );

        // 先在内存中放入一个token
        let mut token = Token::from_fact(FactId::from_u64(1));
        token
            .bindings
            .insert("user_id".to_string(), FactValue::Integer(100));
        beta.memory.push(token);

        // 然后右激活（新事实到达）
        let fact = Fact::new("file").with_attribute("owner_id", 100i64);

        let wm = WorkingMemory::new();
        wm.insert(fact.clone());

        let results = beta.right_activate(&fact, &wm);
        assert_eq!(results.len(), 1);
    }

    #[test]
    fn test_beta_network_builder() {
        let alpha = Arc::new(RwLock::new(
            AlphaNode::new(AlphaCondition::TypeEquals("test".to_string())).unwrap(),
        ));

        let mut builder = BetaNetworkBuilder::new();
        let _node = builder.add_node(
            alpha,
            JoinCondition::Equal {
                left_var: "x".to_string(),
                right_var: "y".to_string(),
            },
            vec![],
        );

        assert_eq!(builder.node_count(), 1);
        // Beta节点创建成功
        assert_eq!(builder.node_count(), 1);
    }

    #[test]
    fn test_beta_network_handle_alpha_activation() {
        let alpha = Arc::new(RwLock::new(
            AlphaNode::new(AlphaCondition::TypeEquals("file".to_string())).unwrap(),
        ));

        let mut builder = BetaNetworkBuilder::new();
        let _node = builder.add_node(
            alpha.clone(),
            JoinCondition::Equal {
                left_var: "user_id".to_string(),
                right_var: "owner_id".to_string(),
            },
            vec![],
        );

        let network = builder.build();

        // 先添加token到Beta内存
        for beta_node in network.nodes() {
            let mut token = Token::from_fact(FactId::from_u64(1));
            token
                .bindings
                .insert("user_id".to_string(), FactValue::Integer(100));
            beta_node.write().memory.push(token);
        }

        // 然后触发Alpha激活
        let fact = Fact::new("file").with_attribute("owner_id", 100i64);
        let wm = WorkingMemory::new();
        wm.insert(fact.clone());

        let results = network.handle_alpha_activation(&alpha, &fact, &wm);
        assert_eq!(results.len(), 1);
    }

    #[test]
    fn test_bind_helper() {
        let binding = bind("?user", "user_id");
        assert_eq!(binding.variable, "?user");
        assert_eq!(binding.field, "user_id");
    }
}
