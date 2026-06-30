# Step 3: RETE网络核心 (RETE Network)

## 1. 步骤概览

| 属性 | 值 |
|:---|:---|
| **步骤ID** | STEP-003 |
| **步骤名称** | RETE网络核心 |
| **目标** | 实现高性能规则匹配网络（Alpha+Beta网络） |
| **PDF章节** | 第1.1.3节 "RETE网络实现（RETE Network）" |
| **交付位置** | `nta-enterprise/src/rete_network/` |
| **前置依赖** | Step 1 (核心类型定义) |
| **预计工时** | 8小时 |

## 2. 任务分解

| 任务ID | 前置依赖 | 输入上下文 | 输出交付物 | 技术约束 | 验证标准 | 预计工时 |
|:---|:---|:---|:---|:---|:---|:---|
| RETE-001 | - | Step 1 | `network.rs` 模块结构 | 零unsafe | 编译通过 | 1h |
| RETE-002 | RETE-001 | PDF p1.1.3 Alpha网络 | `alpha_network.rs` | 哈希索引 O(1) | 单元测试通过 | 2h |
| RETE-003 | RETE-001 | PDF p1.1.3 Beta网络 | `beta_network.rs` | 哈希连接 O(n+m) | 单元测试通过 | 2h |
| RETE-004 | RETE-002,003 | PDF p1.1.3 Working Memory | `working_memory.rs` | 引用计数管理 | 内存安全测试 | 1.5h |
| RETE-005 | RETE-004 | PDF p1.1.3 冲突消解 | `conflict_resolver.rs` | 优先级+广度优先 | 行为可复现 | 1h |
| RETE-006 | 全部 | PDF p1.1.2 | `rule_engine.rs` 整合 | 零运行时编译 | 整体<5ms P99 | 0.5h |

### 依赖关系

```
RETE-001 (模块结构)
    ├──→ RETE-002 (Alpha网络) ──┐
    └──→ RETE-003 (Beta网络) ───┼──→ RETE-004 (Working Memory)
                                │           ↓
                                └──→ RETE-005 (冲突消解)
                                            ↓
                                    RETE-006 (引擎整合)
```

## 3. RETE网络架构

```
                    ┌─────────────────────────────────────┐
                    │           事实对象 (Fact)            │
                    │  {action_type: "file_delete",        │
                    │   path: "/home/user/important.txt"}  │
                    └───────────────┬─────────────────────┘
                                    ↓
┌─────────────────────────────────────────────────────────────────────┐
│                          Alpha 网络                                 │
│  ┌─────────────────┐  ┌─────────────────┐  ┌─────────────────┐     │
│  │  Root Node      │──│ action_type ==  │──│ path starts_with│     │
│  │  (类型分发)      │  │ "file_delete"   │  │ "/home/user"    │     │
│  └─────────────────┘  └────────┬────────┘  └────────┬────────┘     │
│                                 │                    │             │
│                        Alpha Memory (哈希集合)        │             │
│                        {fact1, fact2, ...}           │             │
│                                 │                    │             │
└─────────────────────────────────┼────────────────────┼─────────────┘
                                  │                    │
                                  ↓                    ↓
┌─────────────────────────────────────────────────────────────────────┐
│                          Beta 网络                                  │
│  ┌─────────────────┐  ┌─────────────────┐  ┌─────────────────┐     │
│  │  Join Node      │──│  Bind Variable  │──│  Production     │     │
│  │ (条件连接)       │  │  ?path          │  │  Node (触发规则) │     │
│  │ 哈希连接优化     │  │                 │  │                 │     │
│  └─────────────────┘  └─────────────────┘  └─────────────────┘     │
│           │                                              │          │
│           └──────────────────┬───────────────────────────┘          │
│                              ↓                                      │
│                    Activation (规则激活)                             │
└─────────────────────────────────────────────────────────────────────┘
                              ↓
                    ┌─────────────────┐
                    │ 冲突消解器        │
                    │ (优先级+广度优先) │
                    └────────┬────────┘
                             ↓
                    ┌─────────────────┐
                    │ 规则执行/修正    │
                    └─────────────────┘
```

## 4. 核心数据结构

### 4.1 事实对象 (Fact)

```rust
/// 事实对象 - RETE网络的基本处理单元
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Fact {
    /// 事实ID（全局唯一）
    pub id: FactId,
    /// 事实类型（对应action_type）
    pub fact_type: String,
    /// 属性集合
    pub attributes: BTreeMap<String, FactValue>,
    /// 引用计数（生命周期管理）
    ref_count: AtomicUsize,
}

/// 事实值类型（支持JSON-like嵌套）
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FactValue {
    Null,
    Bool(bool),
    Integer(i64),
    String(String),
    Array(Vec<FactValue>),
    Object(BTreeMap<String, FactValue>),
}

/// 事实ID（内部使用，保证确定性）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FactId(u64);

impl FactId {
    pub fn new() -> Self {
        use std::sync::atomic::{AtomicU64, Ordering});
        static COUNTER: AtomicU64 = AtomicU64::new(1);
        Self(COUNTER.fetch_add(1, Ordering::SeqCst))
    }
}
```

### 4.2 Alpha节点

```rust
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
    /// 满足条件的事实集合（哈希集合，O(1)查找）
    memory: Arc<DashSet<FactId>>,
}

/// Alpha条件类型
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum AlphaCondition {
    /// 类型匹配
    TypeEquals(String),
    /// 字段等于常量
    FieldEquals { field: String, value: FactValue },
    /// 字段包含子串（字符串）
    FieldContains { field: String, substring: String },
    /// 字段在范围内（数值）
    FieldInRange { field: String, min: i64, max: i64 },
    /// 正则匹配
    FieldMatches { field: String, pattern: Regex },
}

/// Alpha节点引用（共享所有权）
pub type AlphaNodeRef = Arc<RwLock<AlphaNode>>;
```

### 4.3 Beta节点

```rust
/// Beta节点 - 多条件连接（Join）
pub struct BetaNode {
    /// 节点ID
    pub id: NodeId,
    /// 左输入（通常是Alpha节点或上一个Beta节点）
    left_parent: BetaInput,
    /// 右输入（Alpha节点）
    right_parent: AlphaNodeRef,
    /// 连接条件
    join_condition: JoinCondition,
    /// 绑定变量
    bindings: Vec<VariableBinding>,
    /// Token内存（存储部分匹配）
    memory: Arc<DashSet<Token>>,
    /// 子节点
    children: Vec<BetaNodeRef>,
}

/// Beta输入类型
pub enum BetaInput {
    Alpha(AlphaNodeRef),
    Beta(BetaNodeRef),
}

/// 连接条件
#[derive(Debug, Clone)]
pub enum JoinCondition {
    /// 等值连接（最优，O(1)哈希查找）
    Equal { left_var: String, right_var: String },
    /// 不等连接
    NotEqual { left_var: String, right_var: String },
    /// 范围连接
    InRange { var: String, min: i64, max: i64 },
}

/// Token - Beta网络中的部分匹配
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Token {
    /// 绑定的事实ID列表
    pub fact_ids: Vec<FactId>,
    /// 变量绑定值
    pub bindings: BTreeMap<String, FactValue>,
}

pub type BetaNodeRef = Arc<RwLock<BetaNode>>;
```

### 4.4 Production节点（规则触发）

```rust
/// Production节点 - 规则触发点
pub struct ProductionNode {
    /// 规则ID
    pub rule_id: String,
    /// 规则优先级（0-100）
    pub priority: u8,
    /// 父Beta节点
    parent: BetaNodeRef,
    /// 规则动作
    actions: Vec<RuleAction>,
}

/// 规则动作
#[derive(Debug, Clone)]
pub enum RuleAction {
    /// 允许通过
    Pass,
    /// 修改变量
    Modify { var: String, new_value: FactValue },
    /// 阻断执行
    Block { reason: String },
    /// 升级到人工审核
    Escalate { reason: String },
}
```

## 5. 核心实现

### 5.1 Alpha网络实现

```rust
impl AlphaNode {
    /// 插入事实到Alpha网络
    /// 
    /// 复杂度：O(d)，d为树深度（通常<10）
    pub fn insert_fact(&self, fact: &Fact, working_memory: &WorkingMemory) -> Vec<NodeId> {
        let mut activated = Vec::new();
        
        // 测试当前节点条件
        if self.test_condition(fact) {
            // 加入当前节点内存
            self.memory.insert(fact.id);
            activated.push(self.id);
            
            // 传播到子节点
            for child in &self.children {
                let child = child.read().unwrap();
                activated.extend(child.insert_fact(fact, working_memory));
            }
        }
        
        activated
    }
    
    /// 条件测试
    fn test_condition(&self, fact: &Fact) -> bool {
        match &self.condition {
            AlphaCondition::TypeEquals(t) => &fact.fact_type == t,
            AlphaCondition::FieldEquals { field, value } => {
                fact.attributes.get(field) == Some(value)
            }
            AlphaCondition::FieldContains { field, substring } => {
                fact.attributes.get(field)
                    .and_then(|v| v.as_str())
                    .map(|s| s.contains(substring))
                    .unwrap_or(false)
            }
            AlphaCondition::FieldInRange { field, min, max } => {
                fact.attributes.get(field)
                    .and_then(|v| v.as_i64())
                    .map(|v| v >= *min && v <= *max)
                    .unwrap_or(false)
            }
            AlphaCondition::FieldMatches { field, pattern } => {
                fact.attributes.get(field)
                    .and_then(|v| v.as_str())
                    .map(|s| pattern.is_match(s))
                    .unwrap_or(false)
            }
        }
    }
}

/// Alpha网络构建器
pub struct AlphaNetworkBuilder {
    nodes: HashMap<String, AlphaNodeRef>, // 条件规范化 -> 节点
    root: AlphaNodeRef,
}

impl AlphaNetworkBuilder {
    /// 构建Alpha网络，自动实现节点共享
    /// 
    /// 目标：节点复用率 > 60%
    pub fn add_rule(&mut self, rule: &Rule) -> Result<(), NetworkError> {
        let mut current = self.root.clone();
        
        for condition in &rule.alpha_conditions {
            // 条件规范化（用于共享检测）
            let normalized = Self::normalize_condition(condition);
            
            // 检查是否已存在相同条件的节点
            if let Some(existing) = self.nodes.get(&normalized) {
                current = existing.clone();
            } else {
                // 创建新节点
                let new_node = Arc::new(RwLock::new(AlphaNode {
                    id: NodeId::new(),
                    parent: Some(current.clone()),
                    children: Vec::new(),
                    condition: condition.clone(),
                    memory: Arc::new(DashSet::new()),
                }));
                
                // 添加到父节点的子节点列表
                current.write().unwrap().children.push(new_node.clone());
                
                // 记录到节点映射
                self.nodes.insert(normalized, new_node.clone());
                current = new_node;
            }
        }
        
        Ok(())
    }
    
    /// 条件规范化 - 用于节点共享
    fn normalize_condition(condition: &AlphaCondition) -> String {
        // 常量折叠、表达式重写
        match condition {
            AlphaCondition::TypeEquals(t) => format!("type={}", t),
            AlphaCondition::FieldEquals { field, value } => {
                format!("{}=={}", field, value)
            }
            // ... 其他条件类型
            _ => format!("{:?}", condition),
        }
    }
}
```

### 5.2 Beta网络实现（哈希连接优化）

```rust
impl BetaNode {
    /// 处理左输入Token（来自父Beta节点）
    /// 
    /// 使用哈希连接优化：复杂度O(1)而非O(n×m)
    pub fn left_activate(&self, token: Token, working_memory: &WorkingMemory) -> Vec<Token> {
        let mut results = Vec::new();
        
        // 获取右输入（Alpha节点）内存中的所有事实
        let right_memory = self.right_parent.read().unwrap();
        
        match &self.join_condition {
            JoinCondition::Equal { left_var, right_var } => {
                // 从Token获取左变量值
                let left_value = token.bindings.get(left_var);
                
                // 哈希查找：只匹配右变量等于该值的事实
                for fact_id in right_memory.memory.iter() {
                    if let Some(fact) = working_memory.get_fact(*fact_id) {
                        let right_value = fact.attributes.get(right_var);
                        
                        if left_value == right_value {
                            // 创建新Token，合并绑定
                            let mut new_token = token.clone();
                            new_token.fact_ids.push(*fact_id);
                            
                            // 提取新绑定
                            for binding in &self.bindings {
                                if let Some(value) = fact.attributes.get(&binding.field) {
                                    new_token.bindings.insert(binding.variable.clone(), value.clone());
                                }
                            }
                            
                            results.push(new_token);
                        }
                    }
                }
            }
            // ... 其他连接条件
            _ => {
                // 嵌套循环连接（回退方案）
                for fact_id in right_memory.memory.iter() {
                    // ...
                }
            }
        }
        
        results
    }
    
    /// 处理右输入事实（来自Alpha节点）
    pub fn right_activate(&self, fact: &Fact, working_memory: &WorkingMemory) -> Vec<Token> {
        // 类似逻辑，从Beta内存查找匹配的Token
        todo!()
    }
}
```

### 5.3 Working Memory（事实生命周期管理）

```rust
/// 工作内存 - 统一事实管理
pub struct WorkingMemory {
    /// 事实存储（ID -> 事实）
    facts: DashMap<FactId, Arc<Fact>>,
    /// 引用计数跟踪
    ref_counts: DashMap<FactId, AtomicUsize>,
}

impl WorkingMemory {
    /// 插入事实
    pub fn insert(&self, fact: Fact) -> FactId {
        let id = fact.id;
        self.facts.insert(id, Arc::new(fact));
        self.ref_counts.insert(id, AtomicUsize::new(1));
        id
    }
    
    /// 获取事实
    pub fn get_fact(&self, id: FactId) -> Option<Arc<Fact>> {
        self.facts.get(&id).map(|f| f.clone())
    }
    
    /// 增加引用计数
    pub fn retain(&self, id: FactId) {
        if let Some(count) = self.ref_counts.get(&id) {
            count.fetch_add(1, Ordering::SeqCst);
        }
    }
    
    /// 释放事实（引用计数减一）
    /// 
    /// 当引用计数归零时，自动从所有RETE节点移除
    pub fn release(&self, id: FactId, network: &mut RETENetwork) {
        if let Some(count) = self.ref_counts.get(&id) {
            let new_count = count.fetch_sub(1, Ordering::SeqCst) - 1;
            
            if new_count == 0 {
                // 从所有节点移除
                network.remove_fact(id);
                // 从工作内存删除
                self.facts.remove(&id);
                self.ref_counts.remove(&id);
            }
        }
    }
    
    /// 事实对象池化（减少分配开销）
    pub fn allocate_fact(&self) -> Fact {
        // 使用对象池复用事实对象
        // 实际实现可使用crossbeam-queue等无锁队列
        Fact {
            id: FactId::new(),
            fact_type: String::new(),
            attributes: BTreeMap::new(),
            ref_count: AtomicUsize::new(1),
        }
    }
}
```

### 5.4 冲突消解器

```rust
/// 冲突消解策略
#[derive(Debug, Clone, Copy)]
pub enum ConflictResolutionStrategy {
    /// 优先级数值（0-100，数值高者优先）
    Priority,
    /// 广度优先（先加载的规则优先）
    BreadthFirst,
    /// 复合策略：优先级+广度优先
    PriorityThenBreadth,
}

pub struct ConflictResolver {
    strategy: ConflictResolutionStrategy,
    /// 缓存已消解的激活
    cache: DashSet<(RuleId, Vec<FactId>)>,
}

impl ConflictResolver {
    /// 消解冲突，返回执行顺序
    /// 
    /// 要求：行为可复现（确定性）
    pub fn resolve(&self, activations: Vec<Activation>) -> Vec<Activation> {
        let mut sorted = activations;
        
        match self.strategy {
            ConflictResolutionStrategy::Priority => {
                sorted.sort_by_key(|a| std::cmp::Reverse(a.priority));
            }
            ConflictResolutionStrategy::BreadthFirst => {
                // 按加载顺序（已隐含在Vec顺序中）
            }
            ConflictResolutionStrategy::PriorityThenBreadth => {
                // 首先按优先级排序，相同优先级按加载顺序
                sorted.sort_by(|a, b| {
                    b.priority.cmp(&a.priority)
                        .then_with(|| a.load_order.cmp(&b.load_order))
                });
            }
        }
        
        // 去重：相同规则+相同事实组合只保留一个
        sorted.into_iter()
            .filter(|a| self.cache.insert((a.rule_id.clone(), a.fact_ids.clone())))
            .collect()
    }
}

/// 规则激活
#[derive(Debug, Clone)]
pub struct Activation {
    pub rule_id: RuleId,
    pub priority: u8,
    pub load_order: usize,
    pub fact_ids: Vec<FactId>,
    pub bindings: BTreeMap<String, FactValue>,
}
```

### 5.5 RETE引擎整合

```rust
/// RETE规则引擎
pub struct RETEEngine {
    alpha_network: AlphaNodeRef,
    beta_network: Vec<BetaNodeRef>,
    production_nodes: Vec<ProductionNode>,
    working_memory: WorkingMemory,
    conflict_resolver: ConflictResolver,
    /// 规则加载顺序计数器
    load_order_counter: AtomicUsize,
}

impl RETEEngine {
    /// 断言事实（插入并传播）
    /// 
    /// 目标延迟：<5ms P99（1000规则场景）
    pub fn assert_fact(&mut self, fact: Fact) -> Vec<RuleAction> {
        let start = Instant::now();
        
        // 插入工作内存
        let fact_id = self.working_memory.insert(fact.clone());
        
        // Alpha网络传播
        let activated_alphas = self.alpha_network.read().unwrap()
            .insert_fact(&fact, &self.working_memory);
        
        // Beta网络传播
        let mut tokens = Vec::new();
        for beta_node in &self.beta_network {
            let new_tokens = beta_node.read().unwrap()
                .right_activate(&fact, &self.working_memory);
            tokens.extend(new_tokens);
        }
        
        // 收集Production节点激活
        let activations: Vec<Activation> = self.production_nodes.iter()
            .filter_map(|prod| self.check_activation(prod, &tokens))
            .collect();
        
        // 冲突消解
        let resolved = self.conflict_resolver.resolve(activations);
        
        // 生成动作
        let actions: Vec<RuleAction> = resolved.iter()
            .flat_map(|a| self.get_rule_actions(&a.rule_id))
            .collect();
        
        let elapsed = start.elapsed();
        tracing::info!(
            fact_id = ?fact_id,
            activated_rules = resolved.len(),
            elapsed_us = elapsed.as_micros(),
            "RETE匹配完成"
        );
        
        actions
    }
    
    /// 构建RETE网络（启动时一次性）
    /// 
    /// 要求：零运行时编译开销
    pub fn build_network(rules: &[Rule]) -> Result<Self, NetworkError> {
        let mut builder = AlphaNetworkBuilder::new();
        
        for rule in rules {
            builder.add_rule(rule)?;
        }
        
        // 计算节点复用率
        let total_conditions: usize = rules.iter()
            .map(|r| r.alpha_conditions.len()).sum();
        let shared_nodes = builder.nodes.len();
        let reuse_rate = shared_nodes as f64 / total_conditions as f64;
        
        tracing::info!(
            total_conditions = total_conditions,
            shared_nodes = shared_nodes,
            reuse_rate = reuse_rate,
            "Alpha网络构建完成"
        );
        
        // 复用率目标 > 60%
        assert!(reuse_rate > 0.6, "Alpha节点复用率不足60%");
        
        Ok(Self {
            alpha_network: builder.build(),
            beta_network: Vec::new(), // TODO: Beta网络构建
            production_nodes: Vec::new(),
            working_memory: WorkingMemory::new(),
            conflict_resolver: ConflictResolver::new(),
            load_order_counter: AtomicUsize::new(0),
        })
    }
}
```

## 6. 性能优化要求

| 优化策略 | 实现方式 | 目标指标 |
|:---|:---|:---|
| 节点共享 | 条件规范化 + 哈希映射 | 复用率 > 60% |
| 哈希索引 | DashSet/DashMap | O(1)查找 |
| 哈希连接 | Beta节点等值连接优化 | O(n+m)替代O(n×m) |
| 增量匹配 | 仅传播到受影响节点 | 避免全量重算 |
| 引用计数 | Arc + AtomicUsize | 自动生命周期管理 |
| 无锁并发 | DashMap/DashSet | 高并发下低延迟 |

## 7. 测试要求

### 7.1 单元测试

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_alpha_node_condition_test() {
        let node = AlphaNode {
            condition: AlphaCondition::TypeEquals("file_delete".to_string()),
            // ...
        };
        
        let fact = Fact {
            fact_type: "file_delete".to_string(),
            // ...
        };
        
        assert!(node.test_condition(&fact));
    }

    #[test]
    fn test_node_sharing() {
        // 验证相同条件的规则共享Alpha节点
        let mut builder = AlphaNetworkBuilder::new();
        
        let rule1 = create_rule_with_condition("type=file_delete");
        let rule2 = create_rule_with_condition("type=file_delete"); // 相同条件
        
        builder.add_rule(&rule1).unwrap();
        builder.add_rule(&rule2).unwrap();
        
        // 应该只创建一个Alpha节点
        assert_eq!(builder.nodes.len(), 1);
    }

    #[test]
    fn test_conflict_resolution_determinism() {
        // 验证冲突消解的确定性（相同输入→相同输出）
        let resolver = ConflictResolver::new();
        let activations = create_test_activations();
        
        let result1 = resolver.resolve(activations.clone());
        let result2 = resolver.resolve(activations);
        
        assert_eq!(result1, result2);
    }
}
```

### 7.2 基准测试

```rust
fn bench_rete_1000_rules(c: &mut Criterion) {
    let rules = generate_rules(1000);
    let engine = RETEEngine::build_network(&rules).unwrap();
    let fact = create_test_fact();
    
    c.bench_function("rete_match_1000_rules", |b| {
        b.iter(|| engine.assert_fact(black_box(fact.clone())))
    });
}

criterion_group! {
    name = rete_benches;
    config = Criterion::default().sample_size(100);
    targets = bench_rete_1000_rules
}
```

## 8. 审查检查点

完成代码后，请验证：

- [ ] Alpha网络实现节点共享机制（复用率>60%）
- [ ] Beta网络使用哈希连接优化（等值连接O(1)）
- [ ] Working Memory使用引用计数生命周期管理
- [ ] 冲突消解器实现确定性策略（优先级+广度优先）
- [ ] 所有热路径使用无锁结构（DashMap/DashSet）
- [ ] 零运行时编译（所有规则启动时编译完成）
- [ ] RETE核心零unsafe代码（通过cargo geiger验证）
- [ ] 基准测试通过：1000规则P99 < 5ms
- [ ] 无 `unwrap()`/`expect()` 生产代码

## 9. 输出位置

```
nta-enterprise/src/rete_network/
├── lib.rs              # 模块导出
├── network.rs          # RETEEngine主结构
├── alpha_network.rs    # Alpha节点与网络构建 (RETE-002)
├── alpha_condition.rs  # Alpha条件定义
├── beta_network.rs     # Beta节点与连接 (RETE-003)
├── beta_condition.rs   # Beta连接条件
├── working_memory.rs   # 事实生命周期管理 (RETE-004)
├── conflict_resolver.rs # 冲突消解 (RETE-005)
├── types.rs            # 公共类型定义
└── error.rs            # 错误类型
```

---

*步骤版本: v1.0*
*对应PDF: 执行方案.md 第1.1.3节*
