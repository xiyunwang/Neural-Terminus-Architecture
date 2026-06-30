# Step 4: 规则引擎 (Rule Engine)

## 1. 步骤概览

| 属性 | 值 |
|:---|:---|
| **步骤ID** | STEP-004 |
| **步骤名称** | 规则引擎 |
| **目标** | 实现DSL规则编译与RETE网络集成 |
| **PDF章节** | 第1.1.2节 "规则引擎核心（Rule Engine Core）" |
| **交付位置** | `nta-enterprise/src/rule_engine/` |
| **前置依赖** | Step 3 (RETE网络核心) |
| **预计工时** | 6小时 |

## 2. 任务分解

| 任务ID | 前置依赖 | 输入上下文 | 输出交付物 | 技术约束 | 验证标准 | 预计工时 |
|:---|:---|:---|:---|:---|:---|:---|
| RULE-001 | - | PDF p1.1.2 | `dsl.rs` DSL定义 | 类YAML语法 | 编译通过 | 1h |
| RULE-002 | RULE-001 | PDF p1.1.2 | `compiler.rs` 规则编译器 | 预编译到RETE | 单元测试通过 | 2h |
| RULE-003 | RULE-002 | PDF p1.1.2 | `operators.rs` 条件算子 | JSON Path支持 | 单元测试通过 | 1.5h |
| RULE-004 | RULE-003 | PDF p1.1.2 | `temporal.rs` 时序算子 | 循环缓冲区 | 内存<10MB | 1h |
| RULE-005 | 全部 | PDF p1.1.2 | `engine.rs` 引擎整合 | <5ms P99 | 集成测试通过 | 0.5h |

### 依赖关系

```
RULE-001 (DSL定义)
    └──→ RULE-002 (规则编译器)
            ├──→ RULE-003 (条件算子)
            │       └──→ RULE-004 (时序算子)
            │               └──→ RULE-005 (引擎整合)
            └──→ RULE-005 (引擎整合)
```

## 3. 规则DSL设计

### 3.1 DSL示例

```yaml
# 规则定义示例
rule_id: "RULE-FILE-001"
name: "保护用户工作目录"
description: "防止永久删除用户主目录下的重要文件"
priority: 90  # 0-100，数值高者优先
enabled: true
tags: ["file_safety", "data_protection"]

# 条件部分（转换为Alpha/Beta网络）
conditions:
  all:  # AND逻辑
    - fact.type == "file_delete"
    - fact.path starts_with "/home/user"
    - not:
        - fact.path contains ".trash"
    - any:  # OR逻辑
        - fact.path contains "workspace"
        - fact.path contains "Documents"

# 动作部分
actions:
  - type: modify
    description: "将永久删除改为移至回收站"
    transformations:
      - field: "operation"
        from: "delete"
        to: "move_to_trash"
      - field: "destination"
        set: "/home/user/.local/share/Trash/files/{{filename}}"
  
  - type: require_confirmation
    message: "您正在删除可能包含重要数据的目录，是否继续？"
    level: "warning"
    
  - type: audit_log
    level: "info"
    template: "文件删除操作已修正: {{original_path}} -> {{destination}}"

# 元数据
metadata:
  author: "security-team"
  created_at: "2024-03-01"
  version: "1.0.0"
  checksum: "sha256:abc123..."
```

### 3.2 时序规则示例

```yaml
rule_id: "RULE-AUTH-001"
name: "检测暴力破解"
description: "5分钟内失败登录≥3次触发锁定"

conditions:
  all:
    - fact.type == "login_attempt"
    - fact.result == "failed"
    - temporal:
        type: "count_within"
        window: "5m"
        threshold: 3
        group_by: ["user_id", "source_ip"]

actions:
  - type: block
    reason: "检测到异常登录行为，账户已临时锁定"
    duration: "30m"
  
  - type: escalate
    to: "security_team"
    priority: "high"
```

## 4. 核心数据结构

### 4.1 规则定义

```rust
/// 规则定义（DSL内存表示）
#[derive(Debug, Clone, Deserialize)]
pub struct Rule {
    pub rule_id: String,
    pub name: String,
    pub description: Option<String>,
    /// 优先级 0-100
    pub priority: u8,
    pub enabled: bool,
    pub tags: Vec<String>,
    /// 条件树
    pub conditions: ConditionNode,
    /// 动作列表
    pub actions: Vec<Action>,
    /// 元数据
    pub metadata: RuleMetadata,
}

/// 条件节点（树形结构）
#[derive(Debug, Clone, Deserialize)]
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
}

/// 原子条件
#[derive(Debug, Clone, Deserialize)]
pub struct AtomicCondition {
    /// JSON Path字段引用（如 "$.action.target_path"）
    pub field: String,
    /// 操作符
    pub operator: Operator,
    /// 比较值
    pub value: serde_json::Value,
}

/// 操作符枚举
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operator {
    Equals,           // ==
    NotEquals,        // !=
    GreaterThan,      // >
    LessThan,         // <
    GreaterOrEqual,   // >=
    LessOrEqual,      // <=
    Contains,         // 包含子串
    StartsWith,       // 前缀匹配
    EndsWith,         // 后缀匹配
    Matches,          // 正则匹配
    In,               // 在列表中
    Exists,           // 字段存在
}

/// 时序条件
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TemporalCondition {
    /// 最近N分钟内发生M次
    CountWithin {
        window: Duration,
        threshold: usize,
        group_by: Vec<String>,
    },
    /// 连续M次满足条件
    Consecutive {
        count: usize,
        group_by: Vec<String>,
    },
    /// 首次发生（在会话中）
    FirstInSession,
    /// 末次发生（在会话中）
    LastInSession,
    /// 距离上次超过指定时间
    SinceLast { duration: Duration },
}

/// 动作定义
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Action {
    Pass,
    Block { reason: String },
    Modify { transformations: Vec<Transformation> },
    Escalate { to: String, priority: String },
    RequireConfirmation { message: String, level: AlertLevel },
    AuditLog { level: LogLevel, template: String },
}

#[derive(Debug, Clone, Deserialize)]
pub struct Transformation {
    pub field: String,
    pub operation: TransformOp,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum TransformOp {
    Set { value: serde_json::Value },
    Replace { from: String, to: String },
    Append { value: String },
    Prepend { value: String },
}
```

## 5. 规则编译器

### 5.1 编译流程

```rust
/// 规则编译器 - DSL → RETE网络
pub struct RuleCompiler {
    /// 已编译的规则缓存
    compiled_rules: HashMap<String, CompiledRule>,
}

impl RuleCompiler {
    /// 编译单条规则
    /// 
    /// 输出：Alpha条件列表 + Beta连接条件 + Production节点
    pub fn compile(&mut self, rule: &Rule) -> Result<CompiledRule, CompileError> {
        let mut alpha_conditions = Vec::new();
        let mut beta_conditions = Vec::new();
        
        // 1. 条件树扁平化
        self.flatten_conditions(
            &rule.conditions,
            &mut alpha_conditions,
            &mut beta_conditions,
        )?;
        
        // 2. Alpha条件排序（选择性高的前置）
        alpha_conditions.sort_by_key(|c| std::cmp::Reverse(c.selectivity()));
        
        // 3. Beta条件连接顺序优化
        let join_order = self.optimize_join_order(&beta_conditions)?;
        
        // 4. 时序条件特殊处理
        let temporal_handlers = self.compile_temporal_conditions(&rule.conditions)?;
        
        Ok(CompiledRule {
            rule_id: rule.rule_id.clone(),
            priority: rule.priority,
            alpha_conditions,
            beta_join_order: join_order,
            temporal_handlers,
            actions: rule.actions.clone(),
        })
    }
    
    /// 条件树扁平化
    fn flatten_conditions(
        &self,
        node: &ConditionNode,
        alphas: &mut Vec<AlphaCondition>,
        betas: &mut Vec<BetaCondition>,
    ) -> Result<(), CompileError> {
        match node {
            ConditionNode::All { conditions } => {
                // AND条件：所有子条件都需要满足
                for child in conditions {
                    self.flatten_conditions(child, alphas, betas)?;
                }
                // 添加Beta连接节点
                if conditions.len() >= 2 {
                    betas.push(BetaCondition::AndJoin {
                        sources: conditions.len(),
                    });
                }
            }
            ConditionNode::Any { conditions } => {
                // OR条件：任一满足即可
                for child in conditions {
                    self.flatten_conditions(child, alphas, betas)?;
                }
                betas.push(BetaCondition::OrJoin {
                    sources: conditions.len(),
                });
            }
            ConditionNode::Not { condition } => {
                // NOT条件：存在性检查
                self.flatten_conditions(condition, alphas, betas)?;
                betas.push(BetaCondition::NotExists);
            }
            ConditionNode::Atomic { condition } => {
                // 原子条件 → Alpha条件
                alphas.push(self.compile_atomic_condition(condition)?);
            }
            ConditionNode::Temporal { temporal } => {
                // 时序条件特殊标记
                alphas.push(AlphaCondition::TemporalMarker {
                    condition: temporal.clone(),
                });
            }
        }
        Ok(())
    }
    
    /// 编译原子条件为Alpha条件
    fn compile_atomic_condition(
        &self,
        condition: &AtomicCondition,
    ) -> Result<AlphaCondition, CompileError> {
        // 解析JSON Path
        let field_path = self.parse_json_path(&condition.field)?;
        
        // 根据操作符生成对应的Alpha条件
        match condition.operator {
            Operator::Equals => Ok(AlphaCondition::FieldEquals {
                field: field_path,
                value: self.convert_value(&condition.value)?,
            }),
            Operator::Contains => Ok(AlphaCondition::FieldContains {
                field: field_path,
                substring: condition.value.as_str()
                    .ok_or(CompileError::InvalidValueType)?
                    .to_string(),
            }),
            Operator::Matches => {
                let pattern = condition.value.as_str()
                    .ok_or(CompileError::InvalidValueType)?;
                let regex = Regex::new(pattern)
                    .map_err(|e| CompileError::InvalidRegex(e.to_string()))?;
                Ok(AlphaCondition::FieldMatches {
                    field: field_path,
                    pattern: regex,
                })
            }
            // ... 其他操作符
            _ => Err(CompileError::UnsupportedOperator(condition.operator)),
        }
    }
    
    /// 优化Beta连接顺序（基于选择性估计）
    fn optimize_join_order(
        &self,
        conditions: &[BetaCondition],
    ) -> Result<Vec<BetaCondition>, CompileError> {
        // 使用动态规划或贪心算法优化连接顺序
        // 目标：最小化中间结果集大小
        
        let mut ordered = conditions.to_vec();
        
        // 简单启发式：等值连接优先
        ordered.sort_by_key(|c| match c {
            BetaCondition::EqualJoin { .. } => 0,
            BetaCondition::RangeJoin { .. } => 1,
            _ => 2,
        });
        
        Ok(ordered)
    }
}

/// 编译后的规则
pub struct CompiledRule {
    pub rule_id: String,
    pub priority: u8,
    pub alpha_conditions: Vec<AlphaCondition>,
    pub beta_join_order: Vec<BetaCondition>,
    pub temporal_handlers: Vec<TemporalHandler>,
    pub actions: Vec<Action>,
}
```

### 5.2 JSON Path解析

```rust
use jsonpath_rust::JsonPath;

/// JSON Path解析器
pub struct JsonPathParser;

impl JsonPathParser {
    /// 解析JSON Path字符串
    /// 
    /// 支持格式：
    /// - $.action.target_path
    /// - $.context.user.role
    /// - $.history[-1].result
    pub fn parse(path: &str) -> Result<JsonPath, ParseError> {
        JsonPath::parse(path)
            .map_err(|e| ParseError::InvalidJsonPath(e.to_string()))
    }
    
    /// 从事实对象提取值
    pub fn extract(fact: &Fact, path: &JsonPath) -> Option<FactValue> {
        // 将Fact转换为JSON Value，然后应用JSON Path
        let json_value = fact_to_json(fact);
        path.find(&json_value)
            .ok()
            .and_then(|v| json_to_fact_value(&v))
    }
}
```

## 6. 时序算子实现

### 6.1 时序数据库（循环缓冲区）

```rust
/// 时序事件存储 - 内存循环缓冲区
pub struct TemporalStore {
    /// 事件缓冲区（固定大小）
    buffer: ArrayDeque<Event, 10000>,
    /// 索引：group_key -> 事件ID列表
    index: DashMap<String, Vec<EventId>>,
    /// 窗口大小配置
    default_window: Duration,
}

impl TemporalStore {
    /// 添加事件
    pub fn add_event(&mut self, event: Event) {
        // 如果缓冲区满，移除最旧事件
        if self.buffer.is_full() {
            if let Some(oldest) = self.buffer.pop_front() {
                self.remove_from_index(&oldest);
            }
        }
        
        // 添加新事件
        let event_id = event.id;
        let group_key = self.compute_group_key(&event);
        
        self.buffer.push_back(event);
        self.index
            .entry(group_key)
            .or_insert_with(Vec::new)
            .push(event_id);
    }
    
    /// 查询最近N分钟内的事件数
    pub fn count_within(
        &self,
        window: Duration,
        group_by: &[String],
        context: &MatchContext,
    ) -> usize {
        let cutoff = Instant::now() - window;
        let group_key = self.compute_group_key_from_context(group_by, context);
        
        self.index
            .get(&group_key)
            .map(|event_ids| {
                event_ids.iter()
                    .filter(|id| {
                        self.get_event(**id)
                            .map(|e| e.timestamp >= cutoff)
                            .unwrap_or(false)
                    })
                    .count()
            })
            .unwrap_or(0)
    }
    
    /// 查询连续满足条件的次数
    pub fn consecutive_count(
        &self,
        condition: &Condition,
        group_by: &[String],
        context: &MatchContext,
    ) -> usize {
        let group_key = self.compute_group_key_from_context(group_by, context);
        
        let event_ids = self.index.get(&group_key)?;
        let mut count = 0;
        
        // 从最新事件向前遍历，统计连续满足条件的次数
        for id in event_ids.iter().rev() {
            if let Some(event) = self.get_event(*id) {
                if condition.evaluate(&event.fact) {
                    count += 1;
                } else {
                    break;
                }
            }
        }
        
        count
    }
}

/// 时序事件
#[derive(Debug, Clone)]
pub struct Event {
    pub id: EventId,
    pub timestamp: Instant,
    pub fact: Fact,
    pub session_id: Uuid,
}
```

## 7. 规则引擎整合

```rust
/// 规则引擎 - 对外接口
pub struct RuleEngine {
    /// RETE网络实例
    rete: RETEEngine,
    /// 规则编译器
    compiler: RuleCompiler,
    /// 时序存储
    temporal_store: TemporalStore,
    /// 已加载规则
    rules: HashMap<String, Rule>,
}

impl RuleEngine {
    /// 加载规则（支持热更新）
    pub fn load_rules(&mut self, rules: Vec<Rule>) -> Result<(), EngineError> {
        // 1. 验证规则语法
        for rule in &rules {
            self.validate_rule(rule)?;
        }
        
        // 2. 编译规则到RETE网络
        let mut compiled = Vec::new();
        for rule in &rules {
            compiled.push(self.compiler.compile(rule)?);
        }
        
        // 3. 原子性更新RETE网络
        self.rete.update_rules(compiled)?;
        
        // 4. 更新规则缓存
        for rule in rules {
            self.rules.insert(rule.rule_id.clone(), rule);
        }
        
        tracing::info!(rule_count = self.rules.len(), "规则加载完成");
        Ok(())
    }
    
    /// 执行规则匹配
    /// 
    /// 目标延迟：<5ms P99
    pub fn evaluate(&mut self, action: &NTAAction) -> EvaluationResult {
        let start = Instant::now();
        
        // 1. 转换为事实对象
        let fact = self.action_to_fact(action);
        
        // 2. 记录时序事件
        let event = Event {
            id: EventId::new(),
            timestamp: Instant::now(),
            fact: fact.clone(),
            session_id: action.session_id,
        };
        self.temporal_store.add_event(event);
        
        // 3. RETE网络匹配
        let rule_actions = self.rete.assert_fact(fact);
        
        // 4. 执行动作链
        let result = self.execute_actions(action, &rule_actions);
        
        let elapsed = start.elapsed();
        tracing::info!(
            action_id = ?action.action_id,
            matched_rules = rule_actions.len(),
            elapsed_us = elapsed.as_micros(),
            "规则评估完成"
        );
        
        result
    }
    
    fn execute_actions(
        &self,
        original: &NTAAction,
        actions: &[RuleAction],
    ) -> EvaluationResult {
        let mut status = ValidationStatus::Pass;
        let mut modifications = Vec::new();
        let mut requires_confirmation = false;
        
        for action in actions {
            match action {
                RuleAction::Pass => {}
                RuleAction::Block { reason } => {
                    status = ValidationStatus::Block;
                    modifications.push(ModificationRecord {
                        step: modifications.len() as u32 + 1,
                        modification_type: ModificationType::AddConstraint,
                        original_value: original.to_string(),
                        modified_value: format!("BLOCKED: {}", reason),
                        reason: reason.clone(),
                        rule_id: None,
                    });
                    break; // BLOCK后不再执行其他动作
                }
                RuleAction::Modify { transformations } => {
                    status = ValidationStatus::Modify;
                    // 应用变换...
                }
                RuleAction::Escalate { .. } => {
                    status = ValidationStatus::Escalate;
                }
                _ => {}
            }
        }
        
        EvaluationResult {
            status,
            original_action: original.clone(),
            modified_action: None, // TODO
            modifications,
            requires_confirmation,
        }
    }
}

/// 评估结果
pub struct EvaluationResult {
    pub status: ValidationStatus,
    pub original_action: NTAAction,
    pub modified_action: Option<NTAAction>,
    pub modifications: Vec<ModificationRecord>,
    pub requires_confirmation: bool,
}
```

## 8. 测试要求

### 8.1 规则编译测试

```rust
#[test]
fn test_rule_compilation() {
    let yaml = r#"
rule_id: "TEST-001"
name: "测试规则"
priority: 50
conditions:
  all:
    - atomic:
        field: "$.type"
        operator: equals
        value: "file_delete"
actions:
  - type: block
    reason: "测试阻断"
"#;

    let rule: Rule = serde_yaml::from_str(yaml).unwrap();
    let mut compiler = RuleCompiler::new();
    let compiled = compiler.compile(&rule).unwrap();
    
    assert_eq!(compiled.rule_id, "TEST-001");
    assert_eq!(compiled.priority, 50);
    assert_eq!(compiled.alpha_conditions.len(), 1);
}

#[test]
fn test_temporal_condition_count_within() {
    let mut store = TemporalStore::new();
    
    // 添加事件
    for i in 0..5 {
        store.add_event(create_test_event("user123", Instant::now()));
    }
    
    // 查询
    let count = store.count_within(Duration::from_secs(60), &["user_id"], &context);
    assert_eq!(count, 5);
}
```

## 9. 审查检查点

- [ ] DSL支持完整布尔逻辑（AND/OR/NOT）
- [ ] JSON Path解析符合RFC 9535标准
- [ ] 规则编译实现预编译（零运行时编译开销）
- [ ] 时序算子使用循环缓冲区（内存有界）
- [ ] 规则热更新通过WAL模式保证原子性
- [ ] 千级规则P99延迟 < 5ms
- [ ] 节点共享率 > 60%
- [ ] 无 `unwrap()`/`expect()` 生产代码

## 10. 输出位置

```
nta-enterprise/src/rule_engine/
├── lib.rs              # 模块导出
├── dsl.rs              # DSL类型定义 (RULE-001)
├── compiler.rs         # 规则编译器 (RULE-002)
├── operators.rs        # 条件算子实现 (RULE-003)
├── temporal.rs         # 时序算子实现 (RULE-004)
├── engine.rs           # 规则引擎整合 (RULE-005)
├── json_path.rs        # JSON Path解析
├── types.rs            # 公共类型
└── error.rs            # 错误类型
```

---

*步骤版本: v1.0*
*对应PDF: 执行方案.md 第1.1.2节*
