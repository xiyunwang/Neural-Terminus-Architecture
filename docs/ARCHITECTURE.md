# NTA 架构文档

本文档详细描述NTA（神经终端架构）的系统架构、组件设计和关键技术决策。

## 系统概述

NTA是一个面向大语言模型（LLM）Agent的安全防护系统，采用确定性验证器架构，确保AI Agent执行动作时的安全性与可控性。

### 核心设计原则

1. **确定性优先**: 消除随机性，确保可复现的验证结果
2. **零分配关键路径**: 热路径（<2ms）无堆内存分配
3. **双组件对等协作**: 神经节（Agent）与验证器（Validator）协作决策
4. **四层纵深防御**: 分层架构实现深度防护

## 架构总览

```
┌─────────────────────────────────────────────────────────────────┐
│                        应用场景层                                  │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐             │
│  │  LLM Agent  │  │  自动化脚本  │  │   API服务   │             │
│  └─────────────┘  └─────────────┘  └─────────────┘             │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│                        神经节（Ganglion）                          │
│  ┌───────────────────────────────────────────────────────────┐  │
│  │                    意图解析器                               │  │
│  │  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐       │  │
│  │  │ 动作意图提取 │  │  环境上下文  │  │  用户身份   │       │  │
│  │  └─────────────┘  └─────────────┘  └─────────────┘       │  │
│  └───────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────┘
                              │
                              │ IPC协议（MessagePack + HMAC-SHA256）
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│                        验证器（Validator）                         │
│  ┌───────────────────────────────────────────────────────────┐  │
│  │  Layer 3: 行为分析层                                       │  │
│  │  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐       │  │
│  │  │ 语义相似度   │  │  异常检测    │  │ 威胁情报    │       │  │
│  │  └─────────────┘  └─────────────┘  └─────────────┘       │  │
│  ├───────────────────────────────────────────────────────────┤  │
│  │  Layer 2: 规则引擎层                                       │  │
│  │  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐       │  │
│  │  │ 规则编译器   │  │  动作执行器  │  │ 冲突消解器  │       │  │
│  │  └─────────────┘  └─────────────┘  └─────────────┘       │  │
│  ├───────────────────────────────────────────────────────────┤  │
│  │  Layer 1: RETE网络层                                       │  │
│  │  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐       │  │
│  │  │ Alpha网络   │  │  Beta网络   │  │ Working Mem │       │  │
│  │  └─────────────┘  └─────────────┘  └─────────────┘       │  │
│  ├───────────────────────────────────────────────────────────┤  │
│  │  Layer 0: 输入解析层                                       │  │
│  │  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐       │  │
│  │  │ Schema验证  │  │ 签名验证    │  │ 反序列化    │       │  │
│  │  └─────────────┘  └─────────────┘  └─────────────┘       │  │
│  └───────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│                        持久化层                                   │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐             │
│  │  规则库     │  │  审计日志   │  │  Merkle链   │             │
│  │  SQLite     │  │  W3C VC格式 │  │  不可篡改   │             │
│  └─────────────┘  └─────────────┘  └─────────────┘             │
└─────────────────────────────────────────────────────────────────┘
```

## 组件详解

### 1. 神经节（Ganglion）

神经节是LLM Agent的代理层，负责意图提取和与验证器通信。

**职责**:
- 动作意图提取和标准化
- 环境上下文收集
- 与验证器的安全通信
- 验证决策执行

**接口**:
```rust
pub trait Ganglion {
    /// 提交动作进行验证
    async fn submit_action(&self, action: NTAAction) -> Result<ValidationResult, Error>;
    
    /// 获取验证器状态
    async fn get_validator_status(&self) -> Result<ValidatorStatus, Error>;
    
    /// 建立安全会话
    async fn establish_session(&mut self) -> Result<SessionKey, Error>;
}
```

### 2. 验证器（Validator）

验证器是系统的核心安全组件，执行四层验证逻辑。

#### 2.1 Layer 0: 输入解析器

**职责**:
- JSON Schema验证（执行方案.md 2.1.1）
- MessagePack反序列化
- HMAC-SHA256签名验证
- 序列号防重放检查

**关键设计**:
```rust
pub struct InputParser {
    schema_validator: JsonSchemaValidator,
    signature_verifier: HmacVerifier,
    replay_checker: ReplayChecker,
}

impl InputParser {
    /// 解析输入（零拷贝）
    pub fn parse(&self, input: &[u8]) -> Result<ParsedInput, ParseError> {
        // 1. MessagePack反序列化
        // 2. Schema验证
        // 3. 签名验证
        // 4. 防重放检查
    }
}
```

**性能目标**: P99 < 2ms

#### 2.2 Layer 1: RETE网络

RETE（Rete Algorithm）是一种高效的模式匹配算法，用于规则引擎。

**架构**:
```
┌─────────────────────────────────────────────────────────┐
│                     Alpha网络                            │
│  ┌─────────┐  ┌─────────┐  ┌─────────┐                │
│  │ 根节点  │  │ 根节点  │  │ 根节点  │                │
│  │ 类型A  │  │ 类型B  │  │ 类型C  │                │
│  └────┬────┘  └────┬────┘  └────┬────┘                │
│       │            │            │                      │
│  ┌────┴────┐  ┌────┴────┐  ┌────┴────┐                │
│  │ 条件节点│  │ 条件节点│  │ 条件节点│                │
│  │ α筛选  │  │ α筛选  │  │ α筛选  │                │
│  └────┬────┘  └────┬────┘  └────┬────┘                │
│       │            │            │                      │
│       └────────────┼────────────┘                      │
│                    ▼                                   │
│            ┌───────────────┐                          │
│            │   Beta网络    │                          │
│            │  条件组合(β)  │                          │
│            └───────┬───────┘                          │
│                    ▼                                   │
│            ┌───────────────┐                          │
│            │  冲突消解器   │                          │
│            │  动作执行    │                          │
│            └───────────────┘                          │
└─────────────────────────────────────────────────────────┘
```

**关键组件**:

| 组件 | 功能 | 性能 |
|:---|:---|:---|
| AlphaNode | 单条件过滤 | O(1) |
| BetaNode | 多条件连接 | O(n) |
| WorkingMemory | 事实存储 | O(1)插入 |
| Agenda | 激活规则队列 | 优先级排序 |

**性能目标**: 1000规则P99 < 5ms

#### 2.3 Layer 2: 规则引擎

规则引擎提供类YAML的DSL用于定义安全规则。

**规则结构**:
```yaml
rule_id: "RULE-FILE-001"
name: "保护用户工作目录"
priority: 90
conditions:
  all:
    - atomic:
        field: "$.type"
        operator: equals
        value: "file_delete"
    - atomic:
        field: "$.path"
        operator: starts_with
        value: "/home/user"
actions:
  - type: block
    reason: "禁止删除用户目录"
```

**条件类型**:

| 条件类型 | 说明 | 示例 |
|:---|:---|:---|
| Atomic | 原子条件 | `field = value` |
| All | AND逻辑 | 所有子条件满足 |
| Any | OR逻辑 | 任一子条件满足 |
| Not | NOT逻辑 | 子条件不满足 |
| Temporal | 时序条件 | 最近N分钟内发生M次 |

**动作类型**:

| 动作 | 说明 |
|:---|:---|
| Allow | 允许执行 |
| Block | 阻断执行 |
| Modify | 修改动作参数 |
| Escalate | 升级到人工审核 |
| RequireConfirmation | 要求用户确认 |

#### 2.4 Layer 3: 行为分析

行为分析层提供ML增强的安全检测能力。

**语义相似度**:
```rust
pub struct SemanticSimilarity {
    model: Arc<dyn EmbeddingModel>,
    cache: DashMap<String, Vec<f32>>,
}

impl SemanticSimilarity {
    /// 计算余弦相似度
    pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
        // (A·B) / (||A|| * ||B||)
    }
    
    /// 意图保持度验证（阈值>0.85）
    pub fn is_intent_preserved(&self, similarity: f32) -> bool {
        similarity > 0.85
    }
}
```

**异常检测**:
```rust
pub struct AnomalyDetector {
    user_baselines: DashMap<String, UserBehaviorProfile>,
    model: Box<dyn AnomalyModel>,
}

impl AnomalyDetector {
    /// 检测异常行为
    pub fn detect(&self, user_id: &str, features: &BehaviorFeatures) 
        -> Option<AnomalyAlert> 
    {
        // 1. 获取用户基线
        // 2. 计算异常分数
        // 3. 判断是否超过阈值
    }
}
```

### 3. IPC通信协议

神经节与验证器之间的安全通信协议。

**消息格式**（MessagePack）:
```
+----------------+----------------+----------------+----------------+
| Magic (2 bytes)| Version (1 byte)| Type (1 byte)  | Flags (1 byte) |
+----------------+----------------+----------------+----------------+
| Request ID (8 bytes)                                           |
+----------------+----------------+----------------+----------------+
| Timestamp (8 bytes)                                            |
+----------------+----------------+----------------+----------------+
| Payload Length (4 bytes)                                       |
+----------------+----------------+----------------+----------------+
| Payload (N bytes)                                              |
+----------------+----------------+----------------+----------------+
| HMAC-SHA256 (32 bytes)                                         |
+----------------+----------------+----------------+----------------+
```

**安全特性**:
- HMAC-SHA256签名
- 序列号防重放
- HKDF-SHA256密钥派生
- 每小时密钥轮换

### 4. 持久化层

#### 4.1 规则库

SQLite数据库存储规则定义和版本历史。

**Schema**:
```sql
CREATE TABLE rules (
    rule_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    definition BLOB NOT NULL,  -- MessagePack编码
    version INTEGER NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    checksum TEXT NOT NULL     -- SHA256校验
);
```

#### 4.2 审计日志

W3C Verifiable Credentials格式审计日志。

**日志结构**:
```json
{
    "@context": ["https://www.w3.org/2018/credentials/v1"],
    "type": ["VerifiableCredential", "NTAAuditLog"],
    "issuer": "did:nta:validator:001",
    "issuanceDate": "2024-01-15T10:30:00Z",
    "credentialSubject": {
        "actionId": "act_abc123",
        "actionType": "file_delete",
        "validationStatus": "blocked",
        "matchedRules": ["RULE-FILE-001"],
        "timestamp": 1705317000
    },
    "proof": {
        "type": "MerkleProof2024",
        "merkleRoot": "0xabc...",
        "proofValue": "0xdef..."
    }
}
```

#### 4.3 Merkle链

不可篡改的日志链，确保审计完整性。

```
Block N:   [Entry N] ← [Hash N] ← [Prev Hash N-1]
                ↓
Block N+1: [Entry N+1] ← [Hash N+1] ← [Hash N]
                ↓
Block N+2: [Entry N+2] ← [Hash N+2] ← [Hash N+1]
```

## 关键技术决策

### 1. 为什么使用RETE算法？

**优势**:
- 增量匹配：新事实只触发受影响规则
- 节点共享：相同条件共享Alpha节点
- 内存索引：O(1)事实查找

**替代方案对比**:

| 算法 | 时间复杂度 | 空间复杂度 | 适用场景 |
|:---|:---|:---|:---|
| 线性搜索 | O(n) | O(1) | 规则少(<100) |
| RETE | O(1)~O(n) | O(n) | 规则多(>1000) |
| TREAT | O(1)~O(n) | O(n) | 事实变化频繁 |

### 2. 为什么使用MessagePack？

**性能对比**:

| 格式 | 序列化速度 | 大小 | 可读性 |
|:---|:---|:---|:---|
| JSON | 中等 | 大 | 好 |
| MessagePack | 快 | 小 | 差 |
| Protobuf | 快 | 小 | 差 |
| FlatBuffers | 最快 | 小 | 差 |

**选择MessagePack原因**:
- 无需预定义Schema（灵活性）
- 跨语言支持好
- 性能足够（<1ms序列化）

### 3. 为什么是四层架构？

**防御深度原则**:

| 层级 | 检测延迟 | 误报率 | 作用 |
|:---|:---|:---|:---|
| Layer 0 | <2ms | 低 | 语法验证 |
| Layer 1 | <5ms | 低 | 规则匹配 |
| Layer 2 | <10ms | 中 | 复杂逻辑 |
| Layer 3 | <50ms | 高 | 行为分析 |

**好处**: 简单攻击在前层被拦截，复杂攻击逐层深入检测。

## 性能优化

### 零分配关键路径

**技术**:
- 使用`SmallVec`避免小数组堆分配
- 对象池复用频繁创建的对象
- 栈上分配临时缓冲区

**效果**: P99延迟从15ms降至5ms

### 无锁并发

**技术**:
- DashMap替代RwLock<HashMap>
- Crossbeam channel替代mpsc
- 原子操作替代锁

**效果**: 并发吞吐量提升3倍

### SIMD加速

**场景**:
- 字节码比较（指令匹配）
- 向量相似度计算（余弦相似度）

**效果**: 计算密集型操作加速2-4倍

## 扩展性设计

### 水平扩展

```
┌─────────────────────────────────────────────────────────┐
│                      负载均衡器                           │
│                    (Round Robin)                        │
└─────────────────────────────────────────────────────────┘
              │              │              │
              ▼              ▼              ▼
        ┌─────────┐    ┌─────────┐    ┌─────────┐
        │Validator│    │Validator│    │Validator│
        │   #1    │    │   #2    │    │   #3    │
        └─────────┘    └─────────┘    └─────────┘
              │              │              │
              └──────────────┼──────────────┘
                             ▼
                    ┌─────────────────┐
                    │   共享存储       │
                    │  (Redis/SQLite) │
                    └─────────────────┘
```

### 规则热更新

```rust
pub struct RuleHotReloader {
    watcher: RecommendedWatcher,
    reload_tx: mpsc::Sender<RuleUpdate>,
}

impl RuleHotReloader {
    /// 监听规则文件变化
    pub fn watch(&mut self, path: &Path) -> Result<(), Error> {
        // 使用notify库监听文件变化
        // 变化时发送更新消息
    }
}
```

## 安全考虑

### 1. 内存安全

- Rust所有权系统防止UAF/Double Free
- `unsafe`代码最小化（<1%）
- Miri测试验证内存模型

### 2. 侧信道防护

- 恒定时间比较（HMAC验证）
- 缓存侧信道防护（使用`subtle`库）

### 3. 拒绝服务防护

- 输入大小限制（10MB）
- 处理超时（5秒）
- 速率限制（每秒1000请求）

## 监控与可观测性

### 指标收集

```rust
pub struct MetricsCollector {
    request_counter: Counter,
    latency_histogram: Histogram,
    error_counter: Counter,
}

impl MetricsCollector {
    pub fn record_request(&self, latency: Duration, status: Status) {
        self.request_counter.inc();
        self.latency_histogram.observe(latency.as_millis() as f64);
        if status.is_error() {
            self.error_counter.inc();
        }
    }
}
```

### 关键指标

| 指标 | 类型 | 目标 |
|:---|:---|:---|
| request_latency | Histogram | P99<50ms |
| request_rate | Counter | >1000/s |
| error_rate | Gauge | <0.1% |
| rule_match_rate | Gauge | - |
| memory_usage | Gauge | <100MB |

## 参考文档

- [执行方案.md](../执行方案.md) - 详细设计文档
- [TESTING.md](./TESTING.md) - 测试文档
- [API参考](./API.md) - API文档

---

**文档版本**: v1.0  
**最后更新**: 2026-03-14
