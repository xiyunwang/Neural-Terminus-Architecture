# Step 1: 核心类型定义 (Shared Types)

## 1. 步骤概览

| 属性 | 值 |
|:---|:---|
| **步骤ID** | STEP-001 |
| **步骤名称** | 核心类型定义 |
| **目标** | 建立跨组件共享的基础数据结构 |
| **PDF章节** | 第2.1节 "核心数据结构定义" |
| **交付位置** | `nta-core-sdk/src/shared_types/` |
| **前置依赖** | 无（项目起点） |
| **预计工时** | 4小时 |

## 2. 任务分解

| 任务ID | 前置依赖 | 输入上下文 | 输出交付物 | 技术约束 | 验证标准 | 预计工时 |
|:---|:---|:---|:---|:---|:---|:---|
| TYPE-001 | - | PDF p2.1节 | `lib.rs` + `mod.rs` | Apache-2.0许可证头 | 模块结构正确 | 0.5h |
| TYPE-002 | TYPE-001 | PDF p2.1.1 | `action_schema.rs` | 派生Serialize/Deserialize | cargo build通过 | 1.5h |
| TYPE-003 | TYPE-001 | PDF p2.1.2 | `validation_result.rs` | 零拷贝设计 | cargo build通过 | 1h |
| TYPE-004 | TYPE-001 | PDF p2.1.3 | `audit_log.rs` | W3C VC格式 | cargo build通过 | 1h |

### 依赖关系

```
TYPE-001 (模块结构)
    ├──→ TYPE-002 (动作模式)
    ├──→ TYPE-003 (验证结果)
    └──→ TYPE-004 (审计日志)
```

## 3. 详细规范

### 3.1 NTAAction 结构体

```rust
/// NTA动作描述 - 神经节输出的结构化动作
/// 
/// 版本: 1
/// 用途: 跨组件传递用户意图的结构化表示
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NTAAction {
    /// 格式版本，当前为1
    pub version: u16,
    /// 全局唯一标识 (UUID v7 - 时间排序)
    pub action_id: Uuid,
    /// 创建时间戳（毫秒级Unix时间戳）
    pub timestamp: u64,
    /// 所属会话ID
    pub session_id: Uuid,
    /// 复合动作组件列表
    pub components: Vec<ActionComponent>,
    /// 语义特征指纹
    pub semantic_fingerprint: SemanticFingerprint,
}
```

### 3.2 ActionComponent 结构体

```rust
/// 动作组件 - 复合动作的单个原子操作
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionComponent {
    /// 组件序号，用于排序执行
    pub component_id: u32,
    /// 组件类型枚举
    pub component_type: ComponentType,
    /// 类型特定的参数集合
    pub parameters: HashMap<String, Value>,
    /// 附加元数据
    pub metadata: ComponentMetadata,
    /// 风险标记列表
    pub risk_indicators: Vec<RiskIndicator>,
}

/// 组件类型枚举 - 完整操作空间定义
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "params")]
pub enum ComponentType {
    /// 文件读取
    FileRead { path: PathBuf, offset: Option<u64>, limit: Option<u64> },
    /// 文件写入
    FileWrite { path: PathBuf, content_hash: [u8; 32], append: bool },
    /// 文件删除
    FileDelete { path: PathBuf, recursive: bool, permanent: bool },
    /// 文件移动/重命名
    FileMove { source: PathBuf, destination: PathBuf },
    /// HTTP网络请求
    NetworkHttp { url: Url, method: HttpMethod, headers: HeaderMap },
    /// Socket网络连接
    NetworkSocket { address: SocketAddr, protocol: TransportProtocol },
    /// 命令执行
    CommandExec { command: String, args: Vec<String>, env: HashMap<String, String> },
    /// 数据库查询
    DatabaseQuery { connection_string: String, query_type: QueryType, sql: Option<String> },
}
```

### 3.3 SemanticFingerprint 结构体

```rust
/// 语义特征指纹 - 用于意图相似度计算
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SemanticFingerprint {
    /// SHA-256意图摘要（用于快速比较）
    pub intent_hash: [u8; 32],
    /// 384维语义嵌入向量
    pub embedding_vector: Vec<f32>,
    /// 相似度判断阈值
    pub similarity_threshold: f32,
}

impl SemanticFingerprint {
    /// 计算与另一个指纹的余弦相似度
    pub fn cosine_similarity(&self, other: &Self) -> f32 {
        // 实现要求：O(n)复杂度，n=384
        todo!()
    }
}
```

### 3.4 ValidationResult 结构体

```rust
/// 验证结果 - 验证器输出
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationResult {
    /// 验证状态
    pub status: ValidationStatus,
    /// 原始动作副本
    pub original_action: NTAAction,
    /// 修正后动作（当status为Modify时）
    pub modified_action: Option<NTAAction>,
    /// 决策置信度 (0.0-1.0)
    pub confidence_score: f32,
    /// 修正轨迹记录
    pub modification_chain: Vec<ModificationRecord>,
    /// 是否需要人工复核
    pub human_review_flag: bool,
    /// 审计元数据
    pub audit_metadata: AuditMetadata,
}

/// 验证状态枚举
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum ValidationStatus {
    /// 通过 - 直接执行原始动作
    Pass = 0x01,
    /// 修正 - 执行修正后动作
    Modify = 0x02,
    /// 拒绝 - 阻止执行
    Block = 0x03,
    /// 升级 - 转人工审核
    Escalate = 0x04,
}
```

### 3.5 ModificationRecord 结构体

```rust
/// 修改记录 - 追踪每次修正
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModificationRecord {
    /// 修正步骤序号（从1开始）
    pub step: u32,
    /// 修正类型
    pub modification_type: ModificationType,
    /// 原始值（JSON序列化）
    pub original_value: String,
    /// 修正后值（JSON序列化）
    pub modified_value: String,
    /// 修正理由
    pub reason: String,
    /// 触发的规则ID（如有）
    pub rule_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ModificationType {
    PathRewrite,      // 路径重写（如删除→移至回收站）
    ParameterChange,  // 参数变更
    OperationReplace, // 操作替换
    AddConstraint,    // 添加约束
    RequireConfirm,   // 要求确认
}
```

### 3.6 AuditMetadata 结构体

```rust
/// 审计元数据
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditMetadata {
    /// 验证器版本（语义版本）
    pub validator_version: String,
    /// 匹配的规则列表
    pub rule_ids_matched: Vec<String>,
    /// 处理耗时（毫秒）
    pub processing_time_ms: f64,
    /// 完成时间戳
    pub timestamp: u64,
    /// 验证器实例标识
    pub validator_instance_id: Uuid,
}
```

### 3.7 审计日志格式 (W3C Verifiable Credentials)

```rust
/// NTA审计日志 - W3C Verifiable Credentials格式
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NTAAuditLog {
    /// @context - 固定上下文数组
    #[serde(rename = "@context")]
    pub context: Vec<String>,
    /// 日志ID (UUID)
    pub id: String,
    /// 类型声明
    #[serde(rename = "type")]
    pub log_type: Vec<String>,
    /// 签发者（验证器实例DID）
    pub issuer: String,
    /// 签发时间 (ISO 8601)
    pub issuance_date: String,
    /// 凭证主题（核心审计内容）
    pub credential_subject: CredentialSubject,
    /// 数字签名证明
    pub proof: Proof,
    /// 前一条日志哈希（Merkle链）
    pub previous_log_hash: Option<String>,
}

pub struct CredentialSubject {
    pub session_id: String,
    pub request: RequestSummary,
    pub decision: DecisionSummary,
    pub rules_matched: Vec<String>,
    pub processing_time_ms: f64,
}

pub struct Proof {
    #[serde(rename = "type")]
    pub proof_type: String,  // "Ed25519Signature2020"
    pub created: String,
    pub proof_purpose: String,
    pub verification_method: String,
    pub proof_value: String,
}
```

## 4. 技术约束

### 4.1 序列化要求

| 格式 | 用途 | 实现 |
|:---|:---|:---|
| JSON | 人机可读、配置存储 | serde_json |
| MessagePack | IPC通信（高效二进制） | rmp-serde |
| YAML | 规则库配置 | serde_yaml |

### 4.2 性能约束

```rust
// 约束1: NTAAction序列化后大小 < 10KB
assert!(serialized.len() <= 10_240);

// 约束2: SemanticFingerprint.embedding_vector 固定384维
assert_eq!(fingerprint.embedding_vector.len(), 384);

// 约束3: ModificationChain最大长度限制（防止无限修正）
const MAX_MODIFICATION_CHAIN: usize = 10;
```

### 4.3 确定性要求

- 所有字段必须实现 `PartialEq` 和 `Eq`
- 禁止使用 `HashMap` 作为序列化后的主要结构（使用 `BTreeMap` 或 `Vec`）
- `timestamp` 由调用方传入，类型内部不调用 `SystemTime::now()`

## 5. 错误处理

```rust
use thiserror::Error;

#[derive(Error, Debug)]
pub enum TypeError {
    #[error("无效的语义向量维度: 期望384, 实际{0}")]
    InvalidEmbeddingDimension(usize),
    
    #[error("动作序列化失败: {0}")]
    SerializationFailed(String),
    
    #[error("无效的UUID格式: {0}")]
    InvalidUuid(String),
    
    #[error("修正链超出最大长度: {0}")]
    ModificationChainTooLong(usize),
}
```

## 6. 测试要求

### 6.1 单元测试覆盖

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_action_serialization_roundtrip() {
        // 验证序列化→反序列化一致性
    }

    #[test]
    fn test_validation_status_encoding() {
        // 验证状态码与0x01-0x04映射正确
        assert_eq!(ValidationStatus::Pass as u8, 0x01);
        assert_eq!(ValidationStatus::Modify as u8, 0x02);
        assert_eq!(ValidationStatus::Block as u8, 0x03);
        assert_eq!(ValidationStatus::Escalate as u8, 0x04);
    }

    #[test]
    fn test_cosine_similarity_calculation() {
        // 验证余弦相似度计算正确性
        let fp1 = SemanticFingerprint {
            intent_hash: [0u8; 32],
            embedding_vector: vec![1.0, 0.0, 0.0], // 简化为3维测试
            similarity_threshold: 0.85,
        };
        let fp2 = SemanticFingerprint {
            intent_hash: [0u8; 32],
            embedding_vector: vec![0.0, 1.0, 0.0],
            similarity_threshold: 0.85,
        };
        assert!((fp1.cosine_similarity(&fp2) - 0.0).abs() < 0.001);
    }
}
```

## 7. 审查检查点

完成代码后，请验证：

- [ ] 所有结构体实现 `Serialize + Deserialize`
- [ ] 所有公共API有文档注释（`///`）
- [ ] `ValidationStatus` 枚举值与PDF 1.3.1节一致（0x01-0x04）
- [ ] `SemanticFingerprint.embedding_vector` 维度可配置（默认384）
- [ ] 审计日志格式符合W3C VC标准
- [ ] 无 `unwrap()`/`expect()` 调用（仅测试除外）
- [ ] 所有枚举使用 `#[repr(u8)]` 确保确定性编码

## 8. 输出位置

```
nta-core-sdk/src/shared_types/
├── lib.rs              # 模块导出
├── mod.rs              # 子模块组织
├── action_schema.rs    # NTAAction, ActionComponent, ComponentType
├── validation_result.rs # ValidationResult, ValidationStatus
├── modification.rs     # ModificationRecord, ModificationType
├── audit_log.rs        # NTAAuditLog, CredentialSubject, Proof
└── semantic.rs         # SemanticFingerprint
```

---

*步骤版本: v1.0*
*对应PDF: 执行方案.md 第2.1节*
