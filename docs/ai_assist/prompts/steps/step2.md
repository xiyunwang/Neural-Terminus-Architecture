# Step 2: 输入解析器 (Input Parser)

## 1. 步骤概览

| 属性 | 值 |
|:---|:---|
| **步骤ID** | STEP-002 |
| **步骤名称** | 输入解析器 |
| **目标** | 实现四层流水线输入验证与解析 |
| **PDF章节** | 第1.1.1节 "输入解析器（Input Parser）" |
| **交付位置** | `nta-enterprise/src/input_parser/` |
| **前置依赖** | Step 1 (核心类型定义) |
| **预计工时** | 6小时 |

## 2. 任务分解

| 任务ID | 前置依赖 | 输入上下文 | 输出交付物 | 技术约束 | 验证标准 | 预计工时 |
|:---|:---|:---|:---|:---|:---|:---|
| PARSER-001 | - | Step 1类型 | `parser.rs`模块结构 | 零unsafe | 编译通过 | 0.5h |
| PARSER-002 | PARSER-001 | PDF p1 JSON Schema | `schema_validator.rs` | 预编译验证计划 | <0.5ms P99 | 1.5h |
| PARSER-003 | PARSER-001 | PDF p1 MessagePack | `deserializer.rs` | 零拷贝解析 | <0.3ms P99 | 1h |
| PARSER-004 | PARSER-001 | PDF p1 HMAC-SHA256 | `signature_verifier.rs` | 恒定时间比较 | <0.2ms P99 | 1h |
| PARSER-005 | PARSER-001 | PDF p1 序列号 | `replay_checker.rs` | 单调递增检查 | <0.1ms P99 | 1h |
| PARSER-006 | PARSER-002~005 | 全部解析器 | `pipeline.rs` | 分层流水线 | 整体<2ms P99 | 1h |

### 依赖关系

```
PARSER-001 (模块结构)
    ├──→ PARSER-002 (Schema验证)
    ├──→ PARSER-003 (MessagePack反序列化)
    ├──→ PARSER-004 (HMAC签名验证)
    ├──→ PARSER-005 (防重放检查)
    └──→ PARSER-006 (流水线整合)
```

## 3. 四层流水线架构

```
┌─────────────────────────────────────────────────────────────────┐
│                        四层流水线架构                            │
├─────────────┬─────────────┬─────────────┬─────────────────────────┤
│  Layer 1    │  Layer 2    │  Layer 3    │  Layer 4               │
│ JSON Schema │ MessagePack │ HMAC-SHA256 │ 序列号防重放            │
│   验证      │  反序列化   │  签名验证   │   检查                 │
├─────────────┼─────────────┼─────────────┼─────────────────────────┤
│ 目标:<0.5ms │ 目标:<0.3ms │ 目标:<0.2ms │ 目标:<0.1ms            │
│ 技术:预编译 │ 技术:零拷贝 │ 技术:恒定   │ 技术:单调计数器         │
│     验证计划│     解析    │   时间比较  │                       │
└─────────────┴─────────────┴─────────────┴─────────────────────────┘
                              ↓
                        整体P99 < 2ms
```

## 4. 详细规范

### 4.1 输入消息格式

```rust
/// 验证器输入消息 - 来自神经节的请求
/// 
/// 协议格式：
/// | magic(2B) | version(1B) | request_id(8B) | timestamp(8B) | 
/// | payload_len(4B) | payload(var) | signature(32B) |
#[derive(Debug, Clone)]
pub struct ValidatorInput {
    /// 魔数 - 固定值0x4E54 ("NT")
    pub magic: u16,
    /// 协议版本 - 当前0x01
    pub version: u8,
    /// 请求ID - 单调递增序列号
    pub request_id: u64,
    /// Unix时间戳（毫秒）
    pub timestamp: u64,
    /// MessagePack编码的请求体
    pub payload: Bytes,
    /// HMAC-SHA256签名（32字节）
    pub signature: [u8; 32],
}
```

### 4.2 解析结果

```rust
/// 解析结果
pub enum ParseResult {
    /// 解析成功
    Success(NTARequest),
    /// 解析失败（含错误码）
    Failed(ParseError),
}

/// NTA请求体（payload反序列化后）
#[derive(Debug, Clone, Deserialize)]
pub struct NTARequest {
    pub session_id: Uuid,
    pub context: RequestContext,
    pub intent: IntentDescription,
    #[serde(with = "serde_bytes")]
    pub semantic_embedding: Vec<f32>,
    pub confidence_score: f32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RequestContext {
    pub user_id: String,
    pub process_name: String,
    pub working_directory: String,
    pub environment: HashMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct IntentDescription {
    pub action_type: String,
    pub operation: String,
    pub target_path: Option<String>,
    pub parameters: HashMap<String, serde_json::Value>,
    pub intent_description: String,
}
```

### 4.3 错误码定义

```rust
use thiserror::Error;

#[derive(Error, Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    // E01系列：输入格式错误
    #[error("E0101: JSON Schema验证失败 - {0}")]
    SchemaValidationFailed(&'static str),
    
    #[error("E0102: MessagePack解析错误")]
    MessagePackParseError,
    
    #[error("E0103: 必填字段缺失 - {0}")]
    MissingRequiredField(&'static str),
    
    #[error("E0104: 字段类型不匹配 - {0}")]
    TypeMismatch(&'static str),
    
    #[error("E0105: 字段长度超限 - {0}")]
    LengthExceeded(&'static str),
    
    // E02系列：签名验证失败
    #[error("E0201: HMAC签名不匹配")]
    HmacMismatch,
    
    #[error("E0202: 序列号异常（可能的重放攻击）")]
    SequenceNumberAnomaly,
    
    #[error("E0203: 密钥过期或轮换失败")]
    KeyExpired,
    
    // E05系列：通信超时（在解析阶段较少触发）
    #[error("E0501: 输入读取超时")]
    ReadTimeout,
}
```

## 5. 核心实现

### 5.1 JSON Schema验证层

```rust
use jsonschema::{JSONSchema, CompilationOptions};
use serde_json::Value;

pub struct SchemaValidator {
    /// 预编译的验证计划
    schema: JSONSchema,
}

impl SchemaValidator {
    /// 编译时预加载Schema（零运行时编译开销）
    pub fn new() -> Result<Self, SchemaError> {
        let schema_json = include_str!("../../rules/request_schema.json");
        let schema: Value = serde_json::from_str(schema_json)?;
        let compiled = JSONSchema::compile(&schema)
            .map_err(|e| SchemaError::CompilationFailed(e.to_string()))?;
        
        Ok(Self { schema: compiled })
    }
    
    /// 验证JSON数据（目标：<0.5ms）
    pub fn validate(&self, data: &Value) -> Result<(), ParseError> {
        let result = self.schema.validate(data);
        if let Err(errors) = result {
            let first_error = errors.into_iter().next()
                .map(|e| e.to_string())
                .unwrap_or_default();
            return Err(ParseError::SchemaValidationFailed(
                Box::leak(first_error.into_boxed_str())
            ));
        }
        Ok(())
    }
}
```

### 5.2 MessagePack反序列化层

```rust
use rmp_serde::Deserializer;
use serde::Deserialize;
use bytes::Bytes;

pub struct MessagePackDeserializer;

impl MessagePackDeserializer {
    /// 零拷贝反序列化（目标：<0.3ms）
    /// 
    /// 使用Bytes引用计数缓冲区，避免大型payload的堆内存复制
    pub fn deserialize<T>(data: &Bytes) -> Result<T, ParseError>
    where
        T: for<'de> Deserialize<'de>,
    {
        let mut deserializer = Deserializer::new(data.as_ref());
        T::deserialize(&mut deserializer)
            .map_err(|_| ParseError::MessagePackParseError)
    }
    
    /// 流式反序列化（用于超大payload）
    pub fn deserialize_streaming<T, R>(reader: R) -> Result<T, ParseError>
    where
        T: for<'de> Deserialize<'de>,
        R: std::io::Read,
    {
        let mut deserializer = Deserializer::new(reader);
        T::deserialize(&mut deserializer)
            .map_err(|_| ParseError::MessagePackParseError)
    }
}
```

### 5.3 HMAC-SHA256签名验证层

```rust
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

pub struct SignatureVerifier {
    /// 当前会话密钥
    session_key: [u8; 32],
    /// 密钥派生器
    key_derivation: Hkdf<Sha256>,
}

impl SignatureVerifier {
    /// 从主密钥派生会话密钥（支持每小时自动轮换）
    pub fn derive_session_key(&mut self, master_key: &[u8], salt: &[u8]) {
        use hkdf::Hkdf;
        
        let hkdf = Hkdf::<Sha256>::new(Some(salt), master_key);
        hkdf.expand(b"nta-validator-session", &mut self.session_key)
            .expect("32字节输出长度有效");
    }
    
    /// 验证HMAC签名（恒定时间比较，防时序攻击）
    /// 
    /// 目标延迟：<0.2ms
    pub fn verify(&self, data: &[u8], signature: &[u8; 32]) -> Result<(), ParseError> {
        let mut mac = HmacSha256::new_from_slice(&self.session_key)
            .map_err(|_| ParseError::KeyExpired)?;
        
        mac.update(data);
        let result = mac.finalize();
        let computed_signature = result.into_bytes();
        
        // 恒定时间比较（关键安全要求）
        if computed_signature.ct_eq(signature).into() {
            Ok(())
        } else {
            Err(ParseError::HmacMismatch)
        }
    }
}
```

### 5.4 序列号防重放检查层

```rust
use std::collections::HashMap;
use std::sync::Mutex;

pub struct ReplayChecker {
    /// 每个会话的最大已处理序列号
    /// 
    /// 使用DashMap实现无锁并发（生产环境）
    /// 此处使用Mutex简化示例
    session_sequences: Mutex<HashMap<Uuid, u64>>,
    /// 序列号跳跃阈值
    max_gap: u64,
}

impl ReplayChecker {
    pub fn new() -> Self {
        Self {
            session_sequences: Mutex::new(HashMap::new()),
            max_gap: 1000,
        }
    }
    
    /// 检查序列号（目标：<0.1ms）
    /// 
    /// 规则：
    /// 1. 序列号必须单调递增
    /// 2. 跳跃超过max_gap(1000)触发警告
    /// 3. 序列号回退(seq < max_seq)触发E0202错误
    pub fn check(&self, session_id: Uuid, seq: u64) -> Result<(), ParseError> {
        let mut sequences = self.session_sequences.lock().unwrap();
        let max_seq = sequences.get(&session_id).copied().unwrap_or(0);
        
        if seq < max_seq {
            // 序列号回退 - 可能的重放攻击
            return Err(ParseError::SequenceNumberAnomaly);
        }
        
        if seq - max_seq > self.max_gap {
            // 序列号跳跃过大 - 可能丢包或异常
            // 记录警告但允许通过（或根据策略拒绝）
            tracing::warn!("序列号跳跃: session={}, max={}, current={}", 
                session_id, max_seq, seq);
        }
        
        sequences.insert(session_id, seq);
        Ok(())
    }
}
```

### 5.5 流水线整合

```rust
/// 四层流水线解析器
pub struct InputParser {
    schema_validator: SchemaValidator,
    signature_verifier: SignatureVerifier,
    replay_checker: ReplayChecker,
}

impl InputParser {
    /// 执行完整解析流水线
    /// 
    /// 目标延迟：P99 < 2ms
    pub fn parse(&self, input: ValidatorInput) -> Result<NTARequest, ParseError> {
        let start = Instant::now();
        
        // Layer 1: 验证魔数和版本
        self.validate_header(&input)?;
        
        // Layer 2: HMAC签名验证
        let payload_bytes = input.payload.as_ref();
        self.signature_verifier.verify(payload_bytes, &input.signature)?;
        
        // Layer 3: MessagePack反序列化
        let request: NTARequest = 
            MessagePackDeserializer::deserialize(&input.payload)?;
        
        // Layer 4: JSON Schema验证（针对反序列化后的结构）
        let json_value = serde_json::to_value(&request)
            .map_err(|_| ParseError::MessagePackParseError)?;
        self.schema_validator.validate(&json_value)?;
        
        // Layer 5: 序列号防重放检查
        self.replay_checker.check(request.session_id, input.request_id)?;
        
        let elapsed = start.elapsed();
        tracing::info!(
            request_id = input.request_id,
            elapsed_us = elapsed.as_micros(),
            "输入解析完成"
        );
        
        Ok(request)
    }
    
    fn validate_header(&self, input: &ValidatorInput) -> Result<(), ParseError> {
        if input.magic != 0x4E54 {
            return Err(ParseError::SchemaValidationFailed("无效的魔数"));
        }
        if input.version != 0x01 {
            return Err(ParseError::SchemaValidationFailed("不支持的协议版本"));
        }
        Ok(())
    }
}
```

## 6. 性能优化要求

| 层级 | 目标延迟 | 优化技术 | 验证方法 |
|:---|:---|:---|:---|
| Schema验证 | <0.5ms | 预编译验证计划 | Criterion基准测试 |
| MessagePack反序列化 | <0.3ms | 零拷贝解析（Bytes） | Criterion基准测试 |
| HMAC验证 | <0.2ms | 恒定时间比较（subtle） | Criterion基准测试 |
| 序列号检查 | <0.1ms | 内存索引 | Criterion基准测试 |
| **整体P99** | **<2ms** | 分层流水线 | Locust 1000并发测试 |

## 7. 错误处理与降级

```rust
/// 解析失败时的处理策略
impl InputParser {
    /// 带超时的解析（防止资源耗尽攻击）
    pub async fn parse_with_timeout(
        &self,
        input: ValidatorInput,
        timeout: Duration,
    ) -> Result<NTARequest, ParseError> {
        tokio::time::timeout(timeout, async {
            // 在阻塞线程池中执行CPU密集型解析
            tokio::task::spawn_blocking(move || self.parse(input))
                .await
                .map_err(|_| ParseError::ReadTimeout)?
        })
        .await
        .map_err(|_| ParseError::ReadTimeout)?
    }
}
```

## 8. 测试要求

### 8.1 单元测试

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_header_validation() {
        let parser = InputParser::new();
        
        // 有效输入
        let valid = ValidatorInput {
            magic: 0x4E54,
            version: 0x01,
            ..Default::default()
        };
        assert!(parser.validate_header(&valid).is_ok());
        
        // 无效魔数
        let invalid_magic = ValidatorInput {
            magic: 0x1234,
            version: 0x01,
            ..Default::default()
        };
        assert!(parser.validate_header(&invalid_magic).is_err());
    }

    #[test]
    fn test_replay_detection() {
        let checker = ReplayChecker::new();
        let session = Uuid::new_v4();
        
        // 正常递增
        assert!(checker.check(session, 1).is_ok());
        assert!(checker.check(session, 2).is_ok());
        
        // 序列号回退 - 应触发错误
        assert!(matches!(
            checker.check(session, 1),
            Err(ParseError::SequenceNumberAnomaly)
        ));
    }

    #[test]
    fn test_hmac_constant_time() {
        // 验证恒定时间比较（通过时序测试）
        // 实际测试需要使用专用时序测量工具
    }
}
```

### 8.2 基准测试

```rust
use criterion::{black_box, criterion_group, criterion_main, Criterion};

fn bench_full_pipeline(c: &mut Criterion) {
    let parser = InputParser::new();
    let input = create_test_input();
    
    c.bench_function("input_parse_full_pipeline", |b| {
        b.iter(|| parser.parse(black_box(input.clone())))
    });
}

criterion_group!(benches, bench_full_pipeline);
criterion_main!(benches);
```

## 9. 审查检查点

完成代码后，请验证：

- [ ] 四层流水线架构完整实现
- [ ] JSON Schema使用预编译验证计划（非运行时编译）
- [ ] MessagePack反序列化使用`bytes::Bytes`零拷贝
- [ ] HMAC比较使用`subtle::ConstantTimeEq`恒定时间比较
- [ ] 序列号检查实现单调递增 + 跳跃阈值检测
- [ ] 错误码E0101-E0105, E0201-E0203完整覆盖
- [ ] 各层级延迟基准测试通过（Criterion）
- [ ] 无 `unwrap()`/`expect()` 生产代码
- [ ] 所有异步操作有超时控制

## 10. 输出位置

```
nta-enterprise/src/input_parser/
├── lib.rs              # 模块导出
├── mod.rs              # 流水线整合
├── schema_validator.rs # JSON Schema验证 (PARSER-002)
├── deserializer.rs     # MessagePack反序列化 (PARSER-003)
├── signature_verifier.rs # HMAC-SHA256验证 (PARSER-004)
├── replay_checker.rs   # 序列号防重放 (PARSER-005)
├── types.rs            # 输入输出类型定义
└── error.rs            # 错误类型定义
```

---

*步骤版本: v1.0*
*对应PDF: 执行方案.md 第1.1.1节*
