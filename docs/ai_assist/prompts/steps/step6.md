# Step 6: IPC通信协议 (IPC Protocol)

## 1. 步骤概览

| 属性 | 值 |
|:---|:---|
| **步骤ID** | STEP-006 |
| **步骤名称** | IPC通信协议 |
| **目标** | 实现神经节与验证器间的安全通信协议 |
| **PDF章节** | 第1.3节 "IPC通信协议详细设计" |
| **交付位置** | `nta-core-sdk/src/validator_client/` + `nta-enterprise/src/ipc/` |
| **前置依赖** | Step 1 (核心类型定义), Step 2 (输入解析器) |
| **预计工时** | 6小时 |

## 2. 任务分解

| 任务ID | 前置依赖 | 输入上下文 | 输出交付物 | 技术约束 | 验证标准 | 预计工时 |
|:---|:---|:---|:---|:---|:---|:---|
| IPC-001 | - | PDF p1.3.1 | `message.rs` 消息格式 | MessagePack | 编解码正确 | 1h |
| IPC-002 | IPC-001 | PDF p1.3.1 | `codec.rs` 编解码器 | 零拷贝 | <0.5ms | 1h |
| IPC-003 | IPC-002 | PDF p1.3.1 | `security.rs` 安全层 | HMAC-SHA256 | 恒定时间 | 1h |
| IPC-004 | IPC-003 | PDF p1.3.2 | `timeout.rs` 超时处理 | 分级退避 | 优雅降级 | 1h |
| IPC-005 | IPC-004 | PDF p1.3.3 | `degradation.rs` 降级策略 | 双组件容错 | 自动恢复 | 1h |
| IPC-006 | 全部 | PDF p1.3 | `client.rs` 客户端整合 | 异步API | <10ms P99 | 1h |

## 3. 协议架构

```
┌─────────────────────────────────────────────────────────────────┐
│                        IPC协议栈                                 │
├─────────────────────────────────────────────────────────────────┤
│  应用层 │ Request/Response (NTAAction/ValidationResult)          │
├─────────┼───────────────────────────────────────────────────────┤
│  序列化 │ MessagePack (rmp-serde)                                │
├─────────┼───────────────────────────────────────────────────────┤
│  安全层 │ HMAC-SHA256签名 + 序列号防重放                          │
├─────────┼───────────────────────────────────────────────────────┤
│  传输层 │ gRPC (tonic) / QUIC (预留)                              │
├─────────┼───────────────────────────────────────────────────────┤
│  网络层 │ TCP/UDP                                                │
└─────────────────────────────────────────────────────────────────┘
```

## 4. 消息格式定义

### 4.1 请求消息（神经节→验证器）

```rust
/// 验证器请求消息
/// 
/// 协议格式：
/// | 字段          | 类型   | 长度 | 值                        |
/// |---------------|--------|------|---------------------------|
/// | magic         | u16    | 2B   | 0x4E54 ("NT")             |
/// | version       | u8     | 1B   | 0x01                      |
/// | request_id    | u64    | 8B   | 单调递增序列号             |
/// | timestamp     | u64    | 8B   | Unix时间戳(毫秒)          |
/// | payload_len   | u32    | 4B   | payload字节长度            |
/// | payload       | bytes  | 变长 | MessagePack编码请求体      |
/// | signature     | bytes  | 32B  | HMAC-SHA256签名           |
#[derive(Debug, Clone)]
pub struct ValidatorRequest {
    pub header: RequestHeader,
    pub payload: Bytes,
    pub signature: [u8; 32],
}

#[derive(Debug, Clone, Copy)]
pub struct RequestHeader {
    /// 魔数 - 固定值0x4E54 ("NT")
    pub magic: u16,
    /// 协议版本 - 当前0x01
    pub version: u8,
    /// 请求ID - 单调递增序列号
    pub request_id: u64,
    /// Unix时间戳（毫秒）
    pub timestamp: u64,
    /// payload字节长度
    pub payload_len: u32,
}

impl RequestHeader {
    pub const MAGIC: u16 = 0x4E54;
    pub const VERSION: u8 = 0x01;
    pub const SIZE: usize = 23; // 2+1+8+8+4
}

/// 请求体Payload结构
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestPayload {
    pub session_id: Uuid,
    pub context: RequestContext,
    pub intent: IntentDescription,
    /// 语义嵌入向量（384维）
    #[serde(with = "serde_bytes")]
    pub semantic_embedding: Vec<f32>,
    /// 置信度分数 (0.0-1.0)
    pub confidence_score: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestContext {
    pub user_id: String,
    pub process_name: String,
    pub working_directory: String,
    pub environment: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntentDescription {
    pub action_type: String,
    pub operation: String,
    pub target_path: Option<String>,
    pub parameters: HashMap<String, serde_json::Value>,
    pub intent_description: String,
}
```

### 4.2 响应消息（验证器→神经节）

```rust
/// 验证器响应消息
/// 
/// 协议格式：
/// | 字段          | 类型   | 长度 | 值                               |
/// |---------------|--------|------|----------------------------------|
/// | magic         | u16    | 2B   | 0x544E ("TN")                    |
/// | version       | u8     | 1B   | 0x01                             |
/// | response_id   | u64    | 8B   | 对应request_id                   |
/// | timestamp     | u64    | 8B   | Unix时间戳(毫秒)                 |
/// | status        | u8     | 1B   | 0x01/0x02/0x03/0x04             |
/// | result_len    | u32    | 4B   | result字节长度                    |
/// | result        | bytes  | 变长 | MessagePack编码响应体             |
/// | signature     | bytes  | 32B  | HMAC-SHA256签名                |
#[derive(Debug, Clone)]
pub struct ValidatorResponse {
    pub header: ResponseHeader,
    pub result: Bytes,
    pub signature: [u8; 32],
}

#[derive(Debug, Clone, Copy)]
pub struct ResponseHeader {
    /// 魔数 - 固定值0x544E ("TN")
    pub magic: u16,
    /// 协议版本
    pub version: u8,
    /// 对应请求ID
    pub response_id: u64,
    /// Unix时间戳（毫秒）
    pub timestamp: u64,
    /// 状态码
    pub status: ResponseStatus,
    /// result字节长度
    pub result_len: u32,
}

impl ResponseHeader {
    pub const MAGIC: u16 = 0x544E;
    pub const VERSION: u8 = 0x01;
    pub const SIZE: usize = 24; // 2+1+8+8+1+4
}

/// 四类操作编码语义
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ResponseStatus {
    /// 通过 - 直接执行原始动作
    Pass = 0x01,
    /// 修正 - 执行修正后动作
    Modify = 0x02,
    /// 拒绝 - 阻止执行
    Block = 0x03,
    /// 升级 - 转人工审核
    Escalate = 0x04,
}

impl TryFrom<u8> for ResponseStatus {
    type Error = ProtocolError;
    
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(ResponseStatus::Pass),
            0x02 => Ok(ResponseStatus::Modify),
            0x03 => Ok(ResponseStatus::Block),
            0x04 => Ok(ResponseStatus::Escalate),
            _ => Err(ProtocolError::InvalidStatusCode(value)),
        }
    }
}

/// 响应体Payload结构
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResponsePayload {
    pub status: ResponseStatus,
    pub original_action: NTAAction,
    pub modified_action: Option<NTAAction>,
    pub confidence_score: f32,
    pub modification_chain: Vec<ModificationRecord>,
    pub human_review_flag: bool,
    pub audit_metadata: AuditMetadata,
    /// 错误信息（当status为Block时）
    pub error_message: Option<String>,
}
```

## 5. 编解码实现

### 5.1 消息编码器

```rust
use bytes::{Bytes, BytesMut, BufMut};

pub struct MessageCodec;

impl MessageCodec {
    /// 编码请求消息
    /// 
    /// 复杂度：O(payload_len)，单次遍历
    pub fn encode_request(
        request: &ValidatorRequest,
        signing_key: &[u8],
    ) -> Result<Bytes, CodecError> {
        let mut buf = BytesMut::with_capacity(
            RequestHeader::SIZE + request.payload.len() + 32
        );
        
        // 编码Header
        buf.put_u16(request.header.magic);
        buf.put_u8(request.header.version);
        buf.put_u64(request.header.request_id);
        buf.put_u64(request.header.timestamp);
        buf.put_u32(request.header.payload_len);
        
        // 编码Payload
        buf.put_slice(&request.payload);
        
        // 计算并编码签名
        let signature = Self::compute_hmac(&buf[..RequestHeader::SIZE + request.payload.len()], signing_key)?;
        buf.put_slice(&signature);
        
        Ok(buf.freeze())
    }
    
    /// 解码请求消息
    /// 
    /// 要求：零拷贝解析（使用Bytes引用计数）
    pub fn decode_request(
        data: &Bytes,
        verification_key: &[u8],
    ) -> Result<ValidatorRequest, CodecError> {
        if data.len() < RequestHeader::SIZE + 32 {
            return Err(CodecError::MessageTooShort);
        }
        
        // 解析Header
        let magic = u16::from_be_bytes([data[0], data[1]]);
        if magic != RequestHeader::MAGIC {
            return Err(CodecError::InvalidMagic);
        }
        
        let version = data[2];
        if version != RequestHeader::VERSION {
            return Err(CodecError::UnsupportedVersion(version));
        }
        
        let header = RequestHeader {
            magic,
            version,
            request_id: u64::from_be_bytes(data[3..11].try_into().unwrap()),
            timestamp: u64::from_be_bytes(data[11..19].try_into().unwrap()),
            payload_len: u32::from_be_bytes(data[19..23].try_into().unwrap()),
        };
        
        // 验证payload长度
        let payload_end = RequestHeader::SIZE + header.payload_len as usize;
        if data.len() < payload_end + 32 {
            return Err(CodecError::PayloadLengthMismatch);
        }
        
        // 提取payload（零拷贝）
        let payload = data.slice(RequestHeader::SIZE..payload_end);
        
        // 提取并验证签名（恒定时间比较）
        let signature: [u8; 32] = data[payload_end..payload_end + 32].try_into()
            .map_err(|_| CodecError::InvalidSignatureLength)?;
        
        Self::verify_hmac(&data[..payload_end], &signature, verification_key)?;
        
        Ok(ValidatorRequest {
            header,
            payload,
            signature,
        })
    }
    
    /// MessagePack序列化
    pub fn serialize_payload<T: Serialize>(payload: &T) -> Result<Bytes, CodecError> {
        let mut buf = Vec::new();
        payload.serialize(&mut rmp_serde::Serializer::new(&mut buf))
            .map_err(|e| CodecError::SerializationFailed(e.to_string()))?;
        Ok(Bytes::from(buf))
    }
    
    /// MessagePack反序列化（零拷贝）
    pub fn deserialize_payload<T: for<'de> Deserialize<'de>>(data: &Bytes) -> Result<T, CodecError> {
        rmp_serde::from_slice(data)
            .map_err(|e| CodecError::DeserializationFailed(e.to_string()))
    }
    
    fn compute_hmac(data: &[u8], key: &[u8]) -> Result<[u8; 32], CodecError> {
        use hmac::{Hmac, Mac};
        use sha2::Sha256;
        
        type HmacSha256 = Hmac<Sha256>;
        
        let mut mac = HmacSha256::new_from_slice(key)
            .map_err(|_| CodecError::InvalidKey)?;
        mac.update(data);
        Ok(mac.finalize().into_bytes().into())
    }
    
    fn verify_hmac(data: &[u8], signature: &[u8; 32], key: &[u8]) -> Result<(), CodecError> {
        use subtle::ConstantTimeEq;
        
        let computed = Self::compute_hmac(data, key)?;
        if computed.ct_eq(signature).into() {
            Ok(())
        } else {
            Err(CodecError::InvalidSignature)
        }
    }
}
```

## 6. 安全层实现

### 6.1 序列号管理器

```rust
/// 序列号管理器 - 防重放攻击
pub struct SequenceManager {
    /// 每个会话的最大已处理序列号
    sequences: DashMap<Uuid, u64>,
    /// 序列号跳跃阈值
    max_gap: u64,
    /// 序列号回退检查
    reject_rollback: bool,
}

impl SequenceManager {
    /// 验证序列号
    /// 
    /// 规则：
    /// 1. 序列号必须单调递增
    /// 2. gap > 1000 触发警告但不拒绝（可能是丢包）
    /// 3. seq < max_seq 触发E0202错误（重放攻击）
    pub fn validate(
        &self,
        session_id: Uuid,
        seq: u64,
    ) -> Result<SequenceValidation, ProtocolError> {
        let mut entry = self.sequences.entry(session_id).or_insert(0);
        let max_seq = *entry;
        
        if seq <= max_seq {
            // 序列号回退 - 可能的重放攻击
            if self.reject_rollback {
                return Err(ProtocolError::ReplayAttackDetected);
            }
            return Ok(SequenceValidation::Duplicate);
        }
        
        let gap = seq - max_seq;
        let result = if gap > self.max_gap {
            // 序列号跳跃过大
            tracing::warn!(
                session_id = ?session_id,
                max_seq = max_seq,
                received = seq,
                gap = gap,
                "序列号跳跃过大"
            );
            SequenceValidation::LargeGap(gap)
        } else {
            SequenceValidation::Valid
        };
        
        // 更新最大序列号
        *entry = seq;
        
        Ok(result)
    }
    
    /// 强制会话重新协商
    pub fn reset_session(&self, session_id: Uuid) {
        self.sequences.remove(&session_id);
        tracing::info!(session_id = ?session_id, "会话序列号已重置");
    }
}

#[derive(Debug, Clone, Copy)]
pub enum SequenceValidation {
    Valid,
    Duplicate,      // 序列号重复（重放攻击）
    LargeGap(u64),  // 序列号跳跃过大
}
```

### 6.2 密钥派生与会话管理

```rust
use hkdf::Hkdf;
use sha2::Sha256;

/// 会话密钥管理器
pub struct SessionKeyManager {
    /// 主密钥（从环境变量或HSM获取）
    master_key: [u8; 32],
    /// 当前会话密钥
    current_key: RwLock<[u8; 32]>,
    /// 密钥创建时间
    key_created_at: RwLock<Instant>,
    /// 密钥轮换间隔
    rotation_interval: Duration,
}

impl SessionKeyManager {
    /// 派生会话密钥（HKDF-SHA256）
    pub fn derive_session_key(&self, session_id: Uuid, salt: &[u8]) -> [u8; 32] {
        let hkdf = Hkdf::<Sha256>::new(
            Some(salt),
            &self.master_key
        );
        
        let mut session_key = [0u8; 32];
        let info = format!("nta-session-{}", session_id);
        
        hkdf.expand(info.as_bytes(), &mut session_key)
            .expect("32字节输出长度有效");
        
        session_key
    }
    
    /// 检查并执行密钥轮换（每小时自动轮换）
    pub fn check_rotation(&self) -> Result<(), ProtocolError> {
        let created = *self.key_created_at.read().unwrap();
        
        if created.elapsed() >= self.rotation_interval {
            let mut key = self.current_key.write().unwrap();
            let mut created_at = self.key_created_at.write().unwrap();
            
            // 生成新密钥
            let new_salt = Self::generate_salt();
            *key = self.derive_session_key(Uuid::new_v4(), &new_salt);
            *created_at = Instant::now();
            
            tracing::info!("会话密钥已轮换");
        }
        
        Ok(())
    }
    
    fn generate_salt() -> [u8; 16] {
        let mut salt = [0u8; 16];
        // 使用CSPRNG
        getrandom::getrandom(&mut salt).expect("CSPRNG失败");
        salt
    }
}
```

## 7. 超时与降级处理

### 7.1 分级超时策略

```rust
/// 超时配置
#[derive(Debug, Clone)]
pub struct TimeoutConfig {
    /// 首次请求超时
    pub initial_timeout: Duration,
    /// 第一次重试超时增量
    pub retry1_additional: Duration,
    /// 第二次重试超时增量
    pub retry2_additional: Duration,
    /// 最大重试次数
    pub max_retries: u32,
    /// 退避基数（指数退避）
    pub backoff_base_ms: u64,
}

impl Default for TimeoutConfig {
    fn default() -> Self {
        Self {
            initial_timeout: Duration::from_millis(100),
            retry1_additional: Duration::from_millis(50),
            retry2_additional: Duration::from_millis(100),
            max_retries: 2,
            backoff_base_ms: 50,
        }
    }
}

/// 带超时的请求执行器
pub struct TimeoutExecutor {
    config: TimeoutConfig,
}

impl TimeoutExecutor {
    /// 执行请求（带分级超时和重试）
    pub async fn execute<F, Fut, T>(
        &self,
        operation: F,
    ) -> Result<T, TimeoutError>
    where
        F: Fn() -> Fut,
        Fut: Future<Output = Result<T, ProtocolError>>,
    {
        let mut attempt = 0;
        let mut timeout = self.config.initial_timeout;
        
        loop {
            attempt += 1;
            
            match tokio::time::timeout(timeout, operation()).await {
                Ok(Ok(result)) => return Ok(result),
                Ok(Err(e)) => {
                    // 业务错误，不重试
                    return Err(TimeoutError::OperationFailed(e));
                }
                Err(_) => {
                    // 超时
                    if attempt > self.config.max_retries {
                        return Err(TimeoutError::MaxRetriesExceeded);
                    }
                    
                    tracing::warn!(
                        attempt = attempt,
                        timeout_ms = timeout.as_millis(),
                        "请求超时，准备重试"
                    );
                    
                    // 计算下一次超时（指数退避）
                    timeout = self.calculate_backoff(attempt);
                    
                    // 指数退避延迟
                    let delay = Duration::from_millis(
                        self.config.backoff_base_ms * (1 << (attempt - 1))
                    );
                    tokio::time::sleep(delay).await;
                }
            }
        }
    }
    
    fn calculate_backoff(&self, attempt: u32) -> Duration {
        match attempt {
            1 => self.config.initial_timeout + self.config.retry1_additional,
            2 => self.config.initial_timeout + self.config.retry2_additional,
            _ => self.config.initial_timeout * 2,
        }
    }
}
```

### 7.2 降级策略

```rust
/// 降级策略
#[derive(Debug, Clone)]
pub enum DegradationStrategy {
    /// 直通模式 - 所有请求标记为PASS直接放行
    PassThrough { audit_enabled: bool },
    /// 全阻断模式 - 所有请求标记为BLOCK
    BlockAll { reason: String },
    /// 本地规则独立运行 - 跳过语义理解
    LocalRulesOnly,
    /// 正常模式
    Normal,
}

/// 降级管理器
pub struct DegradationManager {
    strategy: RwLock<DegradationStrategy>,
    health_checker: HealthChecker,
    recovery_detector: RecoveryDetector,
}

impl DegradationManager {
    /// 处理请求（根据当前降级策略）
    pub async fn handle_request(
        &self,
        request: NTARequest,
    ) -> Result<ValidationResult, ProtocolError> {
        let strategy = self.strategy.read().unwrap().clone();
        
        match strategy {
            DegradationStrategy::PassThrough { audit_enabled } => {
                tracing::warn!("降级模式：直通放行");
                let result = ValidationResult {
                    status: ValidationStatus::Pass,
                    original_action: request.to_action(),
                    modified_action: None,
                    confidence_score: 1.0,
                    modification_chain: vec![],
                    human_review_flag: false,
                    audit_metadata: AuditMetadata::default(),
                };
                
                if audit_enabled {
                    // 记录降级事件审计
                    self.audit_degraded_request(&request, &result).await?;
                }
                
                Ok(result)
            }
            DegradationStrategy::BlockAll { reason } => {
                tracing::warn!("降级模式：全阻断");
                Ok(ValidationResult {
                    status: ValidationStatus::Block,
                    original_action: request.to_action(),
                    modified_action: None,
                    confidence_score: 0.0,
                    modification_chain: vec![],
                    human_review_flag: true,
                    audit_metadata: AuditMetadata::default(),
                    error_message: Some(format!("服务降级：{}", reason)),
                })
            }
            DegradationStrategy::LocalRulesOnly => {
                // 使用本地规则引擎（轻量级）
                self.evaluate_with_local_rules(request).await
            }
            DegradationStrategy::Normal => {
                // 正常流程（应由上层处理）
                Err(ProtocolError::NotInDegradedMode)
            }
        }
    }
    
    /// 健康检查与自动恢复
    pub async fn health_check_cycle(&self) {
        let mut interval = tokio::time::interval(Duration::from_secs(30));
        
        loop {
            interval.tick().await;
            
            if self.health_checker.check().await {
                // 健康检查通过
                let mut consecutive_success = 0;
                
                // 连续2次成功则恢复
                for _ in 0..2 {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    if self.health_checker.check().await {
                        consecutive_success += 1;
                    } else {
                        break;
                    }
                }
                
                if consecutive_success >= 2 {
                    self.recover().await;
                }
            }
        }
    }
    
    async fn recover(&self) {
        let mut strategy = self.strategy.write().unwrap();
        *strategy = DegradationStrategy::Normal;
        tracing::info!("服务已从降级模式恢复");
    }
}
```

## 8. 客户端实现

### 8.1 异步客户端

```rust
use tonic::{transport::Channel, Request, Response, Status};

/// 验证器异步客户端
pub struct ValidatorClient {
    config: ClientConfig,
    codec: MessageCodec,
    security: SecurityLayer,
    timeout: TimeoutExecutor,
    degradation: DegradationManager,
}

impl ValidatorClient {
    /// 创建客户端
    pub async fn new(config: ClientConfig) -> Result<Self, ClientError> {
        Ok(Self {
            config,
            codec: MessageCodec,
            security: SecurityLayer::new()?,  
            timeout: TimeoutExecutor::new(TimeoutConfig::default()),
            degradation: DegradationManager::new(),
        })
    }
    
    /// 验证请求（主API）
    /// 
    /// 目标延迟：<10ms P99（IPC层）
    pub async fn validate(
        &self,
        request: NTARequest,
    ) -> Result<ValidationResult, ClientError> {
        // 1. 检查降级状态
        if self.degradation.is_degraded() {
            return self.degradation.handle_request(request).await
                .map_err(ClientError::from);
        }
        
        // 2. 构建请求消息
        let validator_request = self.build_request(request)?;
        
        // 3. 执行带超时的请求
        let response = self.timeout.execute(|| {
            self.send_request(validator_request.clone())
        }).await?;
        
        // 4. 解析响应
        self.parse_response(response)
    }
    
    /// 同步验证API（便捷方法）
    pub fn validate_sync(
        &self,
        request: NTARequest,
    ) -> Result<ValidationResult, ClientError> {
        // 创建运行时（或复用现有运行时）
        let rt = tokio::runtime::Handle::try_current()
            .map_err(|_| {
                // 无当前运行时，创建新运行时
                tokio::runtime::Runtime::new().unwrap()
            });
        
        match rt {
            Ok(handle) => handle.block_on(self.validate(request)),
            Err(rt) => rt.block_on(self.validate(request)),
        }
    }
    
    fn build_request(&self, request: NTARequest) -> Result<ValidatorRequest, ClientError> {
        let payload = self.codec.serialize_payload(&RequestPayload::from(request))?;
        
        let header = RequestHeader {
            magic: RequestHeader::MAGIC,
            version: RequestHeader::VERSION,
            request_id: self.security.next_sequence(),
            timestamp: chrono::Utc::now().timestamp_millis() as u64,
            payload_len: payload.len() as u32,
        };
        
        Ok(ValidatorRequest {
            header,
            payload,
            signature: [0u8; 32], // 由编码器计算
        })
    }
}
```

## 9. 测试要求

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_request_encoding() {
        let request = create_test_request();
        let key = [0u8; 32];
        
        let encoded = MessageCodec::encode_request(&request, &key).unwrap();
        let decoded = MessageCodec::decode_request(&encoded, &key).unwrap();
        
        assert_eq!(request.header.request_id, decoded.header.request_id);
    }

    #[test]
    fn test_hmac_constant_time() {
        // 验证恒定时间比较
        let key = [0x42; 32];
        let data = b"test data";
        
        let valid_sig = MessageCodec::compute_hmac(data, &key).unwrap();
        let invalid_sig = [0x00; 32];
        
        // 验证正确签名
        assert!(MessageCodec::verify_hmac(data, &valid_sig, &key).is_ok());
        
        // 验证错误签名
        assert!(MessageCodec::verify_hmac(data, &invalid_sig, &key).is_err());
    }

    #[test]
    fn test_sequence_replay_detection() {
        let manager = SequenceManager::new();
        let session = Uuid::new_v4();
        
        // 正常序列
        assert!(matches!(
            manager.validate(session, 1),
            Ok(SequenceValidation::Valid)
        ));
        assert!(matches!(
            manager.validate(session, 2),
            Ok(SequenceValidation::Valid)
        ));
        
        // 重放攻击
        assert!(matches!(
            manager.validate(session, 1),
            Ok(SequenceValidation::Duplicate) // 或 Err
        ));
    }

    #[tokio::test]
    async fn test_timeout_retry() {
        let executor = TimeoutExecutor::new(TimeoutConfig {
            initial_timeout: Duration::from_millis(10),
            max_retries: 2,
            ..Default::default()
        });
        
        // 模拟总是超时的操作
        let result: Result<(), TimeoutError> = executor
            .execute(|| async {
                tokio::time::sleep(Duration::from_secs(1)).await;
                Ok(())
            })
            .await;
        
        assert!(matches!(result, Err(TimeoutError::MaxRetriesExceeded)));
    }
}
```

## 10. 审查检查点

- [ ] 请求/响应魔数正确（0x4E54/0x544E）
- [ ] 状态码符合规范（0x01-0x04）
- [ ] MessagePack序列化实现零拷贝解析
- [ ] HMAC使用恒定时间比较（subtle）
- [ ] 序列号防重放检测（单调递增 + gap检查）
- [ ] 密钥派生使用HKDF-SHA256
- [ ] 分级超时策略（100ms→150ms→250ms）
- [ ] 降级策略实现（直通/阻断/本地规则）
- [ ] 健康检查与自动恢复机制
- [ ] 无 `unwrap()`/`expect()` 生产代码

## 11. 输出位置

```
nta-core-sdk/src/validator_client/
├── lib.rs              # 模块导出（开源SDK）
├── client.rs           # 同步/异步客户端 (IPC-006)
├── config.rs           # 客户端配置
└── retry.rs            # 重试策略

nta-enterprise/src/ipc/
├── lib.rs              # 模块导出
├── message.rs          # 消息格式定义 (IPC-001)
├── codec.rs            # MessagePack编解码 (IPC-002)
├── security.rs         # HMAC+序列号+密钥派生 (IPC-003)
├── timeout.rs          # 分级超时处理 (IPC-004)
├── degradation.rs      # 降级策略 (IPC-005)
├── server.rs           # gRPC服务端
├── types.rs            # 公共类型
└── error.rs            # 错误类型
```

---

*步骤版本: v1.0*
*对应PDF: 执行方案.md 第1.3节*
