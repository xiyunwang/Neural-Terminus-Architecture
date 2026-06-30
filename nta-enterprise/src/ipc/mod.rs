// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! IPC通信协议模块 (STEP-006)
//!
//! 实现神经节与验证器间的安全通信协议，包含：
//!
//! - **消息格式** ([`message`]):
//!   - 请求/响应消息结构
//!   - 二进制协议定义（大端序）
//!   - MessagePack序列化
//!
//! - **编解码** ([`codec`]):
//!   - 高效编码/解码
//!   - 零拷贝解析
//!   - HMAC-SHA256签名验证
//!
//! - **安全层** ([`security`]):
//!   - 序列号防重放攻击
//!   - 密钥派生（HKDF-SHA256）
//!   - 会话密钥轮换
//!
//! - **超时处理** ([`timeout`]):
//!   - 分级超时策略
//!   - 指数退避重试
//!   - 优雅降级
//!
//! - **降级策略** ([`degradation`]):
//!   - 直通/阻断/本地规则模式
//!   - 健康检查与自动恢复
//!   - 双组件容错
//!
//! - **客户端** ([`client`]):
//!   - 同步/异步API
//!   - 流式批量处理
//!   - <10ms P99延迟目标
//!
//! ## 协议格式
//!
//! ### 请求消息（神经节→验证器）
//! ```text
//! | 字段        | 类型   | 长度 | 值              |
//! |-------------|--------|------|-----------------|
//! | magic       | u16    | 2B   | 0x4E54 ("NT")   |
//! | version     | u8     | 1B   | 0x01            |
//! | request_id  | u64    | 8B   | 单调递增序列号   |
//! | timestamp   | u64    | 8B   | Unix时间戳(毫秒) |
//! | payload_len | u32    | 4B   | payload字节长度  |
//! | payload     | bytes  | 变长 | MessagePack编码  |
//! | signature   | bytes  | 32B  | HMAC-SHA256签名 |
//! ```
//!
//! ### 响应消息（验证器→神经节）
//! ```text
//! | 字段        | 类型   | 长度 | 值                  |
//! |-------------|--------|------|---------------------|
//! | magic       | u16    | 2B   | 0x544E ("TN")       |
//! | version     | u8     | 1B   | 0x01                |
//! | response_id | u64    | 8B   | 对应request_id      |
//! | timestamp   | u64    | 8B   | Unix时间戳(毫秒)    |
//! | status      | u8     | 1B   | 0x01/0x02/0x03/0x04|
//! | result_len  | u32    | 4B   | result字节长度       |
//! | result      | bytes  | 变长 | MessagePack编码     |
//! | signature   | bytes  | 32B  | HMAC-SHA256签名     |
//! ```
//!
//! ## 使用示例
//!
//! ```rust,no_run
//! use nta_enterprise::ipc::{ValidatorClient, ClientConfig, ValidationRequest};
//! use uuid::Uuid;
//!
//! #[tokio::main]
//! async fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     // 创建客户端
//!     let config = ClientConfig::default()
//!         .with_master_key([0x42u8; 32])
//!         .with_addr("127.0.0.1:50051");
//!     
//!     let client = ValidatorClient::new(config)?;
//!
//!     // 构建请求
//!     let request = ValidationRequest::new(
//!         Uuid::new_v4(),
//!         "FileRead",
//!         "read",
//!     )
//!     .with_user_id("user-001")
//!     .with_confidence(0.95);
//!
//!     // 发送验证请求
//!     let response = client.validate(request).await?;
//!     
//!     println!("验证结果: {:?}", response.status);
//!     Ok(())
//! }
//! ```

pub mod client;
pub mod codec;
pub mod degradation;
pub mod error;
pub mod message;
pub mod security;
pub mod timeout;

// 重新导出常用类型
pub use client::{ClientConfig, ValidationRequest, ValidationResponse, ValidatorClient};
pub use codec::MessageCodec;
pub use degradation::{
    create_degradation_manager, DegradationManager, DegradationStrategy, HealthStatus,
};
pub use error::{ClientError, CodecError, IpcError, ProtocolError, TimeoutError};
pub use message::{
    IntentDescription, RequestContext, RequestHeader, RequestPayload, ResponseHeader,
    ResponsePayload, ResponseStatus, ValidatorRequest, ValidatorResponse,
};
pub use security::{SecurityLayer, SequenceManager, SequenceValidation, SessionKeyManager};
pub use timeout::{timeout, with_timeout, TimeoutConfig, TimeoutExecutor, TimeoutFuture};

/// IPC协议版本
pub const IPC_VERSION: &str = "1.0.0";

/// 请求魔数（"NT"）
pub const REQUEST_MAGIC: u16 = 0x4E54;

/// 响应魔数（"TN"）
pub const RESPONSE_MAGIC: u16 = 0x544E;

/// 协议版本号
pub const PROTOCOL_VERSION: u8 = 0x01;

/// 创建默认配置的客户端
///
/// # 参数
/// - `master_key`: 32字节主密钥
pub fn create_client(master_key: [u8; 32]) -> Result<ValidatorClient, IpcError> {
    let config = ClientConfig::default().with_master_key(master_key);
    ValidatorClient::new(config)
}

/// 创建快速模式客户端
///
/// 适用于低延迟优先场景
pub fn create_fast_client(master_key: [u8; 32]) -> Result<ValidatorClient, IpcError> {
    let config = ClientConfig::fast().with_master_key(master_key);
    ValidatorClient::new(config)
}

/// 创建可靠模式客户端
///
/// 适用于高可靠性优先场景
pub fn create_reliable_client(master_key: [u8; 32]) -> Result<ValidatorClient, IpcError> {
    let config = ClientConfig::reliable().with_master_key(master_key);
    ValidatorClient::new(config)
}
