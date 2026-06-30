// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! 输入解析器模块 - 四层流水线输入验证与解析
//!
//! 本模块实现NTA验证器的Layer 0输入解析功能，提供四层流水线架构：
//!
//! ## 流水线架构
//!
//! ```text
//! Layer 1: 协议头验证 (魔数/版本)          目标: <0.1ms
//!     ↓
//! Layer 2: HMAC-SHA256签名验证             目标: <0.2ms
//!     ↓
//! Layer 3: MessagePack反序列化             目标: <0.3ms
//!     ↓
//! Layer 4: 业务验证 (序列号/Schema)        目标: <0.5ms
//!     ↓
//! 整体P99延迟目标: <2ms
//! ```
//!
//! ## 核心组件
//!
//! - [`InputParser`][]: 四层流水线解析器，整合所有验证层
//! - [`SchemaValidator`][]: JSON Schema验证器
//! - [`MessagePackDeserializer`][]: MessagePack反序列化器
//! - [`SignatureVerifier`][]: HMAC-SHA256签名验证器
//! - [`ReplayChecker`][]: 序列号防重放检查器
//!
//! ## 错误码体系
//!
//! 本模块完整覆盖E01-E02系列错误码：
//!
//! - E0101: Schema验证失败
//! - E0102: MessagePack解析错误
//! - E0103-E0105: 输入格式错误
//! - E0201: HMAC签名不匹配
//! - E0202: 序列号异常（重放攻击）
//! - E0203: 密钥过期/轮换失败
//!
//! ## 使用示例
//!
//! ```rust,ignore
//! use nta_enterprise::input_parser::{InputParser, SignatureVerifier};
//! use nta_enterprise::input_parser::types::{ValidatorInput, NtaRequest};
//! use bytes::Bytes;
//!
//! // 创建签名验证器
//! let verifier = SignatureVerifier::new(b"master-key", b"salt").unwrap();
//!
//! // 创建解析器
//! let parser = InputParser::new_basic(verifier);
//!
//! // 准备payload和签名（实际场景需要正确的MessagePack编码和签名）
//! let payload = Bytes::from(vec![0x81, 0xa8, 0x73, 0x65, 0x73, 0x73, 0x69, 0x6f, 0x6e, 0x5f, 0x69, 0x64]);
//! let signature = [0u8; 32];
//!
//! // 解析输入
//! let input = ValidatorInput::new(1, 1234567890, payload, signature);
//! // let request: NtaRequest = parser.parse(input).unwrap(); // 实际使用
//! ```

// 子模块定义
mod deserializer;
mod error;
mod pipeline;
mod replay_checker;
mod schema_validator;
mod signature_verifier;

/// 输入输出类型定义
pub mod types;

// 公开导出
pub use deserializer::{from_bytes, from_slice, MessagePackDeserializer, Validatable};
pub use error::{ParseError, SchemaError};
pub use pipeline::{BatchParser, InputParser, InputParserBuilder, ParsedInput};
pub use replay_checker::ReplayChecker;
pub use schema_validator::{create_request_schema, SchemaValidator};
pub use signature_verifier::{hmac_sha256, verify_hmac_sha256, SignatureVerifier};
pub use types::{
    IntentDescription, NtaRequest, ParseResult, RequestContext, ValidatorInput, MAGIC,
    MAX_PAYLOAD_SIZE, PROTOCOL_VERSION, SEQUENCE_GAP_THRESHOLD,
};

// 重新导出关键常量
/// 会话密钥长度（32字节）
pub use signature_verifier::SESSION_KEY_LEN;
/// HMAC-SHA256签名长度（32字节）
pub use signature_verifier::SIGNATURE_LEN;
