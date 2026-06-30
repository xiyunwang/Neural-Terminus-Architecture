// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! 输入解析器类型定义
//!
//! 本模块定义验证器输入消息的协议格式和请求体结构。

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use uuid::Uuid;

/// 魔数 - 固定值0x4E54 ("NT")
pub const MAGIC: u16 = 0x4E54;

/// 协议版本 - 当前0x01
pub const PROTOCOL_VERSION: u8 = 0x01;

/// 最大负载大小 (16MB)
pub const MAX_PAYLOAD_SIZE: usize = 16 * 1024 * 1024;

/// 序列号跳跃阈值
pub const SEQUENCE_GAP_THRESHOLD: u64 = 1000;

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

impl ValidatorInput {
    /// 创建新的验证器输入
    ///
    /// # 参数
    /// - `request_id`: 请求序列号
    /// - `timestamp`: Unix时间戳（毫秒）
    /// - `payload`: MessagePack编码的请求体
    /// - `signature`: HMAC-SHA256签名
    pub fn new(request_id: u64, timestamp: u64, payload: Bytes, signature: [u8; 32]) -> Self {
        Self {
            magic: MAGIC,
            version: PROTOCOL_VERSION,
            request_id,
            timestamp,
            payload,
            signature,
        }
    }

    /// 验证消息头
    pub fn validate_header(&self) -> Result<(), super::ParseError> {
        if self.magic != MAGIC {
            return Err(super::ParseError::InvalidMagic(self.magic));
        }
        if self.version != PROTOCOL_VERSION {
            return Err(super::ParseError::UnsupportedVersion(self.version));
        }
        if self.payload.len() > MAX_PAYLOAD_SIZE {
            return Err(super::ParseError::PayloadTooLarge {
                max: MAX_PAYLOAD_SIZE / (1024 * 1024),
                actual: self.payload.len() / (1024 * 1024),
            });
        }
        Ok(())
    }
}

/// NTA请求体（payload反序列化后）
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NtaRequest {
    /// 会话ID
    pub session_id: Uuid,
    /// 请求上下文
    pub context: RequestContext,
    /// 意图描述
    pub intent: IntentDescription,
    /// 语义嵌入向量
    pub semantic_embedding: Vec<f32>,
    /// 置信度分数 (0.0-1.0)
    pub confidence_score: f32,
}

impl NtaRequest {
    /// 创建新的NTA请求
    pub fn new(
        session_id: Uuid,
        context: RequestContext,
        intent: IntentDescription,
        semantic_embedding: Vec<f32>,
        confidence_score: f32,
    ) -> Self {
        Self {
            session_id,
            context,
            intent,
            semantic_embedding,
            confidence_score,
        }
    }

    /// 验证请求完整性
    pub fn validate(&self) -> Result<(), super::ParseError> {
        // 验证置信度范围
        if !(0.0..=1.0).contains(&self.confidence_score) {
            return Err(super::ParseError::TypeMismatch("置信度必须在0.0-1.0之间"));
        }

        // 验证语义向量非空
        if self.semantic_embedding.is_empty() {
            return Err(super::ParseError::MissingRequiredField("语义嵌入向量"));
        }

        // 验证会话ID非空
        if self.session_id == Uuid::nil() {
            return Err(super::ParseError::MissingRequiredField("会话ID"));
        }

        Ok(())
    }
}

/// 请求上下文
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RequestContext {
    /// 用户ID
    pub user_id: String,
    /// 进程名称
    pub process_name: String,
    /// 工作目录
    pub working_directory: String,
    /// 环境变量
    pub environment: BTreeMap<String, String>,
}

impl RequestContext {
    /// 创建新的请求上下文
    pub fn new(
        user_id: impl Into<String>,
        process_name: impl Into<String>,
        working_directory: impl Into<String>,
        environment: BTreeMap<String, String>,
    ) -> Self {
        Self {
            user_id: user_id.into(),
            process_name: process_name.into(),
            working_directory: working_directory.into(),
            environment,
        }
    }
}

/// 意图描述
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IntentDescription {
    /// 动作类型
    pub action_type: String,
    /// 操作名称
    pub operation: String,
    /// 目标路径
    pub target_path: Option<String>,
    /// 参数集合
    pub parameters: BTreeMap<String, serde_json::Value>,
    /// 意图描述文本
    pub intent_description: String,
}

impl IntentDescription {
    /// 创建新的意图描述
    pub fn new(
        action_type: impl Into<String>,
        operation: impl Into<String>,
        intent_description: impl Into<String>,
    ) -> Self {
        Self {
            action_type: action_type.into(),
            operation: operation.into(),
            target_path: None,
            parameters: BTreeMap::new(),
            intent_description: intent_description.into(),
        }
    }

    /// 设置目标路径
    pub fn with_target_path(mut self, path: impl Into<String>) -> Self {
        self.target_path = Some(path.into());
        self
    }

    /// 添加参数
    pub fn with_parameter(mut self, key: impl Into<String>, value: serde_json::Value) -> Self {
        self.parameters.insert(key.into(), value);
        self
    }
}

/// 解析结果
#[derive(Debug, Clone)]
#[repr(u8)]
pub enum ParseResult {
    /// 解析成功
    Success(NtaRequest) = 0,
    /// 解析失败（含错误码）
    Failed(super::ParseError) = 1,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validator_input_creation() {
        let payload = Bytes::from_static(b"test payload");
        let signature = [0u8; 32];
        let input = ValidatorInput::new(1, 1234567890, payload, signature);

        assert_eq!(input.magic, MAGIC);
        assert_eq!(input.version, PROTOCOL_VERSION);
        assert_eq!(input.request_id, 1);
        assert_eq!(input.timestamp, 1234567890);
    }

    #[test]
    fn test_validator_input_validate_header_success() {
        let payload = Bytes::from_static(b"test");
        let input = ValidatorInput::new(1, 1234567890, payload, [0u8; 32]);

        assert!(input.validate_header().is_ok());
    }

    #[test]
    fn test_validator_input_validate_header_invalid_magic() {
        let payload = Bytes::from_static(b"test");
        let mut input = ValidatorInput::new(1, 1234567890, payload, [0u8; 32]);
        input.magic = 0x1234;

        assert!(matches!(
            input.validate_header(),
            Err(super::super::ParseError::InvalidMagic(0x1234))
        ));
    }

    #[test]
    fn test_validator_input_validate_header_unsupported_version() {
        let payload = Bytes::from_static(b"test");
        let mut input = ValidatorInput::new(1, 1234567890, payload, [0u8; 32]);
        input.version = 0x02;

        assert!(matches!(
            input.validate_header(),
            Err(super::super::ParseError::UnsupportedVersion(0x02))
        ));
    }

    #[test]
    fn test_nta_request_validation() {
        let request = NtaRequest {
            session_id: Uuid::new_v4(),
            context: RequestContext::new("user1", "test", "/tmp", BTreeMap::new()),
            intent: IntentDescription::new("FileRead", "read", "读取文件"),
            semantic_embedding: vec![0.1; 384],
            confidence_score: 0.95,
        };

        assert!(request.validate().is_ok());
    }

    #[test]
    fn test_nta_request_validation_invalid_confidence() {
        let request = NtaRequest {
            session_id: Uuid::new_v4(),
            context: RequestContext::new("user1", "test", "/tmp", BTreeMap::new()),
            intent: IntentDescription::new("FileRead", "read", "读取文件"),
            semantic_embedding: vec![0.1; 384],
            confidence_score: 1.5, // 无效值
        };

        assert!(request.validate().is_err());
    }

    #[test]
    fn test_nta_request_validation_empty_embedding() {
        let request = NtaRequest {
            session_id: Uuid::new_v4(),
            context: RequestContext::new("user1", "test", "/tmp", BTreeMap::new()),
            intent: IntentDescription::new("FileRead", "read", "读取文件"),
            semantic_embedding: vec![], // 空向量
            confidence_score: 0.95,
        };

        assert!(request.validate().is_err());
    }

    #[test]
    fn test_intent_description_builder() {
        let intent = IntentDescription::new("FileWrite", "write", "写入文件")
            .with_target_path("/tmp/test.txt")
            .with_parameter("content", serde_json::Value::String("hello".to_string()));

        assert_eq!(intent.action_type, "FileWrite");
        assert_eq!(intent.target_path, Some(String::from("/tmp/test.txt")));
        assert!(intent.parameters.contains_key("content"));
    }

    #[test]
    fn test_serialization_roundtrip() {
        let request = NtaRequest {
            session_id: Uuid::new_v4(),
            context: RequestContext::new("user1", "test", "/tmp", BTreeMap::new()),
            intent: IntentDescription::new("FileRead", "read", "读取文件"),
            semantic_embedding: vec![0.1; 384],
            confidence_score: 0.95,
        };

        let json = serde_json::to_string(&request).unwrap();
        let deserialized: NtaRequest = serde_json::from_str(&json).unwrap();

        assert_eq!(request.session_id, deserialized.session_id);
        assert_eq!(request.confidence_score, deserialized.confidence_score);
        assert_eq!(request.semantic_embedding, deserialized.semantic_embedding);
    }
}
