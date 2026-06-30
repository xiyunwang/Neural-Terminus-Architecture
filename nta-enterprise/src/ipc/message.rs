// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! IPC消息格式定义 (IPC-001)
//!
//! 定义神经节与验证器间的通信协议消息结构。
//!
//! ## 协议格式
//!
//! ### 请求消息（神经节→验证器）
//! ```text
//! | 字段        | 类型   | 长度 | 值                  |
//! |-------------|--------|------|---------------------|
//! | magic       | u16    | 2B   | 0x4E54 ("NT")       |
//! | version     | u8     | 1B   | 0x01                |
//! | request_id  | u64    | 8B   | 单调递增序列号       |
//! | timestamp   | u64    | 8B   | Unix时间戳(毫秒)    |
//! | payload_len | u32    | 4B   | payload字节长度      |
//! | payload     | bytes  | 变长 | MessagePack编码     |
//! | signature   | bytes  | 32B  | HMAC-SHA256签名     |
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

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use uuid::Uuid;

use super::error::IpcError;

/// 验证器请求消息
#[derive(Debug, Clone)]
pub struct ValidatorRequest {
    pub header: RequestHeader,
    pub payload: Bytes,
    pub signature: [u8; 32],
}

impl ValidatorRequest {
    /// 创建新的请求消息
    pub fn new(header: RequestHeader, payload: Bytes, signature: [u8; 32]) -> Self {
        Self { header, payload, signature }
    }

    /// 验证消息完整性
    pub fn validate(&self) -> Result<(), IpcError> {
        // 验证魔数
        if self.header.magic != RequestHeader::MAGIC {
            return Err(IpcError::InvalidMagic {
                expected: RequestHeader::MAGIC,
                actual: self.header.magic,
            });
        }

        // 验证版本
        if self.header.version != RequestHeader::VERSION {
            return Err(IpcError::UnsupportedVersion(self.header.version));
        }

        // 验证payload长度
        if self.header.payload_len as usize != self.payload.len() {
            return Err(IpcError::PayloadLengthMismatch {
                declared: self.header.payload_len,
                actual: self.payload.len(),
            });
        }

        Ok(())
    }
}

/// 请求消息头
#[derive(Debug, Clone, Copy, PartialEq)]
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
    /// 请求魔数
    pub const MAGIC: u16 = 0x4E54;
    /// 协议版本
    pub const VERSION: u8 = 0x01;
    /// 头部大小（字节）
    pub const SIZE: usize = 23; // 2+1+8+8+4

    /// 创建新的请求头
    pub fn new(request_id: u64, payload_len: u32) -> Self {
        Self {
            magic: Self::MAGIC,
            version: Self::VERSION,
            request_id,
            timestamp: chrono::Utc::now().timestamp_millis() as u64,
            payload_len,
        }
    }
}

/// 验证器响应消息
#[derive(Debug, Clone)]
pub struct ValidatorResponse {
    pub header: ResponseHeader,
    pub result: Bytes,
    pub signature: [u8; 32],
}

impl ValidatorResponse {
    /// 创建新的响应消息
    pub fn new(header: ResponseHeader, result: Bytes, signature: [u8; 32]) -> Self {
        Self { header, result, signature }
    }

    /// 验证消息完整性
    pub fn validate(&self) -> Result<(), IpcError> {
        // 验证魔数
        if self.header.magic != ResponseHeader::MAGIC {
            return Err(IpcError::InvalidMagic {
                expected: ResponseHeader::MAGIC,
                actual: self.header.magic,
            });
        }

        // 验证版本
        if self.header.version != ResponseHeader::VERSION {
            return Err(IpcError::UnsupportedVersion(self.header.version));
        }

        // 验证result长度
        if self.header.result_len as usize != self.result.len() {
            return Err(IpcError::PayloadLengthMismatch {
                declared: self.header.result_len,
                actual: self.result.len(),
            });
        }

        Ok(())
    }
}

/// 响应消息头
#[derive(Debug, Clone, Copy, PartialEq)]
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
    /// 响应魔数
    pub const MAGIC: u16 = 0x544E;
    /// 协议版本
    pub const VERSION: u8 = 0x01;
    /// 头部大小（字节）
    pub const SIZE: usize = 24; // 2+1+8+8+1+4

    /// 创建新的响应头
    pub fn new(response_id: u64, status: ResponseStatus, result_len: u32) -> Self {
        Self {
            magic: Self::MAGIC,
            version: Self::VERSION,
            response_id,
            timestamp: chrono::Utc::now().timestamp_millis() as u64,
            status,
            result_len,
        }
    }
}

/// 四类操作编码语义
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum ResponseStatus {
    /// 通过 - 直接执行原始动作 (0x01)
    Pass = 0x01,
    /// 修正 - 执行修正后动作 (0x02)
    Modify = 0x02,
    /// 拒绝 - 阻止执行 (0x03)
    Block = 0x03,
    /// 升级 - 转人工审核 (0x04)
    Escalate = 0x04,
}

impl TryFrom<u8> for ResponseStatus {
    type Error = IpcError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(ResponseStatus::Pass),
            0x02 => Ok(ResponseStatus::Modify),
            0x03 => Ok(ResponseStatus::Block),
            0x04 => Ok(ResponseStatus::Escalate),
            _ => Err(IpcError::InvalidStatusCode(value)),
        }
    }
}

impl From<ResponseStatus> for u8 {
    fn from(status: ResponseStatus) -> Self {
        status as u8
    }
}

/// 请求体Payload结构
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestPayload {
    pub session_id: Uuid,
    pub context: RequestContext,
    pub intent: IntentDescription,
    /// 语义嵌入向量（384维）
    pub semantic_embedding: Vec<f32>,
    /// 置信度分数 (0.0-1.0)
    pub confidence_score: f32,
}

/// 请求上下文
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestContext {
    pub user_id: String,
    pub process_name: String,
    pub working_directory: String,
    pub environment: HashMap<String, String>,
}

/// 意图描述
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntentDescription {
    pub action_type: String,
    pub operation: String,
    pub target_path: Option<String>,
    pub parameters: HashMap<String, serde_json::Value>,
    pub intent_description: String,
}

/// 响应体Payload结构
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResponsePayload {
    pub status: ResponseStatus,
    /// 原始动作
    #[serde(default)]
    pub original_action: Option<serde_json::Value>,
    /// 修正后动作
    #[serde(default)]
    pub modified_action: Option<serde_json::Value>,
    /// 置信度分数
    pub confidence_score: f32,
    /// 修正链
    #[serde(default)]
    pub modification_chain: Vec<serde_json::Value>,
    /// 人工复核标记
    pub human_review_flag: bool,
    /// 审计元数据
    #[serde(default)]
    pub audit_metadata: Option<serde_json::Value>,
    /// 错误信息（当status为Block时）
    #[serde(default)]
    pub error_message: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_request_header_size() {
        assert_eq!(RequestHeader::SIZE, 23);
        assert_eq!(RequestHeader::MAGIC, 0x4E54);
        assert_eq!(RequestHeader::VERSION, 0x01);
    }

    #[test]
    fn test_response_header_size() {
        assert_eq!(ResponseHeader::SIZE, 24);
        assert_eq!(ResponseHeader::MAGIC, 0x544E);
        assert_eq!(ResponseHeader::VERSION, 0x01);
    }

    #[test]
    fn test_response_status_conversion() {
        assert_eq!(
            ResponseStatus::try_from(0x01).unwrap(),
            ResponseStatus::Pass
        );
        assert_eq!(
            ResponseStatus::try_from(0x02).unwrap(),
            ResponseStatus::Modify
        );
        assert_eq!(
            ResponseStatus::try_from(0x03).unwrap(),
            ResponseStatus::Block
        );
        assert_eq!(
            ResponseStatus::try_from(0x04).unwrap(),
            ResponseStatus::Escalate
        );
        assert!(ResponseStatus::try_from(0x05).is_err());
    }

    #[test]
    fn test_request_validation() {
        let header = RequestHeader::new(1, 100);
        let request = ValidatorRequest::new(header, Bytes::from(vec![0u8; 100]), [0u8; 32]);
        assert!(request.validate().is_ok());

        // 无效魔数
        let mut invalid_header = header;
        invalid_header.magic = 0x0000;
        let invalid_request =
            ValidatorRequest::new(invalid_header, Bytes::from(vec![0u8; 100]), [0u8; 32]);
        assert!(invalid_request.validate().is_err());

        // payload长度不匹配
        let header2 = RequestHeader::new(2, 50);
        let mismatch_request = ValidatorRequest::new(
            header2,
            Bytes::from(vec![0u8; 100]), // 实际是100，但声明是50
            [0u8; 32],
        );
        assert!(mismatch_request.validate().is_err());
    }

    #[test]
    fn test_payload_serialization() {
        let payload = RequestPayload {
            session_id: Uuid::new_v4(),
            context: RequestContext {
                user_id: "user-001".to_string(),
                process_name: "test-process".to_string(),
                working_directory: "/tmp".to_string(),
                environment: HashMap::new(),
            },
            intent: IntentDescription {
                action_type: "FileRead".to_string(),
                operation: "read".to_string(),
                target_path: Some("/tmp/test.txt".to_string()),
                parameters: HashMap::new(),
                intent_description: "读取测试文件".to_string(),
            },
            semantic_embedding: vec![0.1; 384],
            confidence_score: 0.95,
        };

        let serialized = rmp_serde::to_vec(&payload).unwrap();
        let deserialized: RequestPayload = rmp_serde::from_slice(&serialized).unwrap();

        assert_eq!(payload.session_id, deserialized.session_id);
        assert_eq!(payload.confidence_score, deserialized.confidence_score);
        assert_eq!(
            payload.semantic_embedding.len(),
            deserialized.semantic_embedding.len()
        );
    }
}
