// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! MessagePack编解码器 (IPC-002)
//!
//! 实现高效的消息编码/解码，支持零拷贝解析。

use bytes::{BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};

use super::error::IpcError;
use super::message::{RequestHeader, ResponseHeader, ValidatorRequest, ValidatorResponse};

/// 消息编解码器
#[derive(Debug, Clone, Copy, Default)]
pub struct MessageCodec;

impl MessageCodec {
    /// 编码请求消息
    ///
    /// # 参数
    /// - `request`: 请求消息
    /// - `signing_key`: HMAC签名密钥
    ///
    /// # 返回
    /// 编码后的字节流
    ///
    /// # 复杂度
    /// O(payload_len)，单次遍历
    pub fn encode_request(
        &self,
        request: &ValidatorRequest,
        signing_key: &[u8],
    ) -> Result<Bytes, IpcError> {
        let payload_len = request.payload.len();
        let total_len = RequestHeader::SIZE + payload_len + 32; // header + payload + signature

        let mut buf = BytesMut::with_capacity(total_len);

        // 编码Header (大端序)
        buf.put_u16(request.header.magic);
        buf.put_u8(request.header.version);
        buf.put_u64(request.header.request_id);
        buf.put_u64(request.header.timestamp);
        buf.put_u32(request.header.payload_len);

        // 编码Payload
        buf.put_slice(&request.payload);

        // 计算并编码签名
        let signature = Self::compute_hmac(&buf[..RequestHeader::SIZE + payload_len], signing_key)?;
        buf.put_slice(&signature);

        Ok(buf.freeze())
    }

    /// 解码请求消息
    ///
    /// # 参数
    /// - `data`: 原始字节流
    /// - `verification_key`: HMAC验证密钥
    ///
    /// # 返回
    /// 解码后的请求消息
    ///
    /// # 特性
    /// 使用`Bytes::slice`实现零拷贝解析
    pub fn decode_request(
        &self,
        data: &Bytes,
        verification_key: &[u8],
    ) -> Result<ValidatorRequest, IpcError> {
        // 最小长度检查
        if data.len() < RequestHeader::SIZE + 32 {
            return Err(IpcError::MessageTooShort {
                min: RequestHeader::SIZE + 32,
                actual: data.len(),
            });
        }

        // 解析魔数
        let magic = u16::from_be_bytes([data[0], data[1]]);
        if magic != RequestHeader::MAGIC {
            return Err(IpcError::InvalidMagic {
                expected: RequestHeader::MAGIC,
                actual: magic,
            });
        }

        // 解析版本
        let version = data[2];
        if version != RequestHeader::VERSION {
            return Err(IpcError::UnsupportedVersion(version));
        }

        // 解析Header
        let header = RequestHeader {
            magic,
            version,
            request_id: u64::from_be_bytes(
                data[3..11]
                    .try_into()
                    .map_err(|_| IpcError::InternalError("解析request_id失败".to_string()))?,
            ),
            timestamp: u64::from_be_bytes(
                data[11..19]
                    .try_into()
                    .map_err(|_| IpcError::InternalError("解析timestamp失败".to_string()))?,
            ),
            payload_len: u32::from_be_bytes(
                data[19..23]
                    .try_into()
                    .map_err(|_| IpcError::InternalError("解析payload_len失败".to_string()))?,
            ),
        };

        // 验证payload长度
        let payload_end = RequestHeader::SIZE + header.payload_len as usize;
        if data.len() < payload_end + 32 {
            return Err(IpcError::PayloadLengthMismatch {
                declared: header.payload_len,
                actual: data.len() - RequestHeader::SIZE - 32,
            });
        }

        // 提取payload（零拷贝）
        let payload = data.slice(RequestHeader::SIZE..payload_end);

        // 提取并验证签名
        let signature: [u8; 32] = data[payload_end..payload_end + 32]
            .try_into()
            .map_err(|_| IpcError::InvalidSignatureLength)?;

        Self::verify_hmac(&data[..payload_end], &signature, verification_key)?;

        Ok(ValidatorRequest { header, payload, signature })
    }

    /// 编码响应消息
    pub fn encode_response(
        &self,
        response: &ValidatorResponse,
        signing_key: &[u8],
    ) -> Result<Bytes, IpcError> {
        let result_len = response.result.len();
        let total_len = ResponseHeader::SIZE + result_len + 32;

        let mut buf = BytesMut::with_capacity(total_len);

        // 编码Header (大端序)
        buf.put_u16(response.header.magic);
        buf.put_u8(response.header.version);
        buf.put_u64(response.header.response_id);
        buf.put_u64(response.header.timestamp);
        buf.put_u8(response.header.status as u8);
        buf.put_u32(response.header.result_len);

        // 编码Result
        buf.put_slice(&response.result);

        // 计算并编码签名
        let signature = Self::compute_hmac(&buf[..ResponseHeader::SIZE + result_len], signing_key)?;
        buf.put_slice(&signature);

        Ok(buf.freeze())
    }

    /// 解码响应消息
    pub fn decode_response(
        &self,
        data: &Bytes,
        verification_key: &[u8],
    ) -> Result<ValidatorResponse, IpcError> {
        // 最小长度检查
        if data.len() < ResponseHeader::SIZE + 32 {
            return Err(IpcError::MessageTooShort {
                min: ResponseHeader::SIZE + 32,
                actual: data.len(),
            });
        }

        // 解析魔数
        let magic = u16::from_be_bytes([data[0], data[1]]);
        if magic != ResponseHeader::MAGIC {
            return Err(IpcError::InvalidMagic {
                expected: ResponseHeader::MAGIC,
                actual: magic,
            });
        }

        // 解析版本
        let version = data[2];
        if version != ResponseHeader::VERSION {
            return Err(IpcError::UnsupportedVersion(version));
        }

        // 解析状态码
        let status = data[19].try_into()?;

        // 解析Header
        let header = ResponseHeader {
            magic,
            version,
            response_id: u64::from_be_bytes(
                data[3..11]
                    .try_into()
                    .map_err(|_| IpcError::InternalError("解析response_id失败".to_string()))?,
            ),
            timestamp: u64::from_be_bytes(
                data[11..19]
                    .try_into()
                    .map_err(|_| IpcError::InternalError("解析timestamp失败".to_string()))?,
            ),
            status,
            result_len: u32::from_be_bytes(
                data[20..24]
                    .try_into()
                    .map_err(|_| IpcError::InternalError("解析result_len失败".to_string()))?,
            ),
        };

        // 验证result长度
        let result_end = ResponseHeader::SIZE + header.result_len as usize;
        if data.len() < result_end + 32 {
            return Err(IpcError::PayloadLengthMismatch {
                declared: header.result_len,
                actual: data.len() - ResponseHeader::SIZE - 32,
            });
        }

        // 提取result（零拷贝）
        let result = data.slice(ResponseHeader::SIZE..result_end);

        // 提取并验证签名
        let signature: [u8; 32] = data[result_end..result_end + 32]
            .try_into()
            .map_err(|_| IpcError::InvalidSignatureLength)?;

        Self::verify_hmac(&data[..result_end], &signature, verification_key)?;

        Ok(ValidatorResponse { header, result, signature })
    }

    /// MessagePack序列化
    pub fn serialize_payload<T: Serialize>(&self, payload: &T) -> Result<Bytes, IpcError> {
        let mut buf = Vec::new();
        payload
            .serialize(&mut rmp_serde::Serializer::new(&mut buf))
            .map_err(|e| IpcError::SerializationFailed(e.to_string()))?;
        Ok(Bytes::from(buf))
    }

    /// MessagePack反序列化（零拷贝）
    pub fn deserialize_payload<T: for<'de> Deserialize<'de>>(
        &self,
        data: &Bytes,
    ) -> Result<T, IpcError> {
        rmp_serde::from_slice(data).map_err(|e| IpcError::DeserializationFailed(e.to_string()))
    }

    /// 计算HMAC-SHA256签名
    fn compute_hmac(data: &[u8], key: &[u8]) -> Result<[u8; 32], IpcError> {
        use hmac::{Hmac, Mac};
        use sha2::Sha256;

        type HmacSha256 = Hmac<Sha256>;

        let mut mac = HmacSha256::new_from_slice(key).map_err(|_| IpcError::InvalidKey)?;
        mac.update(data);
        Ok(mac.finalize().into_bytes().into())
    }

    /// 验证HMAC签名（恒定时间比较）
    fn verify_hmac(data: &[u8], signature: &[u8; 32], key: &[u8]) -> Result<(), IpcError> {
        use subtle::ConstantTimeEq;

        let computed = Self::compute_hmac(data, key)?;
        if computed.ct_eq(signature).into() {
            Ok(())
        } else {
            Err(IpcError::InvalidSignature)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::message::{IntentDescription, RequestContext, RequestPayload};
    use std::collections::HashMap;
    use uuid::Uuid;

    fn create_test_request() -> (ValidatorRequest, Bytes) {
        let payload = RequestPayload {
            session_id: Uuid::new_v4(),
            context: RequestContext {
                user_id: "user-001".to_string(),
                process_name: "test".to_string(),
                working_directory: "/tmp".to_string(),
                environment: HashMap::new(),
            },
            intent: IntentDescription {
                action_type: "FileRead".to_string(),
                operation: "read".to_string(),
                target_path: None,
                parameters: HashMap::new(),
                intent_description: "test".to_string(),
            },
            semantic_embedding: vec![0.1; 384],
            confidence_score: 0.95,
        };

        let codec = MessageCodec;
        let payload_bytes = codec.serialize_payload(&payload).unwrap();

        let request = ValidatorRequest::new(
            RequestHeader::new(1, payload_bytes.len() as u32),
            payload_bytes,
            [0u8; 32], // 签名由编码器计算
        );

        let key = [0x42u8; 32];
        let encoded = codec.encode_request(&request, &key).unwrap();

        (request, encoded)
    }

    #[test]
    fn test_encode_decode_request() {
        let codec = MessageCodec;
        let (original, encoded) = create_test_request();
        let key = [0x42u8; 32];

        // 解码
        let decoded = codec.decode_request(&encoded, &key).unwrap();

        // 验证
        assert_eq!(original.header.request_id, decoded.header.request_id);
        assert_eq!(original.header.magic, decoded.header.magic);
        assert_eq!(original.payload, decoded.payload);
    }

    #[test]
    fn test_hmac_verification() {
        let codec = MessageCodec;
        let (_, encoded) = create_test_request();

        // 使用错误密钥验证
        let wrong_key = [0x00u8; 32];
        let result = codec.decode_request(&encoded, &wrong_key);
        assert!(matches!(result, Err(IpcError::InvalidSignature)));
    }

    #[test]
    fn test_invalid_magic() {
        let codec = MessageCodec;
        let mut data = BytesMut::from(&create_test_request().1[..]);
        data[0] = 0x00;
        data[1] = 0x00;

        let result = codec.decode_request(&data.freeze(), &[0x42u8; 32]);
        assert!(matches!(result, Err(IpcError::InvalidMagic { .. })));
    }

    #[test]
    fn test_message_too_short() {
        let codec = MessageCodec;
        let data = Bytes::from(vec![0u8; 10]);

        let result = codec.decode_request(&data, &[0x42u8; 32]);
        assert!(matches!(result, Err(IpcError::MessageTooShort { .. })));
    }

    #[test]
    fn test_payload_roundtrip() {
        let codec = MessageCodec;
        let payload = RequestPayload {
            session_id: Uuid::new_v4(),
            context: RequestContext {
                user_id: "user-001".to_string(),
                process_name: "test".to_string(),
                working_directory: "/tmp".to_string(),
                environment: HashMap::new(),
            },
            intent: IntentDescription {
                action_type: "FileRead".to_string(),
                operation: "read".to_string(),
                target_path: Some("/tmp/test.txt".to_string()),
                parameters: HashMap::new(),
                intent_description: "读取文件".to_string(),
            },
            semantic_embedding: vec![0.1; 384],
            confidence_score: 0.95,
        };

        let serialized = codec.serialize_payload(&payload).unwrap();
        let deserialized: RequestPayload = codec.deserialize_payload(&serialized).unwrap();

        assert_eq!(payload.session_id, deserialized.session_id);
        assert_eq!(payload.confidence_score, deserialized.confidence_score);
    }
}
