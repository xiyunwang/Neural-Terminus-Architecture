// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! MessagePack反序列化器
//!
//! 本模块提供MessagePack格式的零拷贝反序列化
//! 目标延迟：<0.3ms P99
//!
//! ## 性能优化
//!
//! - 使用`bytes::Bytes`引用计数缓冲区，避免大型payload的堆内存复制
//! - 流式反序列化支持超大payload

use bytes::Bytes;
use serde::Deserialize;

use super::ParseError;

/// MessagePack反序列化器
///
/// 提供高性能的MessagePack反序列化功能
pub struct MessagePackDeserializer;

impl MessagePackDeserializer {
    /// 零拷贝反序列化（目标：<0.3ms）
    ///
    /// 使用Bytes引用计数缓冲区，避免大型payload的堆内存复制
    ///
    /// # 类型参数
    ///
    /// - `T`: 目标反序列化类型
    ///
    /// # 参数
    ///
    /// - `data`: MessagePack编码的数据
    ///
    /// # 错误
    ///
    /// 如果反序列化失败，返回`ParseError::MessagePackParseError`
    pub fn deserialize<T>(data: &Bytes) -> Result<T, ParseError>
    where
        T: for<'de> Deserialize<'de>,
    {
        let mut deserializer = rmp_serde::Deserializer::new(data.as_ref());
        T::deserialize(&mut deserializer).map_err(|_| ParseError::MessagePackParseError)
    }

    /// 从字节切片反序列化
    ///
    /// 当数据已经是字节切片时使用，避免额外的Bytes包装
    pub fn deserialize_from_slice<T>(data: &[u8]) -> Result<T, ParseError>
    where
        T: for<'de> Deserialize<'de>,
    {
        let mut deserializer = rmp_serde::Deserializer::new(data);
        T::deserialize(&mut deserializer).map_err(|_| ParseError::MessagePackParseError)
    }

    /// 流式反序列化（用于超大payload）
    ///
    /// # 类型参数
    ///
    /// - `T`: 目标反序列化类型
    /// - `R`: 读取器类型
    ///
    /// # 参数
    ///
    /// - `reader`: 数据读取器
    pub fn deserialize_streaming<T, R>(reader: R) -> Result<T, ParseError>
    where
        T: for<'de> Deserialize<'de>,
        R: std::io::Read,
    {
        let mut deserializer = rmp_serde::Deserializer::new(reader);
        T::deserialize(&mut deserializer).map_err(|_| ParseError::MessagePackParseError)
    }

    /// 反序列化并验证
    ///
    /// 反序列化后自动调用目标类型的validate方法
    pub fn deserialize_and_validate<T>(data: &Bytes) -> Result<T, ParseError>
    where
        T: for<'de> Deserialize<'de> + Validatable,
    {
        let value: T = Self::deserialize(data)?;
        value.validate()?;
        Ok(value)
    }
}

/// 可验证类型 trait
///
/// 反序列化后需要进行额外验证的类型应实现此trait
pub trait Validatable {
    /// 验证数据完整性
    fn validate(&self) -> Result<(), ParseError>;
}

/// 反序列化辅助函数
///
/// 便捷的顶层反序列化函数
pub fn from_bytes<T>(data: &Bytes) -> Result<T, ParseError>
where
    T: for<'de> Deserialize<'de>,
{
    MessagePackDeserializer::deserialize(data)
}

/// 从字节切片反序列化
pub fn from_slice<T>(data: &[u8]) -> Result<T, ParseError>
where
    T: for<'de> Deserialize<'de>,
{
    MessagePackDeserializer::deserialize_from_slice(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Serialize;

    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    struct TestStruct {
        id: u64,
        name: String,
        values: Vec<f32>,
    }

    fn create_test_data() -> TestStruct {
        TestStruct {
            id: 12345,
            name: String::from("test"),
            values: vec![1.0, 2.0, 3.0],
        }
    }

    #[test]
    fn test_deserialize_success() {
        let original = create_test_data();
        let encoded = rmp_serde::to_vec(&original).unwrap();
        let bytes = Bytes::from(encoded);

        let decoded: TestStruct = MessagePackDeserializer::deserialize(&bytes).unwrap();
        assert_eq!(original, decoded);
    }

    #[test]
    fn test_deserialize_from_slice() {
        let original = create_test_data();
        let encoded = rmp_serde::to_vec(&original).unwrap();

        let decoded: TestStruct =
            MessagePackDeserializer::deserialize_from_slice(&encoded).unwrap();
        assert_eq!(original, decoded);
    }

    #[test]
    fn test_deserialize_invalid_data() {
        let invalid_data = Bytes::from_static(b"invalid messagepack data");

        let result: Result<TestStruct, _> = MessagePackDeserializer::deserialize(&invalid_data);
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            ParseError::MessagePackParseError
        ));
    }

    #[test]
    fn test_deserialize_empty_data() {
        let empty_data = Bytes::from_static(b"");

        let result: Result<TestStruct, _> = MessagePackDeserializer::deserialize(&empty_data);
        assert!(result.is_err());
    }

    #[test]
    fn test_from_bytes_helper() {
        let original = create_test_data();
        let encoded = rmp_serde::to_vec(&original).unwrap();
        let bytes = Bytes::from(encoded);

        let decoded: TestStruct = from_bytes(&bytes).unwrap();
        assert_eq!(original, decoded);
    }

    #[test]
    fn test_from_slice_helper() {
        let original = create_test_data();
        let encoded = rmp_serde::to_vec(&original).unwrap();

        let decoded: TestStruct = from_slice(&encoded).unwrap();
        assert_eq!(original, decoded);
    }

    #[test]
    fn test_large_payload() {
        let large_data = TestStruct {
            id: u64::MAX,
            name: "x".repeat(10000),
            values: vec![0.0; 10000],
        };

        let encoded = rmp_serde::to_vec(&large_data).unwrap();
        let bytes = Bytes::from(encoded);

        let decoded: TestStruct = MessagePackDeserializer::deserialize(&bytes).unwrap();
        assert_eq!(large_data.id, decoded.id);
        assert_eq!(large_data.name, decoded.name);
        assert_eq!(large_data.values.len(), decoded.values.len());
    }

    #[test]
    fn test_nested_structure() {
        #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
        struct Nested {
            level: u32,
            child: Option<Box<Nested>>,
        }

        let original = Nested {
            level: 1,
            child: Some(Box::new(Nested {
                level: 2,
                child: Some(Box::new(Nested { level: 3, child: None })),
            })),
        };

        let encoded = rmp_serde::to_vec(&original).unwrap();
        let bytes = Bytes::from(encoded);

        let decoded: Nested = MessagePackDeserializer::deserialize(&bytes).unwrap();
        assert_eq!(original, decoded);
    }
}
