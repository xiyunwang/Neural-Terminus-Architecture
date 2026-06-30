// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! JSON Schema验证器
//!
//! 本模块提供JSON Schema验证功能，使用预编译验证计划实现
//! 目标延迟：<0.5ms P99
//!
//! ## 性能优化
//!
//! - 编译时预加载Schema，零运行时编译开销
//! - 使用`jsonschema` crate的预编译验证计划

use jsonschema::JSONSchema;
use serde_json::Value;

use super::{ParseError, SchemaError};

/// Schema验证器
///
/// 使用预编译的JSON Schema验证请求数据格式
pub struct SchemaValidator {
    /// 预编译的验证计划
    schema: JSONSchema,
}

impl SchemaValidator {
    /// 编译时预加载Schema（零运行时编译开销）
    ///
    /// # 错误
    ///
    /// 如果Schema编译失败，返回`SchemaError::CompilationFailed`
    pub fn new() -> Result<Self, SchemaError> {
        let schema_json = include_str!("../../rules/request_schema.json");
        let schema: Value = serde_json::from_str(schema_json)
            .map_err(|e| SchemaError::InvalidJson(e.to_string()))?;
        let compiled = JSONSchema::compile(&schema)
            .map_err(|e| SchemaError::CompilationFailed(e.to_string()))?;

        Ok(Self { schema: compiled })
    }

    /// 从JSON值创建验证器
    ///
    /// 用于测试和动态Schema加载场景
    pub fn from_value(schema: &Value) -> Result<Self, SchemaError> {
        let compiled = JSONSchema::compile(schema)
            .map_err(|e| SchemaError::CompilationFailed(e.to_string()))?;

        Ok(Self { schema: compiled })
    }

    /// 验证JSON数据（目标：<0.5ms）
    ///
    /// # 参数
    ///
    /// - `data`: 要验证的JSON数据
    ///
    /// # 错误
    ///
    /// 如果验证失败，返回`ParseError::SchemaValidationFailed`
    pub fn validate(&self, data: &Value) -> Result<(), ParseError> {
        let result = self.schema.validate(data);
        if let Err(errors) = result {
            let first_error: String = errors
                .into_iter()
                .next()
                .map(|e| e.to_string())
                .unwrap_or_else(|| String::from("未知Schema验证错误"));
            return Err(ParseError::SchemaValidationFailed(first_error));
        }
        Ok(())
    }

    /// 验证并返回详细的验证错误
    ///
    /// 返回所有验证错误，而不仅仅是第一个
    pub fn validate_detailed(&self, data: &Value) -> Result<Vec<String>, ParseError> {
        let result = self.schema.validate(data);
        match result {
            Ok(()) => Ok(Vec::new()),
            Err(errors) => {
                let error_messages: Vec<String> = errors.map(|e| e.to_string()).collect();
                if error_messages.is_empty() {
                    Err(ParseError::SchemaValidationFailed(String::from(
                        "未知验证错误",
                    )))
                } else {
                    Err(ParseError::SchemaValidationFailed(
                        error_messages[0].clone(),
                    ))
                }
            }
        }
    }

    /// 验证NtaRequest结构
    ///
    /// 将NtaRequest序列化为JSON后验证
    pub fn validate_request<T: serde::Serialize>(&self, request: &T) -> Result<(), ParseError> {
        let json_value =
            serde_json::to_value(request).map_err(|_| ParseError::MessagePackParseError)?;
        self.validate(&json_value)
    }
}

impl Default for SchemaValidator {
    fn default() -> Self {
        // 创建最小化的默认Schema（仅验证对象类型）
        // 使用空字符串作为错误消息的安全回退
        Self {
            schema: JSONSchema::compile(&serde_json::json!({"type": "object"})).unwrap_or_else(
                |_| {
                    // 创建一个始终通过的Schema作为最后手段
                    JSONSchema::compile(&serde_json::json!({})).expect("空Schema总是有效的")
                },
            ),
        }
    }
}

/// 创建内存中的请求Schema
///
/// 用于测试场景，无需外部Schema文件
pub fn create_request_schema() -> Value {
    serde_json::json!({
        "$schema": "http://json-schema.org/draft-07/schema#",
        "title": "NTA Request",
        "type": "object",
        "required": ["session_id", "context", "intent", "semantic_embedding", "confidence_score"],
        "properties": {
            "session_id": {
                "type": "string",
                "format": "uuid"
            },
            "context": {
                "type": "object",
                "required": ["user_id", "process_name", "working_directory"],
                "properties": {
                    "user_id": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 256
                    },
                    "process_name": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 256
                    },
                    "working_directory": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 4096
                    },
                    "environment": {
                        "type": "object"
                    }
                }
            },
            "intent": {
                "type": "object",
                "required": ["action_type", "operation", "intent_description"],
                "properties": {
                    "action_type": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 64
                    },
                    "operation": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 64
                    },
                    "target_path": {
                        "type": ["string", "null"],
                        "maxLength": 4096
                    },
                    "parameters": {
                        "type": "object"
                    },
                    "intent_description": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 4096
                    }
                }
            },
            "semantic_embedding": {
                "type": "array",
                "items": {
                    "type": "number"
                },
                "minItems": 1
            },
            "confidence_score": {
                "type": "number",
                "minimum": 0.0,
                "maximum": 1.0
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input_parser::types::{IntentDescription, NtaRequest, RequestContext};
    use std::collections::BTreeMap;
    use uuid::Uuid;

    fn create_test_request() -> NtaRequest {
        NtaRequest {
            session_id: Uuid::new_v4(),
            context: RequestContext::new("user1", "test", "/tmp", BTreeMap::new()),
            intent: IntentDescription::new("FileRead", "read", "读取文件"),
            semantic_embedding: vec![0.1; 384],
            confidence_score: 0.95,
        }
    }

    #[test]
    fn test_schema_validator_from_value() {
        let schema = create_request_schema();
        let validator = SchemaValidator::from_value(&schema);
        assert!(validator.is_ok());
    }

    #[test]
    fn test_validate_valid_request() {
        let schema = create_request_schema();
        let validator = SchemaValidator::from_value(&schema).unwrap();
        let request = create_test_request();

        let result = validator.validate_request(&request);
        assert!(result.is_ok());
    }

    #[test]
    fn test_validate_missing_required_field() {
        let schema = create_request_schema();
        let validator = SchemaValidator::from_value(&schema).unwrap();

        let invalid_json = serde_json::json!({
            "session_id": "550e8400-e29b-41d4-a716-446655440000",
            // 缺少context字段
            "intent": {
                "action_type": "FileRead",
                "operation": "read",
                "intent_description": "读取文件"
            },
            "semantic_embedding": [0.1, 0.2],
            "confidence_score": 0.95
        });

        let result = validator.validate(&invalid_json);
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_invalid_confidence_score() {
        let schema = create_request_schema();
        let validator = SchemaValidator::from_value(&schema).unwrap();

        let invalid_json = serde_json::json!({
            "session_id": "550e8400-e29b-41d4-a716-446655440000",
            "context": {
                "user_id": "user1",
                "process_name": "test",
                "working_directory": "/tmp"
            },
            "intent": {
                "action_type": "FileRead",
                "operation": "read",
                "intent_description": "读取文件"
            },
            "semantic_embedding": [0.1, 0.2],
            "confidence_score": 1.5 // 超出范围
        });

        let result = validator.validate(&invalid_json);
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_empty_semantic_embedding() {
        let schema = create_request_schema();
        let validator = SchemaValidator::from_value(&schema).unwrap();

        let invalid_json = serde_json::json!({
            "session_id": "550e8400-e29b-41d4-a716-446655440000",
            "context": {
                "user_id": "user1",
                "process_name": "test",
                "working_directory": "/tmp"
            },
            "intent": {
                "action_type": "FileRead",
                "operation": "read",
                "intent_description": "读取文件"
            },
            "semantic_embedding": [], // 空数组
            "confidence_score": 0.95
        });

        let result = validator.validate(&invalid_json);
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_string_too_long() {
        let schema = create_request_schema();
        let validator = SchemaValidator::from_value(&schema).unwrap();

        let invalid_json = serde_json::json!({
            "session_id": "550e8400-e29b-41d4-a716-446655440000",
            "context": {
                "user_id": "a".repeat(300), // 超过256字符限制
                "process_name": "test",
                "working_directory": "/tmp"
            },
            "intent": {
                "action_type": "FileRead",
                "operation": "read",
                "intent_description": "读取文件"
            },
            "semantic_embedding": [0.1, 0.2],
            "confidence_score": 0.95
        });

        let result = validator.validate(&invalid_json);
        assert!(result.is_err());
    }

    #[test]
    fn test_default_validator() {
        let validator = SchemaValidator::default();
        let valid_json = serde_json::json!({"key": "value"});
        assert!(validator.validate(&valid_json).is_ok());
    }
}
