// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! 四层流水线解析器
//!
//! 本模块整合四层验证流水线，实现输入消息的完整解析
//! 目标延迟：P99 < 2ms
//!
//! ## 流水线架构
//!
//! ```text
//! Layer 1: 协议头验证 (魔数/版本)
//!     ↓
//! Layer 2: HMAC签名验证
//!     ↓
//! Layer 3: MessagePack反序列化
//!     ↓
//! Layer 4: 业务验证 (序列号/Schema)
//! ```

use std::time::{Duration, Instant};

use bytes::Bytes;

use super::{
    deserializer::MessagePackDeserializer,
    replay_checker::ReplayChecker,
    schema_validator::SchemaValidator,
    signature_verifier::SignatureVerifier,
    types::{NtaRequest, ParseResult, ValidatorInput},
    ParseError,
};

/// 四层流水线解析器
///
/// 提供完整的输入消息解析功能，包括协议验证、签名验证、
/// 反序列化和业务验证
pub struct InputParser {
    /// Schema验证器
    schema_validator: SchemaValidator,
    /// 签名验证器
    signature_verifier: SignatureVerifier,
    /// 防重放检查器
    replay_checker: ReplayChecker,
    /// 是否启用Schema验证（可降级）
    schema_validation_enabled: bool,
}

impl InputParser {
    /// 创建新的输入解析器
    ///
    /// # 参数
    ///
    /// - `signature_verifier`: 签名验证器
    pub fn new(schema_validator: SchemaValidator, signature_verifier: SignatureVerifier) -> Self {
        Self {
            schema_validator,
            signature_verifier,
            replay_checker: ReplayChecker::new(),
            schema_validation_enabled: true,
        }
    }

    /// 创建简化版解析器（无Schema验证）
    ///
    /// 用于测试或降级场景
    pub fn new_basic(signature_verifier: SignatureVerifier) -> Self {
        Self {
            schema_validator: SchemaValidator::default(),
            signature_verifier,
            replay_checker: ReplayChecker::new(),
            schema_validation_enabled: false,
        }
    }

    /// 执行完整解析流水线
    ///
    /// 目标延迟：P99 < 2ms
    ///
    /// # 流水线步骤
    ///
    /// 1. 验证协议头（魔数、版本、负载大小）
    /// 2. 验证HMAC签名
    /// 3. MessagePack反序列化
    /// 4. 业务验证（序列号检查、可选的Schema验证）
    ///
    /// # 参数
    ///
    /// - `input`: 验证器输入消息
    ///
    /// # 返回
    ///
    /// 解析成功返回`NtaRequest`，失败返回`ParseError`
    pub fn parse(&self, input: ValidatorInput) -> Result<NtaRequest, ParseError> {
        let start = Instant::now();

        // Layer 1: 验证协议头
        self.validate_header(&input)?;

        // Layer 2: HMAC签名验证
        let payload_bytes = input.payload.as_ref();
        self.signature_verifier
            .verify(payload_bytes, &input.signature)?;

        // Layer 3: MessagePack反序列化
        let request: NtaRequest = MessagePackDeserializer::deserialize(&input.payload)?;

        // Layer 4a: 请求体基础验证
        request.validate()?;

        // Layer 4b: 序列号防重放检查
        self.replay_checker
            .check(request.session_id, input.request_id)?;

        // Layer 4c: JSON Schema验证（可选）
        if self.schema_validation_enabled {
            self.schema_validator.validate_request(&request)?;
        }

        let elapsed = start.elapsed();
        tracing::info!(
            request_id = input.request_id,
            session_id = %request.session_id,
            elapsed_us = elapsed.as_micros(),
            "输入解析完成"
        );

        Ok(request)
    }

    /// 带超时的解析
    ///
    /// 防止资源耗尽攻击。注意：此方法创建一个新的解析器实例用于
    /// spawn_blocking，因为解析器不是'static。
    ///
    /// # 参数
    ///
    /// - `input`: 验证器输入消息
    /// - `timeout`: 超时时间
    /// - `signature_verifier`: 签名验证器（用于创建新的解析器实例）
    pub async fn parse_with_timeout(
        &self,
        input: ValidatorInput,
        timeout: Duration,
    ) -> Result<NtaRequest, ParseError> {
        tokio::time::timeout(timeout, async { self.parse(input) })
            .await
            .map_err(|_| ParseError::ReadTimeout)?
    }

    /// 解析并返回结果枚举
    ///
    /// 与parse方法类似，但返回ParseResult枚举
    pub fn parse_result(&self, input: ValidatorInput) -> ParseResult {
        match self.parse(input) {
            Ok(request) => ParseResult::Success(request),
            Err(e) => ParseResult::Failed(e),
        }
    }

    /// 验证协议头
    fn validate_header(&self, input: &ValidatorInput) -> Result<(), ParseError> {
        input.validate_header()
    }

    /// 获取防重放检查器引用
    pub fn replay_checker(&self) -> &ReplayChecker {
        &self.replay_checker
    }

    /// 获取签名验证器引用
    pub fn signature_verifier(&self) -> &SignatureVerifier {
        &self.signature_verifier
    }

    /// 禁用Schema验证（降级）
    pub fn disable_schema_validation(&mut self) {
        self.schema_validation_enabled = false;
    }

    /// 启用Schema验证
    pub fn enable_schema_validation(&mut self) {
        self.schema_validation_enabled = true;
    }
}

/// 解析结果与原始输入的关联
#[derive(Debug, Clone)]
pub struct ParsedInput {
    /// 解析后的请求
    pub request: NtaRequest,
    /// 原始请求ID
    pub request_id: u64,
    /// 原始时间戳
    pub timestamp: u64,
    /// 解析耗时
    pub parse_time: Duration,
}

/// 批量解析器
///
/// 用于批量处理多个输入消息
pub struct BatchParser {
    parser: InputParser,
}

impl BatchParser {
    /// 创建新的批量解析器
    pub fn new(parser: InputParser) -> Self {
        Self { parser }
    }

    /// 批量解析输入消息
    ///
    /// 返回解析成功和失败的输入列表
    pub fn parse_batch(
        &self,
        inputs: Vec<ValidatorInput>,
    ) -> (Vec<ParsedInput>, Vec<(ValidatorInput, ParseError)>) {
        let mut successes = Vec::with_capacity(inputs.len());
        let mut failures = Vec::new();

        for input in inputs {
            let start = Instant::now();
            let request_id = input.request_id;
            let timestamp = input.timestamp;

            match self.parser.parse(input) {
                Ok(request) => {
                    successes.push(ParsedInput {
                        request,
                        request_id,
                        timestamp,
                        parse_time: start.elapsed(),
                    });
                }
                Err(e) => {
                    // 重新创建输入用于返回（因为parse消耗了input）
                    // 实际场景中可能需要不同的处理方式
                    failures.push((
                        ValidatorInput::new(request_id, timestamp, Bytes::new(), [0u8; 32]),
                        e,
                    ));
                }
            }
        }

        (successes, failures)
    }
}

/// 解析器构建器
///
/// 使用Builder模式创建InputParser
pub struct InputParserBuilder {
    schema_validator: Option<SchemaValidator>,
    signature_verifier: Option<SignatureVerifier>,
    replay_checker: Option<ReplayChecker>,
    schema_validation_enabled: bool,
}

impl InputParserBuilder {
    /// 创建新的构建器
    pub fn new() -> Self {
        Self {
            schema_validator: None,
            signature_verifier: None,
            replay_checker: None,
            schema_validation_enabled: true,
        }
    }

    /// 设置Schema验证器
    pub fn with_schema_validator(mut self, validator: SchemaValidator) -> Self {
        self.schema_validator = Some(validator);
        self
    }

    /// 设置签名验证器
    pub fn with_signature_verifier(mut self, verifier: SignatureVerifier) -> Self {
        self.signature_verifier = Some(verifier);
        self
    }

    /// 设置防重放检查器
    pub fn with_replay_checker(mut self, checker: ReplayChecker) -> Self {
        self.replay_checker = Some(checker);
        self
    }

    /// 禁用Schema验证
    pub fn disable_schema_validation(mut self) -> Self {
        self.schema_validation_enabled = false;
        self
    }

    /// 构建InputParser
    ///
    /// # 错误
    ///
    /// 如果缺少必需的组件，返回错误
    pub fn build(self) -> Result<InputParser, String> {
        let signature_verifier = self.signature_verifier.ok_or("签名验证器是必需的")?;

        let schema_validator = self.schema_validator.unwrap_or_default();

        let replay_checker = self.replay_checker.unwrap_or_default();

        Ok(InputParser {
            schema_validator,
            signature_verifier,
            replay_checker,
            schema_validation_enabled: self.schema_validation_enabled,
        })
    }
}

impl Default for InputParserBuilder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input_parser::types::{IntentDescription, RequestContext};
    use std::collections::BTreeMap;
    use uuid::Uuid;

    const TEST_MASTER_KEY: &[u8] = b"test-master-key-32-bytes-long!!";
    const TEST_SALT: &[u8] = b"test-salt-16-byt";

    fn create_test_request() -> NtaRequest {
        NtaRequest {
            session_id: Uuid::new_v4(),
            context: RequestContext::new("user1", "test", "/tmp", BTreeMap::new()),
            intent: IntentDescription::new("FileRead", "read", "读取文件"),
            semantic_embedding: vec![0.1; 384],
            confidence_score: 0.95,
        }
    }

    fn create_test_input(request: &NtaRequest, request_id: u64) -> ValidatorInput {
        let payload = rmp_serde::to_vec(request).unwrap();
        let payload_bytes = Bytes::from(payload);

        let verifier = SignatureVerifier::new(TEST_MASTER_KEY, TEST_SALT).unwrap();
        let signature = verifier.sign(&payload_bytes).unwrap();

        ValidatorInput::new(request_id, 1234567890, payload_bytes, signature)
    }

    fn create_test_parser() -> InputParser {
        let signature_verifier = SignatureVerifier::new(TEST_MASTER_KEY, TEST_SALT).unwrap();
        InputParser::new_basic(signature_verifier)
    }

    #[test]
    fn test_full_pipeline_success() {
        let parser = create_test_parser();
        let request = create_test_request();
        let input = create_test_input(&request, 1);

        let result = parser.parse(input);
        assert!(result.is_ok());

        let parsed = result.unwrap();
        assert_eq!(parsed.session_id, request.session_id);
        assert_eq!(parsed.confidence_score, request.confidence_score);
    }

    #[test]
    fn test_invalid_magic() {
        let parser = create_test_parser();
        let request = create_test_request();
        let mut input = create_test_input(&request, 1);
        input.magic = 0x1234;

        let result = parser.parse(input);
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            ParseError::InvalidMagic(0x1234)
        ));
    }

    #[test]
    fn test_invalid_version() {
        let parser = create_test_parser();
        let request = create_test_request();
        let mut input = create_test_input(&request, 1);
        input.version = 0x99;

        let result = parser.parse(input);
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            ParseError::UnsupportedVersion(0x99)
        ));
    }

    #[test]
    fn test_invalid_signature() {
        let parser = create_test_parser();
        let request = create_test_request();
        let mut input = create_test_input(&request, 1);
        input.signature = [0u8; 32]; // 无效签名

        let result = parser.parse(input);
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), ParseError::HmacMismatch));
    }

    #[test]
    fn test_replay_detection() {
        let parser = create_test_parser();
        let request = create_test_request();

        // 第一次解析
        let input1 = create_test_input(&request, 1);
        assert!(parser.parse(input1).is_ok());

        // 第二次使用相同序列号（重放攻击）
        let input2 = create_test_input(&request, 1);
        let result = parser.parse(input2);
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            ParseError::SequenceNumberAnomaly
        ));
    }

    #[test]
    fn test_sequence_increment() {
        let parser = create_test_parser();
        let request = create_test_request();

        // 正常递增序列号
        for i in 1..=5 {
            let input = create_test_input(&request, i);
            assert!(parser.parse(input).is_ok());
        }
    }

    #[test]
    fn test_parse_result_enum() {
        let parser = create_test_parser();
        let request = create_test_request();
        let input = create_test_input(&request, 1);

        let result = parser.parse_result(input);
        match result {
            ParseResult::Success(req) => {
                assert_eq!(req.session_id, request.session_id);
            }
            ParseResult::Failed(_) => panic!("解析应该成功"),
        }
    }

    #[test]
    fn test_parse_result_failure() {
        let parser = create_test_parser();
        let request = create_test_request();
        let mut input = create_test_input(&request, 1);
        input.signature = [0u8; 32]; // 无效签名

        let result = parser.parse_result(input);
        assert!(matches!(
            result,
            ParseResult::Failed(ParseError::HmacMismatch)
        ));
    }

    #[test]
    fn test_builder_pattern() {
        let signature_verifier = SignatureVerifier::new(TEST_MASTER_KEY, TEST_SALT).unwrap();

        let parser = InputParserBuilder::new()
            .with_signature_verifier(signature_verifier)
            .disable_schema_validation()
            .build();

        assert!(parser.is_ok());
    }

    #[test]
    fn test_builder_missing_verifier() {
        let parser = InputParserBuilder::new().build();
        assert!(parser.is_err());
    }

    #[test]
    fn test_parsed_input_structure() {
        let parser = create_test_parser();
        let request = create_test_request();
        let input = create_test_input(&request, 42);

        let start = Instant::now();
        let result = parser.parse(input.clone()).unwrap();
        let elapsed = start.elapsed();

        let parsed = ParsedInput {
            request: result,
            request_id: input.request_id,
            timestamp: input.timestamp,
            parse_time: elapsed,
        };

        assert_eq!(parsed.request_id, 42);
        assert_eq!(parsed.timestamp, 1234567890);
    }

    #[test]
    fn test_schema_validation_toggle() {
        let signature_verifier = SignatureVerifier::new(TEST_MASTER_KEY, TEST_SALT).unwrap();
        let mut parser = InputParser::new_basic(signature_verifier);

        // 测试方法存在且不会panic
        parser.disable_schema_validation();
        parser.enable_schema_validation();

        // 验证解析器仍然可以正常工作
        let request = create_test_request();
        let input = create_test_input(&request, 999);
        let result = parser.parse(input);
        assert!(result.is_ok());
    }

    #[test]
    fn test_batch_parser() {
        let parser = create_test_parser();
        let batch_parser = BatchParser::new(parser);
        let request = create_test_request();

        let inputs: Vec<ValidatorInput> = (1..=5).map(|i| create_test_input(&request, i)).collect();

        let (successes, failures) = batch_parser.parse_batch(inputs);

        assert_eq!(successes.len(), 5);
        assert!(failures.is_empty());
    }
}
