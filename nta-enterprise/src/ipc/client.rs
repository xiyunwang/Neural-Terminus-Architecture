// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! 验证器异步客户端 (IPC-006)
//!
//! 整合所有IPC组件，提供完整的同步/异步API。

use std::sync::Arc;
use std::time::Duration;

use super::codec::MessageCodec;
use super::degradation::DegradationManager;
use super::error::{IpcError, TimeoutError};
use super::message::{
    IntentDescription, RequestContext, RequestHeader, RequestPayload, ResponseHeader,
    ResponsePayload, ResponseStatus, ValidatorRequest, ValidatorResponse,
};
use super::security::{SecurityLayer, SequenceValidation};
use super::timeout::{TimeoutConfig, TimeoutExecutor};

/// 客户端配置
#[derive(Debug, Clone)]
pub struct ClientConfig {
    /// 验证器地址
    pub validator_addr: String,
    /// 连接超时
    pub connect_timeout: Duration,
    /// 请求超时配置
    pub timeout_config: TimeoutConfig,
    /// 主密钥（32字节）
    pub master_key: [u8; 32],
    /// 健康检查间隔（秒）
    pub health_check_interval_secs: u64,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            validator_addr: "127.0.0.1:50051".to_string(),
            connect_timeout: Duration::from_secs(5),
            timeout_config: TimeoutConfig::default(),
            master_key: [0u8; 32],
            health_check_interval_secs: 30,
        }
    }
}

impl ClientConfig {
    /// 快速模式配置
    pub fn fast() -> Self {
        Self {
            timeout_config: TimeoutConfig::fast(),
            ..Default::default()
        }
    }

    /// 可靠模式配置
    pub fn reliable() -> Self {
        Self {
            timeout_config: TimeoutConfig::reliable(),
            ..Default::default()
        }
    }

    /// 设置主密钥
    pub fn with_master_key(mut self, key: [u8; 32]) -> Self {
        self.master_key = key;
        self
    }

    /// 设置验证器地址
    pub fn with_addr(mut self, addr: impl Into<String>) -> Self {
        self.validator_addr = addr.into();
        self
    }
}

/// 验证器异步客户端
#[derive(Debug)]
pub struct ValidatorClient {
    config: ClientConfig,
    codec: MessageCodec,
    security: SecurityLayer,
    timeout: TimeoutExecutor,
    degradation: Arc<DegradationManager>,
}

impl ValidatorClient {
    /// 创建新的客户端
    ///
    /// # 参数
    /// - `config`: 客户端配置
    ///
    /// # 错误
    /// - `IpcError::InvalidKey`: 密钥无效
    pub fn new(config: ClientConfig) -> Result<Self, IpcError> {
        let security = SecurityLayer::new(config.master_key)?;
        let degradation = Arc::new(DegradationManager::with_config(
            Duration::from_secs(config.health_check_interval_secs),
            3,
        ));

        Ok(Self {
            config: config.clone(),
            codec: MessageCodec,
            security,
            timeout: TimeoutExecutor::new(config.timeout_config.clone()),
            degradation,
        })
    }

    /// 获取降级管理器
    pub fn degradation_manager(&self) -> Arc<DegradationManager> {
        self.degradation.clone()
    }

    /// 验证请求（主API）
    ///
    /// 目标延迟：<10ms P99（IPC层）
    ///
    /// # 参数
    /// - `request`: 验证请求
    ///
    /// # 返回
    /// 验证结果
    pub async fn validate(
        &self,
        request: ValidationRequest,
    ) -> Result<ValidationResponse, IpcError> {
        // 1. 检查降级状态
        if let Some(degraded_response) = self.degradation.handle_request() {
            return Ok(ValidationResponse::from_degraded(degraded_response));
        }

        // 2. 构建请求消息
        let validator_request = self.build_request(request)?;

        // 3. 执行带超时的请求
        let response = self
            .timeout
            .execute(|| async { self.send_request(validator_request.clone()).await })
            .await
            .map_err(|e| match e {
                TimeoutError::OperationFailed(err) => err,
                TimeoutError::MaxRetriesExceeded => IpcError::RequestTimeout {
                    retry: self.config.timeout_config.max_retries,
                },
                TimeoutError::Cancelled => IpcError::RequestTimeout { retry: 0 },
            })?;

        // 4. 解析响应
        let result = self.parse_response(response)?;

        // 5. 记录成功（用于恢复检测）
        self.degradation.record_success();

        Ok(result)
    }

    /// 同步验证API（便捷方法）
    ///
    /// 注意：此方法会创建或使用现有tokio运行时
    pub fn validate_sync(
        &self,
        request: ValidationRequest,
    ) -> Result<ValidationResponse, IpcError> {
        // 尝试使用当前运行时
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => handle.block_on(self.validate(request)),
            Err(_) => {
                // 无当前运行时，创建新运行时
                let rt = tokio::runtime::Runtime::new()
                    .map_err(|e| IpcError::InternalError(e.to_string()))?;
                rt.block_on(self.validate(request))
            }
        }
    }

    /// 批量验证（流式处理）
    pub async fn validate_batch(
        &self,
        requests: Vec<ValidationRequest>,
    ) -> Vec<Result<ValidationResponse, IpcError>> {
        let mut results = Vec::with_capacity(requests.len());

        for request in requests {
            let result = self.validate(request).await;
            results.push(result);
        }

        results
    }

    /// 启动健康检查循环（后台任务）
    ///
    /// 应在应用启动时调用
    pub async fn start_health_check(self: Arc<Self>) {
        let degradation = self.degradation.clone();
        degradation.start_health_check_loop().await;
    }

    /// 构建验证器请求
    fn build_request(&self, request: ValidationRequest) -> Result<ValidatorRequest, IpcError> {
        let payload = RequestPayload {
            session_id: request.session_id,
            context: request.context,
            intent: request.intent,
            semantic_embedding: request.semantic_embedding,
            confidence_score: request.confidence_score,
        };

        let payload_bytes = self.codec.serialize_payload(&payload)?;

        let header = RequestHeader::new(self.security.next_sequence(), payload_bytes.len() as u32);

        Ok(ValidatorRequest::new(header, payload_bytes, [0u8; 32]))
    }

    /// 发送请求（模拟实现）
    ///
    /// 实际实现应通过gRPC/QUIC发送
    async fn send_request(&self, request: ValidatorRequest) -> Result<ValidatorResponse, IpcError> {
        // 序列号验证
        // 使用session_id作为序列号验证的key
        // 注意：实际应从请求payload中解析session_id
        // 这里简化处理，使用request_id作为session标识
        let _session_id = uuid::Uuid::from_u64_pair(request.header.request_id, 0);
        match self
            .security
            .validate_sequence(uuid::Uuid::nil(), request.header.request_id)
        {
            Ok(SequenceValidation::Valid) => {}
            Ok(SequenceValidation::LargeGap(gap)) => {
                tracing::warn!(gap = gap, "序列号跳跃过大");
            }
            Ok(SequenceValidation::Duplicate) => {
                return Err(IpcError::ReplayAttackDetected { seq: request.header.request_id });
            }
            Err(e) => return Err(e),
        }

        // 编码请求
        let signing_key = self.security.get_signing_key();
        let _encoded = self.codec.encode_request(&request, &signing_key)?;

        // TODO: 实际网络发送
        // 这里模拟网络往返
        tokio::time::sleep(Duration::from_micros(100)).await;

        // 模拟响应
        let mock_response = self.create_mock_response(&request)?;
        Ok(mock_response)
    }

    /// 创建模拟响应（用于测试）
    fn create_mock_response(
        &self,
        request: &ValidatorRequest,
    ) -> Result<ValidatorResponse, IpcError> {
        let payload = ResponsePayload {
            status: ResponseStatus::Pass,
            original_action: None,
            modified_action: None,
            confidence_score: 0.95,
            modification_chain: vec![],
            human_review_flag: false,
            audit_metadata: None,
            error_message: None,
        };

        let result_bytes = self.codec.serialize_payload(&payload)?;

        let header = ResponseHeader::new(
            request.header.request_id,
            ResponseStatus::Pass,
            result_bytes.len() as u32,
        );

        let signing_key = self.security.get_signing_key();
        self.codec
            .encode_response(
                &ValidatorResponse::new(header, result_bytes, [0u8; 32]),
                &signing_key,
            )
            .map(|bytes| {
                // 解码以获取签名
                self.codec.decode_response(&bytes, &signing_key).unwrap()
            })
    }

    /// 解析验证器响应
    fn parse_response(&self, response: ValidatorResponse) -> Result<ValidationResponse, IpcError> {
        let payload: ResponsePayload = self.codec.deserialize_payload(&response.result)?;

        Ok(ValidationResponse {
            status: payload.status,
            confidence_score: payload.confidence_score,
            human_review_required: payload.human_review_flag,
            error_message: payload.error_message,
        })
    }
}

/// 验证请求（用户友好的封装）
#[derive(Debug, Clone)]
pub struct ValidationRequest {
    pub session_id: uuid::Uuid,
    pub context: RequestContext,
    pub intent: IntentDescription,
    pub semantic_embedding: Vec<f32>,
    pub confidence_score: f32,
}

impl ValidationRequest {
    /// 创建新的验证请求
    pub fn new(
        session_id: uuid::Uuid,
        action_type: impl Into<String>,
        operation: impl Into<String>,
    ) -> Self {
        Self {
            session_id,
            context: RequestContext {
                user_id: String::new(),
                process_name: String::new(),
                working_directory: String::new(),
                environment: std::collections::HashMap::new(),
            },
            intent: IntentDescription {
                action_type: action_type.into(),
                operation: operation.into(),
                target_path: None,
                parameters: std::collections::HashMap::new(),
                intent_description: String::new(),
            },
            semantic_embedding: vec![],
            confidence_score: 1.0,
        }
    }

    /// 设置用户ID
    pub fn with_user_id(mut self, user_id: impl Into<String>) -> Self {
        self.context.user_id = user_id.into();
        self
    }

    /// 设置语义嵌入向量
    pub fn with_semantic_embedding(mut self, embedding: Vec<f32>) -> Self {
        self.semantic_embedding = embedding;
        self
    }

    /// 设置置信度分数
    pub fn with_confidence(mut self, score: f32) -> Self {
        self.confidence_score = score;
        self
    }
}

/// 验证响应
#[derive(Debug, Clone)]
pub struct ValidationResponse {
    pub status: ResponseStatus,
    pub confidence_score: f32,
    pub human_review_required: bool,
    pub error_message: Option<String>,
}

impl ValidationResponse {
    /// 从降级响应创建
    fn from_degraded(degraded: super::degradation::DegradedResponse) -> Self {
        Self {
            status: degraded.status,
            confidence_score: if degraded.status == ResponseStatus::Pass {
                1.0
            } else {
                0.0
            },
            human_review_required: degraded.human_review_required,
            error_message: Some(degraded.reason),
        }
    }

    /// 是否通过
    pub fn is_pass(&self) -> bool {
        self.status == ResponseStatus::Pass
    }

    /// 是否阻断
    pub fn is_blocked(&self) -> bool {
        self.status == ResponseStatus::Block
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_test_client() -> ValidatorClient {
        let config = ClientConfig::default().with_master_key([0x42u8; 32]);
        ValidatorClient::new(config).unwrap()
    }

    #[tokio::test]
    async fn test_validate_request() {
        let client = create_test_client();

        let request = ValidationRequest::new(uuid::Uuid::new_v4(), "FileRead", "read")
            .with_user_id("user-001")
            .with_confidence(0.95);

        let response = client.validate(request).await;
        assert!(response.is_ok(), "Validation failed: {:?}", response.err());

        let response = response.unwrap();
        assert_eq!(response.status, ResponseStatus::Pass);
    }

    #[test]
    fn test_validate_sync() {
        let client = create_test_client();

        let request = ValidationRequest::new(uuid::Uuid::new_v4(), "FileRead", "read");

        let response = client.validate_sync(request);
        assert!(response.is_ok());
    }

    #[tokio::test]
    async fn test_batch_validate() {
        let client = create_test_client();

        let requests: Vec<_> = (0..5)
            .map(|i| {
                ValidationRequest::new(uuid::Uuid::new_v4(), "FileRead", &format!("read-{}", i))
            })
            .collect();

        let results = client.validate_batch(requests).await;
        assert_eq!(results.len(), 5);
        assert!(results.iter().all(|r| r.is_ok()));
    }

    #[tokio::test]
    async fn test_degraded_mode() {
        let client = create_test_client();

        // 手动降级
        client
            .degradation_manager()
            .degrade_to(crate::ipc::DegradationStrategy::PassThrough { audit_enabled: true });

        let request = ValidationRequest::new(uuid::Uuid::new_v4(), "FileRead", "read");
        let response = client.validate(request).await.unwrap();

        assert_eq!(response.status, ResponseStatus::Pass);
    }

    #[test]
    fn test_validation_request_builder() {
        let request = ValidationRequest::new(uuid::Uuid::new_v4(), "FileRead", "read")
            .with_user_id("user-001")
            .with_confidence(0.85);

        assert_eq!(request.context.user_id, "user-001");
        assert_eq!(request.confidence_score, 0.85);
    }
}
