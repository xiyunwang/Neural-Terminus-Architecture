// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Apache-2.0

//! 审计日志定义 - W3C Verifiable Credentials格式
//!
//! 本模块定义符合W3C Verifiable Credentials标准的审计日志结构，
//! 用于记录验证决策和提供可验证的审计追踪。

use serde::{Deserialize, Serialize};

/// W3C VC标准上下文URL
pub const W3C_CREDENTIALS_CONTEXT: &str = "https://www.w3.org/2018/credentials/v1";
/// NTA专用上下文URL
pub const NTA_CONTEXT: &str = "https://nta.example.com/context/v1";

/// NTA审计日志 - W3C Verifiable Credentials格式
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NTAAuditLog {
    /// @context - 固定上下文数组
    #[serde(rename = "@context")]
    pub context: Vec<String>,
    /// 日志ID (UUID)
    pub id: String,
    /// 类型声明
    #[serde(rename = "type")]
    pub log_type: Vec<String>,
    /// 签发者（验证器实例DID）
    pub issuer: String,
    /// 签发时间 (ISO 8601)
    pub issuance_date: String,
    /// 凭证主题（核心审计内容）
    #[serde(rename = "credentialSubject")]
    pub credential_subject: CredentialSubject,
    /// 数字签名证明
    pub proof: Proof,
    /// 前一条日志哈希（Merkle链）
    pub previous_log_hash: Option<String>,
}

impl NTAAuditLog {
    /// 创建新的审计日志
    ///
    /// # 参数
    /// - `id`: 日志唯一标识
    /// - `issuer`: 签发者DID
    /// - `issuance_date`: 签发时间（ISO 8601格式）
    /// - `credential_subject`: 凭证主题
    /// - `proof`: 数字签名证明
    pub fn new(
        id: impl Into<String>,
        issuer: impl Into<String>,
        issuance_date: impl Into<String>,
        credential_subject: CredentialSubject,
        proof: Proof,
    ) -> Self {
        Self {
            context: vec![W3C_CREDENTIALS_CONTEXT.to_string(), NTA_CONTEXT.to_string()],
            id: id.into(),
            log_type: vec![
                String::from("VerifiableCredential"),
                String::from("NTAAuditLog"),
            ],
            issuer: issuer.into(),
            issuance_date: issuance_date.into(),
            credential_subject,
            proof,
            previous_log_hash: None,
        }
    }

    /// 设置前一条日志哈希（建立Merkle链）
    pub fn with_previous_hash(mut self, hash: impl Into<String>) -> Self {
        self.previous_log_hash = Some(hash.into());
        self
    }

    /// 验证日志结构完整性
    pub fn validate(&self) -> Result<(), String> {
        // 验证上下文
        if self.context.len() < 2 {
            return Err(String::from("上下文必须包含W3C和NTA上下文"));
        }
        if !self.context.contains(&W3C_CREDENTIALS_CONTEXT.to_string()) {
            return Err(String::from("缺少W3C凭证上下文"));
        }

        // 验证类型
        if !self
            .log_type
            .contains(&String::from("VerifiableCredential"))
        {
            return Err(String::from("类型必须包含VerifiableCredential"));
        }

        // 验证凭证主题
        self.credential_subject.validate()?;

        // 验证签名证明
        self.proof.validate()?;

        Ok(())
    }

    /// 获取会话ID
    pub fn session_id(&self) -> &str {
        &self.credential_subject.session_id
    }

    /// 获取决策结果
    pub fn decision(&self) -> &str {
        &self.credential_subject.decision.outcome
    }
}

/// 凭证主题 - 核心审计内容
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CredentialSubject {
    /// 会话ID
    pub session_id: String,
    /// 请求摘要
    pub request: RequestSummary,
    /// 决策摘要
    pub decision: DecisionSummary,
    /// 匹配的规则列表
    pub rules_matched: Vec<String>,
    /// 处理耗时（毫秒）
    pub processing_time_ms: f64,
}

impl CredentialSubject {
    /// 创建新的凭证主题
    pub fn new(
        session_id: impl Into<String>,
        request: RequestSummary,
        decision: DecisionSummary,
        processing_time_ms: f64,
    ) -> Self {
        Self {
            session_id: session_id.into(),
            request,
            decision,
            rules_matched: Vec::new(),
            processing_time_ms,
        }
    }

    /// 添加匹配的规则ID
    pub fn add_rule(&mut self, rule_id: impl Into<String>) {
        self.rules_matched.push(rule_id.into());
    }

    /// 验证凭证主题完整性
    pub fn validate(&self) -> Result<(), String> {
        if self.session_id.is_empty() {
            return Err(String::from("会话ID不能为空"));
        }
        if self.processing_time_ms < 0.0 {
            return Err(String::from("处理耗时不能为负数"));
        }
        self.request.validate()?;
        self.decision.validate()?;
        Ok(())
    }
}

/// 请求摘要
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RequestSummary {
    /// 动作ID
    pub action_id: String,
    /// 动作类型
    pub action_type: String,
    /// 原始动作描述（脱敏后）
    pub description: String,
    /// 风险等级 (0.0-1.0)
    pub risk_level: f32,
}

impl RequestSummary {
    /// 创建新的请求摘要
    pub fn new(
        action_id: impl Into<String>,
        action_type: impl Into<String>,
        description: impl Into<String>,
        risk_level: f32,
    ) -> Self {
        Self {
            action_id: action_id.into(),
            action_type: action_type.into(),
            description: description.into(),
            risk_level,
        }
    }

    /// 验证请求摘要完整性
    pub fn validate(&self) -> Result<(), String> {
        if self.action_id.is_empty() {
            return Err(String::from("动作ID不能为空"));
        }
        if self.action_type.is_empty() {
            return Err(String::from("动作类型不能为空"));
        }
        if !(0.0..=1.0).contains(&self.risk_level) {
            return Err(String::from("风险等级必须在0.0-1.0之间"));
        }
        Ok(())
    }
}

/// 决策摘要
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecisionSummary {
    /// 决策结果（Pass/Modify/Block/Escalate）
    pub outcome: String,
    /// 决策理由
    pub reason: String,
    /// 置信度分数 (0.0-1.0)
    pub confidence: f32,
    /// 是否需要人工复核
    pub human_review_required: bool,
    /// 修正动作描述（如适用）
    pub modification_summary: Option<String>,
}

impl DecisionSummary {
    /// 创建新的决策摘要
    pub fn new(outcome: impl Into<String>, reason: impl Into<String>, confidence: f32) -> Self {
        Self {
            outcome: outcome.into(),
            reason: reason.into(),
            confidence,
            human_review_required: false,
            modification_summary: None,
        }
    }

    /// 标记需要人工复核
    pub fn require_human_review(mut self) -> Self {
        self.human_review_required = true;
        self
    }

    /// 设置修正动作描述
    pub fn with_modification(mut self, summary: impl Into<String>) -> Self {
        self.modification_summary = Some(summary.into());
        self
    }

    /// 验证决策摘要完整性
    pub fn validate(&self) -> Result<(), String> {
        if self.outcome.is_empty() {
            return Err(String::from("决策结果不能为空"));
        }
        if !(0.0..=1.0).contains(&self.confidence) {
            return Err(String::from("置信度必须在0.0-1.0之间"));
        }
        Ok(())
    }
}

/// 数字签名证明
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Proof {
    /// 签名类型（如 "Ed25519Signature2020"）
    #[serde(rename = "type")]
    pub proof_type: String,
    /// 签名创建时间 (ISO 8601)
    pub created: String,
    /// 签名目的
    pub proof_purpose: String,
    /// 验证方法（公钥DID）
    pub verification_method: String,
    /// 签名值（Base64编码）
    pub proof_value: String,
}

impl Proof {
    /// 创建新的签名证明
    pub fn new(
        proof_type: impl Into<String>,
        created: impl Into<String>,
        verification_method: impl Into<String>,
        proof_value: impl Into<String>,
    ) -> Self {
        Self {
            proof_type: proof_type.into(),
            created: created.into(),
            proof_purpose: String::from("assertionMethod"),
            verification_method: verification_method.into(),
            proof_value: proof_value.into(),
        }
    }

    /// 验证签名证明完整性
    pub fn validate(&self) -> Result<(), String> {
        if self.proof_type.is_empty() {
            return Err(String::from("签名类型不能为空"));
        }
        if self.created.is_empty() {
            return Err(String::from("创建时间不能为空"));
        }
        if self.verification_method.is_empty() {
            return Err(String::from("验证方法不能为空"));
        }
        if self.proof_value.is_empty() {
            return Err(String::from("签名值不能为空"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_test_proof() -> Proof {
        Proof::new(
            "Ed25519Signature2020",
            "2024-01-01T00:00:00Z",
            "did:nta:validator#key-1",
            "base64signature",
        )
    }

    fn create_test_request() -> RequestSummary {
        RequestSummary::new("action-001", "FileRead", "读取文件 /tmp/test.txt", 0.1)
    }

    fn create_test_decision() -> DecisionSummary {
        DecisionSummary::new("Pass", "正常操作", 0.95)
    }

    fn create_test_subject() -> CredentialSubject {
        CredentialSubject::new(
            "session-001",
            create_test_request(),
            create_test_decision(),
            15.5,
        )
    }

    fn create_test_log() -> NTAAuditLog {
        NTAAuditLog::new(
            "log-001",
            "did:nta:validator:instance-1",
            "2024-01-01T00:00:00Z",
            create_test_subject(),
            create_test_proof(),
        )
    }

    #[test]
    fn test_audit_log_creation() {
        let log = create_test_log();

        assert_eq!(log.context.len(), 2);
        assert!(log.context.contains(&W3C_CREDENTIALS_CONTEXT.to_string()));
        assert_eq!(log.id, "log-001");
        assert!(log.log_type.contains(&String::from("VerifiableCredential")));
        assert_eq!(log.issuer, "did:nta:validator:instance-1");
    }

    #[test]
    fn test_audit_log_with_previous_hash() {
        let log = create_test_log().with_previous_hash("previous-hash-123");
        assert_eq!(
            log.previous_log_hash,
            Some(String::from("previous-hash-123"))
        );
    }

    #[test]
    fn test_credential_subject_validation() {
        let subject = create_test_subject();
        assert!(subject.validate().is_ok());

        let mut invalid_subject = subject.clone();
        invalid_subject.session_id = String::new();
        assert!(invalid_subject.validate().is_err());

        let mut invalid_subject = subject;
        invalid_subject.processing_time_ms = -1.0;
        assert!(invalid_subject.validate().is_err());
    }

    #[test]
    fn test_request_summary_validation() {
        let request = create_test_request();
        assert!(request.validate().is_ok());

        let invalid = RequestSummary::new("", "type", "desc", 0.5);
        assert!(invalid.validate().is_err());

        let invalid = RequestSummary::new("id", "", "desc", 0.5);
        assert!(invalid.validate().is_err());

        let invalid = RequestSummary::new("id", "type", "desc", 1.5);
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn test_decision_summary_validation() {
        let decision = create_test_decision();
        assert!(decision.validate().is_ok());

        let invalid = DecisionSummary::new("", "reason", 0.5);
        assert!(invalid.validate().is_err());

        let invalid = DecisionSummary::new("Pass", "reason", 1.5);
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn test_decision_summary_builder() {
        let decision = DecisionSummary::new("Modify", "路径重写", 0.9)
            .require_human_review()
            .with_modification("移至回收站");

        assert!(decision.human_review_required);
        assert_eq!(
            decision.modification_summary,
            Some(String::from("移至回收站"))
        );
    }

    #[test]
    fn test_proof_validation() {
        let proof = create_test_proof();
        assert!(proof.validate().is_ok());

        let invalid = Proof::new("", "2024-01-01T00:00:00Z", "did", "sig");
        assert!(invalid.validate().is_err());

        let invalid = Proof::new("type", "", "did", "sig");
        assert!(invalid.validate().is_err());

        let invalid = Proof::new("type", "2024-01-01T00:00:00Z", "", "sig");
        assert!(invalid.validate().is_err());

        let invalid = Proof::new("type", "2024-01-01T00:00:00Z", "did", "");
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn test_serialization_roundtrip() {
        let log = create_test_log();
        let json = serde_json::to_string(&log).unwrap();
        let deserialized: NTAAuditLog = serde_json::from_str(&json).unwrap();
        assert_eq!(log, deserialized);
    }

    #[test]
    fn test_serialization_format() {
        let log = create_test_log();
        let json = serde_json::to_string_pretty(&log).unwrap();

        // 验证关键字段存在
        assert!(json.contains("@context"));
        assert!(json.contains("VerifiableCredential"));
        assert!(json.contains("credentialSubject"));
        assert!(json.contains("proof"));
    }

    #[test]
    fn test_session_id_and_decision_accessors() {
        let log = create_test_log();
        assert_eq!(log.session_id(), "session-001");
        assert_eq!(log.decision(), "Pass");
    }

    #[test]
    fn test_add_rule() {
        let mut subject = create_test_subject();
        assert!(subject.rules_matched.is_empty());

        subject.add_rule("RULE-001");
        subject.add_rule(String::from("RULE-002"));

        assert_eq!(subject.rules_matched.len(), 2);
        assert_eq!(subject.rules_matched[0], "RULE-001");
        assert_eq!(subject.rules_matched[1], "RULE-002");
    }
}
