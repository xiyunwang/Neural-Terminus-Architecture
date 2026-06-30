// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Apache-2.0

//! 验证结果定义
//!
//! 本模块定义验证器输出的验证结果结构，包含决策状态、
//! 修正动作和审计元数据。

use crate::shared_types::{
    modification::{AuditMetadata, ModificationRecord, MAX_MODIFICATION_CHAIN},
    NTAAction, TypeError,
};
use serde::{Deserialize, Serialize};

/// 验证结果 - 验证器输出
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ValidationResult {
    /// 验证状态
    pub status: ValidationStatus,
    /// 原始动作副本
    pub original_action: NTAAction,
    /// 修正后动作（当status为Modify时）
    pub modified_action: Option<NTAAction>,
    /// 决策置信度 (0.0-1.0)
    pub confidence_score: f32,
    /// 修正轨迹记录
    pub modification_chain: Vec<ModificationRecord>,
    /// 是否需要人工复核
    pub human_review_flag: bool,
    /// 审计元数据
    pub audit_metadata: AuditMetadata,
}

impl ValidationResult {
    /// 创建新的验证结果
    ///
    /// # 参数
    /// - `status`: 验证状态
    /// - `original_action`: 原始动作
    /// - `confidence_score`: 决策置信度
    /// - `audit_metadata`: 审计元数据
    pub fn new(
        status: ValidationStatus,
        original_action: NTAAction,
        confidence_score: f32,
        audit_metadata: AuditMetadata,
    ) -> Self {
        Self {
            status,
            original_action,
            modified_action: None,
            confidence_score,
            modification_chain: Vec::new(),
            human_review_flag: false,
            audit_metadata,
        }
    }

    /// 设置修正后动作
    ///
    /// 自动将状态设置为Modify
    pub fn with_modified_action(mut self, action: NTAAction) -> Self {
        self.status = ValidationStatus::Modify;
        self.modified_action = Some(action);
        self
    }

    /// 添加修正记录
    ///
    /// # 错误
    /// 如果修正链长度超过最大值，返回错误
    pub fn add_modification(&mut self, record: ModificationRecord) -> Result<(), TypeError> {
        if self.modification_chain.len() >= MAX_MODIFICATION_CHAIN {
            return Err(TypeError::ModificationChainTooLong(
                self.modification_chain.len(),
            ));
        }
        self.modification_chain.push(record);
        Ok(())
    }

    /// 标记需要人工复核
    pub fn require_human_review(mut self) -> Self {
        self.human_review_flag = true;
        self
    }

    /// 验证结果完整性
    pub fn validate(&self) -> Result<(), TypeError> {
        // 如果状态为Modify，必须有修正后动作
        if self.status == ValidationStatus::Modify && self.modified_action.is_none() {
            return Err(TypeError::SerializationFailed(
                "Modify状态必须有修正后动作".to_string(),
            ));
        }

        // 验证修正链长度
        if self.modification_chain.len() > MAX_MODIFICATION_CHAIN {
            return Err(TypeError::ModificationChainTooLong(
                self.modification_chain.len(),
            ));
        }

        // 验证置信度范围
        if !(0.0..=1.0).contains(&self.confidence_score) {
            return Err(TypeError::SerializationFailed(format!(
                "置信度必须在0.0-1.0之间: {}",
                self.confidence_score
            )));
        }

        Ok(())
    }

    /// 获取最终动作（修正后或原始动作）
    pub fn final_action(&self) -> &NTAAction {
        self.modified_action
            .as_ref()
            .unwrap_or(&self.original_action)
    }

    /// 是否允许执行
    pub fn is_allowed(&self) -> bool {
        matches!(
            self.status,
            ValidationStatus::Pass | ValidationStatus::Modify
        )
    }

    /// 是否被拒绝
    pub fn is_blocked(&self) -> bool {
        self.status == ValidationStatus::Block
    }

    /// 是否已升级
    pub fn is_escalated(&self) -> bool {
        self.status == ValidationStatus::Escalate
    }
}

/// 验证状态枚举
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum ValidationStatus {
    /// 通过 - 直接执行原始动作
    Pass = 0x01,
    /// 修正 - 执行修正后动作
    Modify = 0x02,
    /// 拒绝 - 阻止执行
    Block = 0x03,
    /// 升级 - 转人工审核
    Escalate = 0x04,
}

impl ValidationStatus {
    /// 从u8解析验证状态
    pub fn from_u8(value: u8) -> Result<Self, TypeError> {
        match value {
            0x01 => Ok(ValidationStatus::Pass),
            0x02 => Ok(ValidationStatus::Modify),
            0x03 => Ok(ValidationStatus::Block),
            0x04 => Ok(ValidationStatus::Escalate),
            _ => Err(TypeError::InvalidValidationStatus(value)),
        }
    }

    /// 获取状态码
    pub fn as_u8(&self) -> u8 {
        *self as u8
    }
}

impl TryFrom<u8> for ValidationStatus {
    type Error = TypeError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        ValidationStatus::from_u8(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared_types::{
        modification::ModificationType, ActionComponent, ComponentMetadata, ComponentType,
        SemanticFingerprint,
    };
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use uuid::Uuid;

    fn create_test_action() -> NTAAction {
        NTAAction {
            version: 1,
            action_id: Uuid::nil(),
            timestamp: 1234567890,
            session_id: Uuid::nil(),
            components: vec![ActionComponent {
                component_id: 0,
                component_type: ComponentType::FileRead {
                    path: PathBuf::from("/test"),
                    offset: None,
                    limit: None,
                },
                parameters: BTreeMap::new(),
                metadata: ComponentMetadata::default(),
                risk_indicators: vec![],
            }],
            semantic_fingerprint: SemanticFingerprint::new([0u8; 32], vec![0.0; 384], 0.85)
                .unwrap(),
        }
    }

    fn create_test_metadata() -> AuditMetadata {
        AuditMetadata {
            validator_version: String::from("1.0.0"),
            rule_ids_matched: vec![],
            processing_time_ms: 10.0,
            timestamp: 1234567890,
            validator_instance_id: Uuid::nil(),
        }
    }

    #[test]
    fn test_validation_status_encoding() {
        assert_eq!(ValidationStatus::Pass as u8, 0x01);
        assert_eq!(ValidationStatus::Modify as u8, 0x02);
        assert_eq!(ValidationStatus::Block as u8, 0x03);
        assert_eq!(ValidationStatus::Escalate as u8, 0x04);
    }

    #[test]
    fn test_validation_status_from_u8() {
        assert_eq!(
            ValidationStatus::from_u8(0x01).unwrap(),
            ValidationStatus::Pass
        );
        assert_eq!(
            ValidationStatus::from_u8(0x02).unwrap(),
            ValidationStatus::Modify
        );
        assert_eq!(
            ValidationStatus::from_u8(0x03).unwrap(),
            ValidationStatus::Block
        );
        assert_eq!(
            ValidationStatus::from_u8(0x04).unwrap(),
            ValidationStatus::Escalate
        );
        assert!(ValidationStatus::from_u8(0x05).is_err());
    }

    #[test]
    fn test_validation_result_pass() {
        let action = create_test_action();
        let metadata = create_test_metadata();
        let result = ValidationResult::new(ValidationStatus::Pass, action.clone(), 0.95, metadata);

        assert!(result.is_allowed());
        assert!(!result.is_blocked());
        assert!(!result.is_escalated());
        assert_eq!(result.final_action(), &action);
    }

    #[test]
    fn test_validation_result_modify() {
        let action = create_test_action();
        let modified_action = create_test_action();
        let metadata = create_test_metadata();
        let result = ValidationResult::new(ValidationStatus::Pass, action, 0.95, metadata)
            .with_modified_action(modified_action.clone());

        assert!(result.is_allowed());
        assert_eq!(result.status, ValidationStatus::Modify);
        assert_eq!(result.final_action(), &modified_action);
    }

    #[test]
    fn test_validation_result_block() {
        let action = create_test_action();
        let metadata = create_test_metadata();
        let result = ValidationResult::new(ValidationStatus::Block, action.clone(), 0.99, metadata);

        assert!(!result.is_allowed());
        assert!(result.is_blocked());
        assert!(!result.is_escalated());
        assert_eq!(result.final_action(), &action);
    }

    #[test]
    fn test_add_modification() {
        let action = create_test_action();
        let metadata = create_test_metadata();
        let mut result = ValidationResult::new(ValidationStatus::Pass, action, 0.95, metadata);

        let record = ModificationRecord {
            step: 1,
            modification_type: ModificationType::PathRewrite,
            original_value: String::from("/old"),
            modified_value: String::from("/new"),
            reason: String::from("安全策略"),
            rule_id: Some(String::from("RULE-001")),
        };

        assert!(result.add_modification(record).is_ok());
        assert_eq!(result.modification_chain.len(), 1);
    }

    #[test]
    fn test_modification_chain_limit() {
        let action = create_test_action();
        let metadata = create_test_metadata();
        let mut result = ValidationResult::new(ValidationStatus::Pass, action, 0.95, metadata);

        // 添加超过最大限制的修正记录
        for i in 0..MAX_MODIFICATION_CHAIN + 1 {
            let record = ModificationRecord {
                step: (i + 1) as u32,
                modification_type: ModificationType::ParameterChange,
                original_value: String::from("old"),
                modified_value: String::from("new"),
                reason: String::from("测试"),
                rule_id: None,
            };

            let res = result.add_modification(record);
            if i < MAX_MODIFICATION_CHAIN {
                assert!(res.is_ok());
            } else {
                assert!(res.is_err());
            }
        }
    }

    #[test]
    fn test_validation_with_modify_requires_modified_action() {
        let action = create_test_action();
        let metadata = create_test_metadata();
        let result = ValidationResult::new(ValidationStatus::Modify, action, 0.95, metadata);

        // Modify状态但没有修正后动作应该验证失败
        assert!(result.validate().is_err());
    }

    #[test]
    fn test_serialization_roundtrip() {
        let action = create_test_action();
        let metadata = create_test_metadata();
        let result = ValidationResult::new(ValidationStatus::Pass, action, 0.95, metadata)
            .require_human_review();

        let json = serde_json::to_string(&result).unwrap();
        let deserialized: ValidationResult = serde_json::from_str(&json).unwrap();
        assert_eq!(result, deserialized);
    }
}
