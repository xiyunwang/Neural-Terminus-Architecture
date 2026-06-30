// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Apache-2.0

//! 修改记录定义
//!
//! 本模块定义动作修正过程中的修改记录和审计元数据结构。

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// 修正链最大长度限制（防止无限修正）
pub const MAX_MODIFICATION_CHAIN: usize = 10;

/// 修改记录 - 追踪每次修正
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModificationRecord {
    /// 修正步骤序号（从1开始）
    pub step: u32,
    /// 修正类型
    pub modification_type: ModificationType,
    /// 原始值（JSON序列化）
    pub original_value: String,
    /// 修正后值（JSON序列化）
    pub modified_value: String,
    /// 修正理由
    pub reason: String,
    /// 触发的规则ID（如有）
    pub rule_id: Option<String>,
}

/// 修改类型枚举
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum ModificationType {
    /// 路径重写（如删除→移至回收站）
    PathRewrite = 0x01,
    /// 参数变更
    ParameterChange = 0x02,
    /// 操作替换
    OperationReplace = 0x03,
    /// 添加约束
    AddConstraint = 0x04,
    /// 要求确认
    RequireConfirm = 0x05,
}

impl ModificationType {
    /// 从u8解析修改类型
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x01 => Some(ModificationType::PathRewrite),
            0x02 => Some(ModificationType::ParameterChange),
            0x03 => Some(ModificationType::OperationReplace),
            0x04 => Some(ModificationType::AddConstraint),
            0x05 => Some(ModificationType::RequireConfirm),
            _ => None,
        }
    }

    /// 获取类型码
    pub fn as_u8(&self) -> u8 {
        *self as u8
    }

    /// 获取人类可读的描述
    pub fn description(&self) -> &'static str {
        match self {
            ModificationType::PathRewrite => "路径重写",
            ModificationType::ParameterChange => "参数变更",
            ModificationType::OperationReplace => "操作替换",
            ModificationType::AddConstraint => "添加约束",
            ModificationType::RequireConfirm => "要求确认",
        }
    }
}

/// 审计元数据
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditMetadata {
    /// 验证器版本（语义版本）
    pub validator_version: String,
    /// 匹配的规则列表
    pub rule_ids_matched: Vec<String>,
    /// 处理耗时（毫秒）
    pub processing_time_ms: f64,
    /// 完成时间戳
    pub timestamp: u64,
    /// 验证器实例标识
    pub validator_instance_id: Uuid,
}

impl AuditMetadata {
    /// 创建新的审计元数据
    ///
    /// # 参数
    /// - `validator_version`: 验证器版本号
    /// - `validator_instance_id`: 验证器实例ID
    /// - `timestamp`: 完成时间戳
    pub fn new(validator_version: String, validator_instance_id: Uuid, timestamp: u64) -> Self {
        Self {
            validator_version,
            rule_ids_matched: Vec::new(),
            processing_time_ms: 0.0,
            timestamp,
            validator_instance_id,
        }
    }

    /// 添加匹配的规则ID
    pub fn add_rule_id(&mut self, rule_id: impl Into<String>) {
        self.rule_ids_matched.push(rule_id.into());
    }

    /// 设置处理耗时
    pub fn with_processing_time(mut self, ms: f64) -> Self {
        self.processing_time_ms = ms;
        self
    }

    /// 验证元数据完整性
    pub fn validate(&self) -> Result<(), String> {
        if self.validator_version.is_empty() {
            return Err(String::from("验证器版本不能为空"));
        }
        if self.processing_time_ms < 0.0 {
            return Err(String::from("处理耗时不能为负数"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_modification_type_encoding() {
        assert_eq!(ModificationType::PathRewrite as u8, 0x01);
        assert_eq!(ModificationType::ParameterChange as u8, 0x02);
        assert_eq!(ModificationType::OperationReplace as u8, 0x03);
        assert_eq!(ModificationType::AddConstraint as u8, 0x04);
        assert_eq!(ModificationType::RequireConfirm as u8, 0x05);
    }

    #[test]
    fn test_modification_type_from_u8() {
        assert_eq!(
            ModificationType::from_u8(0x01).unwrap(),
            ModificationType::PathRewrite
        );
        assert_eq!(
            ModificationType::from_u8(0x02).unwrap(),
            ModificationType::ParameterChange
        );
        assert_eq!(
            ModificationType::from_u8(0x03).unwrap(),
            ModificationType::OperationReplace
        );
        assert_eq!(
            ModificationType::from_u8(0x04).unwrap(),
            ModificationType::AddConstraint
        );
        assert_eq!(
            ModificationType::from_u8(0x05).unwrap(),
            ModificationType::RequireConfirm
        );
        assert!(ModificationType::from_u8(0x06).is_none());
    }

    #[test]
    fn test_modification_type_description() {
        assert_eq!(ModificationType::PathRewrite.description(), "路径重写");
        assert_eq!(ModificationType::ParameterChange.description(), "参数变更");
        assert_eq!(ModificationType::OperationReplace.description(), "操作替换");
        assert_eq!(ModificationType::AddConstraint.description(), "添加约束");
        assert_eq!(ModificationType::RequireConfirm.description(), "要求确认");
    }

    #[test]
    fn test_audit_metadata() {
        let mut metadata = AuditMetadata::new(String::from("1.0.0"), Uuid::nil(), 1234567890);

        assert_eq!(metadata.validator_version, "1.0.0");
        assert!(metadata.rule_ids_matched.is_empty());

        metadata.add_rule_id("RULE-001");
        metadata.add_rule_id(String::from("RULE-002"));

        assert_eq!(metadata.rule_ids_matched.len(), 2);

        let metadata = metadata.with_processing_time(15.5);
        assert_eq!(metadata.processing_time_ms, 15.5);

        assert!(metadata.validate().is_ok());
    }

    #[test]
    fn test_audit_metadata_validation() {
        let invalid_metadata = AuditMetadata {
            validator_version: String::new(),
            rule_ids_matched: vec![],
            processing_time_ms: 0.0,
            timestamp: 0,
            validator_instance_id: Uuid::nil(),
        };

        assert!(invalid_metadata.validate().is_err());

        let invalid_metadata = AuditMetadata {
            validator_version: String::from("1.0.0"),
            rule_ids_matched: vec![],
            processing_time_ms: -1.0,
            timestamp: 0,
            validator_instance_id: Uuid::nil(),
        };

        assert!(invalid_metadata.validate().is_err());
    }

    #[test]
    fn test_modification_record_serialization() {
        let record = ModificationRecord {
            step: 1,
            modification_type: ModificationType::PathRewrite,
            original_value: String::from("/old/path"),
            modified_value: String::from("/new/path"),
            reason: String::from("安全策略要求"),
            rule_id: Some(String::from("RULE-001")),
        };

        let json = serde_json::to_string(&record).unwrap();
        let deserialized: ModificationRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(record, deserialized);
    }
}
