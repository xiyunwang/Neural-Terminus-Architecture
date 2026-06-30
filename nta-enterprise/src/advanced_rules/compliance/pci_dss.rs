// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! PCI DSS支付卡数据安全规则
//!
//! 实现支付卡行业数据安全标准（PCI DSS）相关的持卡人数据（CHD）
//! 保护规则，包括PAN加密传输、CVV存储限制等功能。
//!
//! ## 规则列表
//!
//! - `PCI-CHD-001`: 持卡人数据外发加密
//! - `PCI-CHD-002`: CVV码存储拦截
//! - `PCI-AUTH-001`: 支付系统特权访问审计
//!
//! ## 参考条款
//!
//! - Requirement 3: 保护存储的持卡人数据
//! - Requirement 4: 加密传输持卡人数据
//! - Requirement 8: 识别并验证对系统组件的访问

use crate::rule_engine::{
    Action, AlertLevel, AtomicCondition, ConditionNode, LogLevel, Operator, Rule, RuleMetadata,
    TransformOp, Transformation,
};

/// PCI DSS支付数据处理规则构建器
pub struct PCIDSSPayment;

impl PCIDSSPayment {
    /// 创建PCI DSS支付卡数据保护规则集
    ///
    /// 返回预定义的PCI DSS合规模则列表，涵盖持卡人数据（CHD）保护要求。
    ///
    /// # 规则详情
    ///
    /// 1. **PCI-CHD-001** (优先级: 99)
    ///    - 检测：PAN数据且传输未加密
    ///    - 动作：修改加密、要求确认
    ///
    /// 2. **PCI-CHD-002** (优先级: 100)
    ///    - 检测：尝试存储完整磁道数据或CVV
    ///    - 动作：阻断处理
    ///
    /// 3. **PCI-AUTH-001** (优先级: 95)
    ///    - 检测：支付系统特权访问
    ///    - 动作：强制MFA、审计日志
    ///
    /// # 示例
    ///
    /// ```rust
    /// use nta_enterprise::advanced_rules::compliance::PCIDSSPayment;
    ///
    /// let rules = PCIDSSPayment::create_rules();
    /// assert!(!rules.is_empty());
    /// ```
    pub fn create_rules() -> Vec<Rule> {
        vec![
            Self::create_pan_encryption_rule(),
            Self::create_cvv_storage_rule(),
            Self::create_privileged_access_rule(),
        ]
    }

    /// 创建持卡人数据外发加密规则
    fn create_pan_encryption_rule() -> Rule {
        Rule {
            rule_id: String::from("PCI-CHD-001"),
            name: String::from("持卡人数据外发加密"),
            description: Some(String::from("PAN必须通过强加密传输")),
            priority: 99,
            enabled: true,
            tags: vec![String::from("PCI-DSS"), String::from("CHD"), String::from("加密")],
            conditions: ConditionNode::All {
                conditions: vec![
                    // 数据类型为PAN
                    ConditionNode::Atomic {
                        condition: AtomicCondition::new(
                            "$.data.type",
                            Operator::Equals,
                            serde_json::json!("PAN"),
                        ),
                    },
                    // 传输未加密
                    ConditionNode::Atomic {
                        condition: AtomicCondition::new(
                            "$.transmission.encrypted",
                            Operator::Equals,
                            serde_json::json!(false),
                        ),
                    },
                ],
            },
            actions: vec![
                Action::Modify {
                    transformations: vec![Transformation {
                        field: String::from("transmission.encryption"),
                        operation: TransformOp::Set {
                            value: serde_json::json!("TLS1.3"),
                        },
                    }],
                },
                Action::RequireConfirmation {
                    message: String::from("持卡人数据将以未加密形式传输，是否继续？"),
                    level: AlertLevel::Critical,
                },
                Action::AuditLog {
                    level: LogLevel::Error,
                    template: String::from(
                        "未加密PAN传输尝试: merchant={{merchant_id}}, destination={{dest_ip}}, action=blocked"
                    ),
                },
            ],
            metadata: RuleMetadata {
                author: String::from("pci-compliance-team"),
                created_at: String::from("2024-01-01"),
                version: String::from("1.0.0"),
                checksum: None,
            },
        }
    }

    /// 创建CVV码存储拦截规则
    fn create_cvv_storage_rule() -> Rule {
        Rule {
            rule_id: String::from("PCI-CHD-002"),
            name: String::from("CVV码存储拦截"),
            description: Some(String::from("禁止存储完整磁道数据或CVV2/CVC2/CID")),
            priority: 100,
            enabled: true,
            tags: vec![String::from("PCI-DSS"), String::from("CVV"), String::from("存储限制")],
            conditions: ConditionNode::Atomic {
                condition: AtomicCondition::new(
                    "$.data.operation",
                    Operator::In,
                    serde_json::json!(["store_full_track", "store_cvv", "store_cvc2", "store_cid"]),
                ),
            },
            actions: vec![
                Action::Block {
                    reason: String::from("PCI-DSS Requirement 3.2: 禁止存储敏感认证数据"),
                },
                Action::AuditLog {
                    level: LogLevel::Error,
                    template: String::from(
                        "违规存储尝试: merchant={{merchant_id}}, data_type={{sensitive_data_type}}, action=blocked, violation=PCI-DSS-3.2"
                    ),
                },
                Action::Escalate {
                    to: String::from("pci-security@company.com"),
                    priority: String::from("critical"),
                },
            ],
            metadata: RuleMetadata {
                author: String::from("pci-compliance-team"),
                created_at: String::from("2024-01-01"),
                version: String::from("1.0.0"),
                checksum: None,
            },
        }
    }

    /// 创建支付系统特权访问审计规则
    fn create_privileged_access_rule() -> Rule {
        Rule {
            rule_id: String::from("PCI-AUTH-001"),
            name: String::from("支付系统特权访问审计"),
            description: Some(String::from("记录所有支付系统特权访问，强制MFA验证")),
            priority: 95,
            enabled: true,
            tags: vec![String::from("PCI-DSS"), String::from("访问控制"), String::from("MFA")],
            conditions: ConditionNode::All {
                conditions: vec![
                    ConditionNode::Atomic {
                        condition: AtomicCondition::new(
                            "$.resource.type",
                            Operator::Equals,
                            serde_json::json!("payment_system"),
                        ),
                    },
                    ConditionNode::Atomic {
                        condition: AtomicCondition::new(
                            "$.context.user.privileged",
                            Operator::Equals,
                            serde_json::json!(true),
                        ),
                    },
                ],
            },
            actions: vec![
                Action::RequireConfirmation {
                    message: String::from("特权访问支付系统，需要多因素认证确认。"),
                    level: AlertLevel::Critical,
                },
                Action::AuditLog {
                    level: LogLevel::Info,
                    template: String::from(
                        "特权访问: user={{user_id}}, system={{system_name}}, action={{operation}}, mfa={{mfa_status}}, timestamp={{timestamp}}"
                    ),
                },
            ],
            metadata: RuleMetadata {
                author: String::from("pci-compliance-team"),
                created_at: String::from("2024-01-01"),
                version: String::from("1.0.0"),
                checksum: None,
            },
        }
    }

    /// 创建PAN显示掩码规则
    ///
    /// 用于在日志或显示中自动掩码PAN号码，仅显示最后4位。
    ///
    /// # 示例
    ///
    /// ```rust
    /// use nta_enterprise::advanced_rules::compliance::PCIDSSPayment;
    ///
    /// let mask_rule = PCIDSSPayment::create_pan_masking_rule();
    /// assert_eq!(mask_rule.rule_id, "PCI-MASK-001");
    /// ```
    pub fn create_pan_masking_rule() -> Rule {
        Rule {
            rule_id: String::from("PCI-MASK-001"),
            name: String::from("PAN显示掩码"),
            description: Some(String::from("在显示或日志中掩码PAN，仅显示最后4位")),
            priority: 90,
            enabled: true,
            tags: vec![
                String::from("PCI-DSS"),
                String::from("PAN"),
                String::from("掩码"),
            ],
            conditions: ConditionNode::Atomic {
                condition: AtomicCondition::new(
                    "$.data.type",
                    Operator::Equals,
                    serde_json::json!("PAN"),
                ),
            },
            actions: vec![
                Action::Modify {
                    transformations: vec![Transformation {
                        field: String::from("data.pan_display"),
                        operation: TransformOp::Replace {
                            from: String::from("^(\\d{6})(\\d{6})(\\d{4})$"),
                            to: String::from("******$3"),
                        },
                    }],
                },
                Action::AuditLog {
                    level: LogLevel::Info,
                    template: String::from(
                        "PAN掩码处理: merchant={{merchant_id}}, masked_pan={{pan_masked}}",
                    ),
                },
            ],
            metadata: RuleMetadata {
                author: String::from("pci-compliance-team"),
                created_at: String::from("2024-01-01"),
                version: String::from("1.0.0"),
                checksum: None,
            },
        }
    }

    /// 创建支付卡数据保留期限规则
    ///
    /// 用于强制执行支付卡数据的保留期限策略。
    ///
    /// # 示例
    ///
    /// ```rust
    /// use nta_enterprise::advanced_rules::compliance::PCIDSSPayment;
    ///
    /// let retention_rule = PCIDSSPayment::create_retention_rule();
    /// assert_eq!(retention_rule.rule_id, "PCI-RET-001");
    /// ```
    pub fn create_retention_rule() -> Rule {
        Rule {
            rule_id: String::from("PCI-RET-001"),
            name: String::from("支付卡数据保留期限"),
            description: Some(String::from("超出保留期限的CHD需要安全删除")),
            priority: 85,
            enabled: true,
            tags: vec![String::from("PCI-DSS"), String::from("CHD"), String::from("保留期限")],
            conditions: ConditionNode::All {
                conditions: vec![
                    ConditionNode::Atomic {
                        condition: AtomicCondition::new(
                            "$.data.type",
                            Operator::In,
                            serde_json::json!(["PAN", "CHD"]),
                        ),
                    },
                    ConditionNode::Atomic {
                        condition: AtomicCondition::new(
                            "$.data.retention_expired",
                            Operator::Equals,
                            serde_json::json!(true),
                        ),
                    },
                ],
            },
            actions: vec![
                Action::Modify {
                    transformations: vec![Transformation {
                        field: String::from("data.action"),
                        operation: TransformOp::Set {
                            value: serde_json::json!("secure_delete"),
                        },
                    }],
                },
                Action::RequireConfirmation {
                    message: String::from("检测到超出保留期限的支付卡数据，将执行安全删除。是否继续？"),
                    level: AlertLevel::Warning,
                },
                Action::AuditLog {
                    level: LogLevel::Info,
                    template: String::from("CHD保留到期: data_id={{data_id}}, retention_date={{retention_date}}, action=secure_delete_scheduled"),
                },
            ],
            metadata: RuleMetadata {
                author: String::from("pci-compliance-team"),
                created_at: String::from("2024-01-01"),
                version: String::from("1.0.0"),
                checksum: None,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pci_rules_creation() {
        let rules = PCIDSSPayment::create_rules();
        assert_eq!(rules.len(), 3);

        let rule_ids: Vec<_> = rules.iter().map(|r| r.rule_id.clone()).collect();
        assert!(rule_ids.contains(&String::from("PCI-CHD-001")));
        assert!(rule_ids.contains(&String::from("PCI-CHD-002")));
        assert!(rule_ids.contains(&String::from("PCI-AUTH-001")));
    }

    #[test]
    fn test_pan_encryption_rule() {
        let rules = PCIDSSPayment::create_rules();
        let rule = rules.iter().find(|r| r.rule_id == "PCI-CHD-001").unwrap();

        assert_eq!(rule.priority, 99);
        assert_eq!(rule.actions.len(), 3);

        match &rule.conditions {
            ConditionNode::All { conditions } => {
                assert_eq!(conditions.len(), 2);
            }
            _ => panic!("期望All条件节点"),
        }
    }

    #[test]
    fn test_cvv_storage_rule() {
        let rules = PCIDSSPayment::create_rules();
        let rule = rules.iter().find(|r| r.rule_id == "PCI-CHD-002").unwrap();

        assert_eq!(rule.priority, 100);
        assert_eq!(rule.actions.len(), 3);
    }

    #[test]
    fn test_pan_masking_rule() {
        let rule = PCIDSSPayment::create_pan_masking_rule();
        assert_eq!(rule.rule_id, "PCI-MASK-001");
        assert_eq!(rule.priority, 90);
    }

    #[test]
    fn test_retention_rule() {
        let rule = PCIDSSPayment::create_retention_rule();
        assert_eq!(rule.rule_id, "PCI-RET-001");
        assert_eq!(rule.priority, 85);
    }

    #[test]
    fn test_pci_rule_validation() {
        let rules = PCIDSSPayment::create_rules();
        for rule in &rules {
            assert!(rule.validate().is_ok(), "规则 {} 验证失败", rule.rule_id);
        }
    }
}
