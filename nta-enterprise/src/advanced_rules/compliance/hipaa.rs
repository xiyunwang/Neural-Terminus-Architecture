// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! HIPAA PHI访问控制规则
//!
//! 实现美国健康保险流通与责任法案（HIPAA）相关的受保护健康信息（PHI）
//! 访问控制规则，包括最小必要原则执行、未授权访问审计等功能。
//!
//! ## 规则列表
//!
//! - `HIPAA-PHI-001`: 最小必要原则执行 - 限制PHI访问仅限于执行工作所需
//! - `HIPAA-PHI-002`: PHI未加密传输拦截
//! - `HIPAA-AUDIT-001`: PHI访问审计日志
//!
//! ## 参考条款
//!
//! - 最小必要原则（Minimum Necessary Standard, 45 CFR 164.502(b)）
//! - 访问控制（45 CFR 164.312(a)）
//! - 审计控制（45 CFR 164.312(b)）

use crate::rule_engine::{
    Action, AlertLevel, AtomicCondition, ConditionNode, LogLevel, Operator, Rule, RuleMetadata,
    TransformOp, Transformation,
};

/// HIPAA PHI访问规则构建器
pub struct HIPAAPHIAccess;

impl HIPAAPHIAccess {
    /// 创建HIPAA PHI访问控制规则集
    ///
    /// 返回预定义的HIPAA合规模则列表，涵盖PHI访问控制和审计要求。
    ///
    /// # 规则详情
    ///
    /// 1. **HIPAA-PHI-001** (优先级: 98)
    ///    - 检测：PHI类型数据且用户角色不在授权列表
    ///    - 动作：阻断、审计日志、上报
    ///
    /// 2. **HIPAA-PHI-002** (优先级: 97)
    ///    - 检测：PHI数据以未加密方式传输
    ///    - 动作：阻断并要求确认
    ///
    /// # 示例
    ///
    /// ```rust
    /// use nta_enterprise::advanced_rules::compliance::HIPAAPHIAccess;
    ///
    /// let rules = HIPAAPHIAccess::create_rules();
    /// assert!(!rules.is_empty());
    /// ```
    pub fn create_rules() -> Vec<Rule> {
        vec![
            Self::create_minimum_necessary_rule(),
            Self::create_encryption_rule(),
            Self::create_audit_rule(),
        ]
    }

    /// 创建最小必要原则执行规则
    fn create_minimum_necessary_rule() -> Rule {
        Rule {
            rule_id: String::from("HIPAA-PHI-001"),
            name: String::from("最小必要原则执行"),
            description: Some(String::from("限制PHI访问仅限于执行工作所需")),
            priority: 98,
            enabled: true,
            tags: vec![String::from("HIPAA"), String::from("PHI"), String::from("最小必要原则")],
            conditions: ConditionNode::All {
                conditions: vec![
                    // 数据类型为PHI
                    ConditionNode::Atomic {
                        condition: AtomicCondition::new(
                            "$.data.type",
                            Operator::Equals,
                            serde_json::json!("PHI"),
                        ),
                    },
                    // 用户角色不在授权列表
                    ConditionNode::Not {
                        condition: Box::new(ConditionNode::Atomic {
                            condition: AtomicCondition::new(
                                "$.context.user.role",
                                Operator::In,
                                serde_json::json!(["physician", "nurse", "billing", "admin"]),
                            ),
                        }),
                    },
                ],
            },
            actions: vec![
                Action::Block {
                    reason: String::from("HIPAA最小必要原则：角色无权访问此PHI"),
                },
                Action::AuditLog {
                    level: LogLevel::Error,
                    template: String::from(
                        "未授权PHI访问尝试: user={{user_id}}, role={{user_role}}, data={{data_id}}, timestamp={{timestamp}}"
                    ),
                },
                Action::Escalate {
                    to: String::from("security@hospital.com"),
                    priority: String::from("critical"),
                },
            ],
            metadata: RuleMetadata {
                author: String::from("hipaa-compliance-team"),
                created_at: String::from("2024-01-01"),
                version: String::from("1.0.0"),
                checksum: None,
            },
        }
    }

    /// 创建PHI加密传输规则
    fn create_encryption_rule() -> Rule {
        Rule {
            rule_id: String::from("HIPAA-PHI-002"),
            name: String::from("PHI未加密传输拦截"),
            description: Some(String::from("确保PHI在传输过程中使用强加密")),
            priority: 97,
            enabled: true,
            tags: vec![
                String::from("HIPAA"),
                String::from("PHI"),
                String::from("加密"),
            ],
            conditions: ConditionNode::All {
                conditions: vec![
                    // 数据类型为PHI
                    ConditionNode::Atomic {
                        condition: AtomicCondition::new(
                            "$.data.type",
                            Operator::Equals,
                            serde_json::json!("PHI"),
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
                Action::Block {
                    reason: String::from("HIPAA安全规则：PHI传输必须使用加密通道"),
                },
                Action::RequireConfirmation {
                    message: String::from("PHI数据将以未加密形式传输，是否继续？"),
                    level: AlertLevel::Critical,
                },
            ],
            metadata: RuleMetadata {
                author: String::from("hipaa-compliance-team"),
                created_at: String::from("2024-01-01"),
                version: String::from("1.0.0"),
                checksum: None,
            },
        }
    }

    /// 创建PHI访问审计规则
    fn create_audit_rule() -> Rule {
        Rule {
            rule_id: String::from("HIPAA-AUDIT-001"),
            name: String::from("PHI访问审计日志"),
            description: Some(String::from("记录所有PHI访问操作以满足审计要求")),
            priority: 50,
            enabled: true,
            tags: vec![String::from("HIPAA"), String::from("PHI"), String::from("审计")],
            conditions: ConditionNode::Atomic {
                condition: AtomicCondition::new(
                    "$.data.type",
                    Operator::Equals,
                    serde_json::json!("PHI"),
                ),
            },
            actions: vec![
                Action::AuditLog {
                    level: LogLevel::Info,
                    template: String::from(
                        "PHI访问记录: user={{user_id}}, patient={{patient_id}}, action={{action_type}}, data_type={{phi_category}}, timestamp={{timestamp}}"
                    ),
                },
            ],
            metadata: RuleMetadata {
                author: String::from("hipaa-compliance-team"),
                created_at: String::from("2024-01-01"),
                version: String::from("1.0.0"),
                checksum: None,
            },
        }
    }

    /// 创建PHI数据脱敏规则
    ///
    /// 用于在日志或传输中自动脱敏敏感PHI字段。
    ///
    /// # 示例
    ///
    /// ```rust
    /// use nta_enterprise::advanced_rules::compliance::HIPAAPHIAccess;
    ///
    /// let deid_rule = HIPAAPHIAccess::create_deidentification_rule();
    /// assert_eq!(deid_rule.rule_id, "HIPAA-DEID-001");
    /// ```
    pub fn create_deidentification_rule() -> Rule {
        Rule {
            rule_id: String::from("HIPAA-DEID-001"),
            name: String::from("PHI数据脱敏"),
            description: Some(String::from("对包含PHI的数据进行自动脱敏处理")),
            priority: 60,
            enabled: true,
            tags: vec![
                String::from("HIPAA"),
                String::from("PHI"),
                String::from("脱敏"),
            ],
            conditions: ConditionNode::Atomic {
                condition: AtomicCondition::new(
                    "$.data.requires_deidentification",
                    Operator::Equals,
                    serde_json::json!(true),
                ),
            },
            actions: vec![
                Action::Modify {
                    transformations: vec![
                        Transformation {
                            field: String::from("data.ssn"),
                            operation: TransformOp::Replace {
                                from: String::from("(.*)"),
                                to: String::from("XXX-XX-XXXX"),
                            },
                        },
                        Transformation {
                            field: String::from("data.mrn"),
                            operation: TransformOp::Replace {
                                from: String::from("(.*)"),
                                to: String::from("MRN-REDACTED"),
                            },
                        },
                    ],
                },
                Action::AuditLog {
                    level: LogLevel::Info,
                    template: String::from(
                        "PHI脱敏处理: record={{record_id}}, fields={{deid_fields}}",
                    ),
                },
            ],
            metadata: RuleMetadata {
                author: String::from("hipaa-compliance-team"),
                created_at: String::from("2024-01-01"),
                version: String::from("1.0.0"),
                checksum: None,
            },
        }
    }

    /// 创建紧急访问突破规则
    ///
    /// 用于紧急医疗情况下的PHI访问，记录完整审计日志。
    ///
    /// # 示例
    ///
    /// ```rust
    /// use nta_enterprise::advanced_rules::compliance::HIPAAPHIAccess;
    ///
    /// let emergency_rule = HIPAAPHIAccess::create_emergency_access_rule();
    /// assert_eq!(emergency_rule.rule_id, "HIPAA-EMRG-001");
    /// ```
    pub fn create_emergency_access_rule() -> Rule {
        Rule {
            rule_id: String::from("HIPAA-EMRG-001"),
            name: String::from("紧急医疗访问突破"),
            description: Some(String::from("允许紧急医疗情况下的PHI访问，需完整审计")),
            priority: 99,
            enabled: true,
            tags: vec![String::from("HIPAA"), String::from("PHI"), String::from("紧急访问")],
            conditions: ConditionNode::All {
                conditions: vec![
                    ConditionNode::Atomic {
                        condition: AtomicCondition::new(
                            "$.data.type",
                            Operator::Equals,
                            serde_json::json!("PHI"),
                        ),
                    },
                    ConditionNode::Atomic {
                        condition: AtomicCondition::new(
                            "$.context.emergency",
                            Operator::Equals,
                            serde_json::json!(true),
                        ),
                    },
                ],
            },
            actions: vec![
                Action::RequireConfirmation {
                    message: String::from("您正在紧急情况下访问PHI，此操作将被完整审计记录。是否继续？"),
                    level: AlertLevel::Critical,
                },
                Action::AuditLog {
                    level: LogLevel::Error,
                    template: String::from(
                        "紧急PHI访问: user={{user_id}}, patient={{patient_id}}, reason={{emergency_reason}}, timestamp={{timestamp}}"
                    ),
                },
            ],
            metadata: RuleMetadata {
                author: String::from("hipaa-compliance-team"),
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
    fn test_hipaa_rules_creation() {
        let rules = HIPAAPHIAccess::create_rules();
        assert_eq!(rules.len(), 3);

        let rule_ids: Vec<_> = rules.iter().map(|r| r.rule_id.clone()).collect();
        assert!(rule_ids.contains(&String::from("HIPAA-PHI-001")));
        assert!(rule_ids.contains(&String::from("HIPAA-PHI-002")));
        assert!(rule_ids.contains(&String::from("HIPAA-AUDIT-001")));
    }

    #[test]
    fn test_minimum_necessary_rule() {
        let rules = HIPAAPHIAccess::create_rules();
        let rule = rules.iter().find(|r| r.rule_id == "HIPAA-PHI-001").unwrap();

        assert_eq!(rule.priority, 98);
        assert_eq!(rule.actions.len(), 3);

        match &rule.conditions {
            ConditionNode::All { conditions } => {
                assert_eq!(conditions.len(), 2);
            }
            _ => panic!("期望All条件节点"),
        }
    }

    #[test]
    fn test_encryption_rule() {
        let rules = HIPAAPHIAccess::create_rules();
        let rule = rules.iter().find(|r| r.rule_id == "HIPAA-PHI-002").unwrap();

        assert_eq!(rule.priority, 97);
        assert_eq!(rule.actions.len(), 2);
    }

    #[test]
    fn test_deidentification_rule() {
        let rule = HIPAAPHIAccess::create_deidentification_rule();
        assert_eq!(rule.rule_id, "HIPAA-DEID-001");
        assert_eq!(rule.priority, 60);
    }

    #[test]
    fn test_emergency_access_rule() {
        let rule = HIPAAPHIAccess::create_emergency_access_rule();
        assert_eq!(rule.rule_id, "HIPAA-EMRG-001");
        assert_eq!(rule.priority, 99);
    }

    #[test]
    fn test_hipaa_rule_validation() {
        let rules = HIPAAPHIAccess::create_rules();
        for rule in &rules {
            assert!(rule.validate().is_ok(), "规则 {} 验证失败", rule.rule_id);
        }
    }
}
