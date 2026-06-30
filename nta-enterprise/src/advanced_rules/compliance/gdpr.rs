// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! GDPR数据保护规则
//!
//! 实现欧盟通用数据保护条例（GDPR）相关的数据保护规则，
//! 包括个人数据外发拦截、缺乏明确同意的数据处理拦截等功能。
//!
//! ## 规则列表
//!
//! - `GDPR-DATA-001`: PII数据外发拦截 - 阻止个人数据未经同意传输到EEA外
//! - `GDPR-CONSENT-001`: 缺乏明确同意的数据处理拦截
//!
//! ## 参考条款
//!
//! - Article 44: 数据传输到第三国/国际组织
//! - Article 6: 处理的合法性

use crate::rule_engine::{
    Action, AlertLevel, AtomicCondition, ConditionNode, LogLevel, Operator, Rule, RuleMetadata,
    TransformOp, Transformation,
};

/// GDPR数据处理规则构建器
pub struct GDPRDataHandling;

impl GDPRDataHandling {
    /// 创建GDPR数据保护规则集
    ///
    /// 返回预定义的GDPR合规模则列表，涵盖PII数据外发控制和同意验证。
    ///
    /// # 规则详情
    ///
    /// 1. **GDPR-DATA-001** (优先级: 95)
    ///    - 检测：PII/Sensitive分类数据且目标地区非EEA
    ///    - 动作：阻断并上报DPO
    ///
    /// 2. **GDPR-CONSENT-001** (优先级: 100)
    ///    - 检测：需要同意但未获得明确同意
    ///    - 动作：阻断处理
    ///
    /// # 示例
    ///
    /// ```rust
    /// use nta_enterprise::advanced_rules::compliance::GDPRDataHandling;
    ///
    /// let rules = GDPRDataHandling::create_rules();
    /// assert!(!rules.is_empty());
    /// ```
    pub fn create_rules() -> Vec<Rule> {
        vec![
            Self::create_pii_transfer_rule(),
            Self::create_consent_rule(),
        ]
    }

    /// 创建PII数据外发拦截规则
    fn create_pii_transfer_rule() -> Rule {
        Rule {
            rule_id: String::from("GDPR-DATA-001"),
            name: String::from("PII数据外发拦截"),
            description: Some(String::from("阻止个人数据未经同意传输到EEA外")),
            priority: 95,
            enabled: true,
            tags: vec![
                String::from("GDPR"),
                String::from("PII"),
                String::from("数据保护"),
            ],
            conditions: ConditionNode::All {
                conditions: vec![
                    // 数据分类为PII或Sensitive
                    ConditionNode::Atomic {
                        condition: AtomicCondition::new(
                            "$.data.classification",
                            Operator::In,
                            serde_json::json!(["PII", "Sensitive"]),
                        ),
                    },
                    // 目标地区不在EEA
                    ConditionNode::Atomic {
                        condition: AtomicCondition::new(
                            "$.destination.jurisdiction",
                            Operator::NotEquals,
                            serde_json::json!("EEA"),
                        ),
                    },
                ],
            },
            actions: vec![
                Action::Block {
                    reason: String::from("GDPR Article 44: 数据传输到第三国/国际组织"),
                },
                Action::Escalate {
                    to: String::from("dpo@company.com"),
                    priority: String::from("high"),
                },
                Action::AuditLog {
                    level: LogLevel::Error,
                    template: String::from(
                        "GDPR违规: PII数据传输尝试 user={{user_id}}, destination={{destination}}",
                    ),
                },
            ],
            metadata: RuleMetadata {
                author: String::from("compliance-team"),
                created_at: String::from("2024-01-01"),
                version: String::from("1.0.0"),
                checksum: None,
            },
        }
    }

    /// 创建缺乏明确同意的数据处理拦截规则
    fn create_consent_rule() -> Rule {
        Rule {
            rule_id: String::from("GDPR-CONSENT-001"),
            name: String::from("缺乏明确同意的数据处理拦截"),
            description: Some(String::from("验证数据处理是否基于有效同意")),
            priority: 100,
            enabled: true,
            tags: vec![
                String::from("GDPR"),
                String::from("同意"),
                String::from("合法性"),
            ],
            conditions: ConditionNode::All {
                conditions: vec![
                    // 数据需要同意
                    ConditionNode::Atomic {
                        condition: AtomicCondition::new(
                            "$.data.requires_consent",
                            Operator::Equals,
                            serde_json::json!(true),
                        ),
                    },
                    // 未获得明确同意
                    ConditionNode::Not {
                        condition: Box::new(ConditionNode::Atomic {
                            condition: AtomicCondition::new(
                                "$.context.consent.obtained",
                                Operator::Equals,
                                serde_json::json!(true),
                            ),
                        }),
                    },
                ],
            },
            actions: vec![
                Action::Block {
                    reason: String::from("GDPR Article 6: 缺乏合法处理依据"),
                },
                Action::RequireConfirmation {
                    message: String::from("此数据处理需要明确同意，是否继续？"),
                    level: AlertLevel::Critical,
                },
            ],
            metadata: RuleMetadata {
                author: String::from("compliance-team"),
                created_at: String::from("2024-01-01"),
                version: String::from("1.0.0"),
                checksum: None,
            },
        }
    }

    /// 创建数据主体权利响应规则
    ///
    /// 用于响应数据主体的访问权、删除权（被遗忘权）等请求。
    ///
    /// # 示例
    ///
    /// ```rust
    /// use nta_enterprise::advanced_rules::compliance::GDPRDataHandling;
    ///
    /// let dsar_rule = GDPRDataHandling::create_data_subject_rights_rule();
    /// assert_eq!(dsar_rule.rule_id, "GDPR-DSAR-001");
    /// ```
    pub fn create_data_subject_rights_rule() -> Rule {
        Rule {
            rule_id: String::from("GDPR-DSAR-001"),
            name: String::from("数据主体权利请求处理"),
            description: Some(String::from("处理数据主体访问、删除、更正请求")),
            priority: 90,
            enabled: true,
            tags: vec![
                String::from("GDPR"),
                String::from("DSAR"),
                String::from("数据主体权利"),
            ],
            conditions: ConditionNode::Atomic {
                condition: AtomicCondition::new(
                    "$.request.type",
                    Operator::In,
                    serde_json::json!(["access", "deletion", "correction", "portability"]),
                ),
            },
            actions: vec![
                Action::AuditLog {
                    level: LogLevel::Info,
                    template: String::from(
                        "DSAR请求: type={{request_type}}, subject={{subject_id}}, deadline=30days",
                    ),
                },
                Action::Escalate {
                    to: String::from("privacy@company.com"),
                    priority: String::from("medium"),
                },
            ],
            metadata: RuleMetadata {
                author: String::from("compliance-team"),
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
    fn test_gdpr_rules_creation() {
        let rules = GDPRDataHandling::create_rules();
        assert_eq!(rules.len(), 2);

        // 验证规则ID
        let rule_ids: Vec<_> = rules.iter().map(|r| r.rule_id.clone()).collect();
        assert!(rule_ids.contains(&String::from("GDPR-DATA-001")));
        assert!(rule_ids.contains(&String::from("GDPR-CONSENT-001")));
    }

    #[test]
    fn test_pii_transfer_rule_structure() {
        let rules = GDPRDataHandling::create_rules();
        let pii_rule = rules.iter().find(|r| r.rule_id == "GDPR-DATA-001").unwrap();

        assert_eq!(pii_rule.priority, 95);
        assert_eq!(pii_rule.actions.len(), 3);

        // 验证条件结构
        match &pii_rule.conditions {
            ConditionNode::All { conditions } => {
                assert_eq!(conditions.len(), 2);
            }
            _ => panic!("期望All条件节点"),
        }
    }

    #[test]
    fn test_consent_rule_structure() {
        let rules = GDPRDataHandling::create_rules();
        let consent_rule = rules
            .iter()
            .find(|r| r.rule_id == "GDPR-CONSENT-001")
            .unwrap();

        assert_eq!(consent_rule.priority, 100);
        assert_eq!(consent_rule.actions.len(), 2);
    }

    #[test]
    fn test_dsar_rule() {
        let dsar_rule = GDPRDataHandling::create_data_subject_rights_rule();
        assert_eq!(dsar_rule.rule_id, "GDPR-DSAR-001");
        assert_eq!(dsar_rule.priority, 90);
    }

    #[test]
    fn test_gdpr_rule_validation() {
        let rules = GDPRDataHandling::create_rules();
        for rule in &rules {
            assert!(rule.validate().is_ok(), "规则 {} 验证失败", rule.rule_id);
        }
    }
}
