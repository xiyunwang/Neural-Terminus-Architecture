// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! 高级规则模块 - 企业版合规模则与威胁情报
//!
//! 本模块提供企业级高级规则功能，包括：
//!
//! - [`compliance`]: 行业合规模板（GDPR/HIPAA/PCI DSS）
//! - [`threat_intel`]: 威胁情报集成（IOC匹配、情报源聚合）
//!
//! ## 使用示例
//!
//! ```rust,ignore
//! use nta_enterprise::advanced_rules::{
//!     compliance::{GDPRDataHandling, HIPAAPHIAccess, PCIDSSPayment},
//!     threat_intel::{IOCMatcher, FeedProcessor},
//! };
//!
//! // 加载GDPR规则
//! let gdpr_rules = GDPRDataHandling::create_rules();
//!
//! // 创建IOC匹配器
//! let ioc_matcher = IOCMatcher::new();
//! ```

pub mod compliance;
pub mod threat_intel;
