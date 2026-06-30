// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! 行业合规模块
//!
//! 提供符合国际和行业标准的预定义规则模板：
//!
//! - **GDPR**: 欧盟通用数据保护条例（数据外发拦截、同意验证）
//! - **HIPAA**: 美国医疗信息隐私保护（PHI访问控制、最小必要原则）
//! - **PCI DSS**: 支付卡行业数据安全标准（持卡人数据保护）
//!
//! ## 使用示例
//!
//! ```rust,ignore
//! use nta_enterprise::advanced_rules::compliance::{
//!     GDPRDataHandling, HIPAAPHIAccess, PCIDSSPayment
//! };
//!
//! // 创建GDPR规则集
//! let gdpr_rules = GDPRDataHandling::create_rules();
//!
//! // 创建HIPAA规则集
//! let hipaa_rules = HIPAAPHIAccess::create_rules();
//!
//! // 创建PCI DSS规则集
//! let pci_rules = PCIDSSPayment::create_rules();
//! ```

mod gdpr;
mod hipaa;
mod pci_dss;

pub use gdpr::GDPRDataHandling;
pub use hipaa::HIPAAPHIAccess;
pub use pci_dss::PCIDSSPayment;
