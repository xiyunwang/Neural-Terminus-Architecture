// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! 威胁情报模块
//!
//! 提供企业级威胁情报集成功能，包括：
//!
//! - **IOC匹配引擎**: 基于布隆过滤器和CIDR集的恶意域名/IP/文件哈希检测
//! - **情报源聚合**: 多源威胁情报聚合、去重和冲突消解
//!
//! ## 使用示例
//!
//! ```rust,ignore
//! use nta_enterprise::advanced_rules::threat_intel::{
//!     IOCMatcher, FeedProcessor, IOCType, ThreatType
//! };
//!
//! // 创建IOC匹配器
//! let mut matcher = IOCMatcher::new();
//!
//! // 检查URL
//! if let Some(ioc_match) = matcher.check_url("https://malicious.example.com") {
//!     println!("检测到威胁: {:?}", ioc_match);
//! }
//! ```

mod feed_processor;
mod ioc_matcher;

pub use feed_processor::{FeedProcessor, IntelError, IntelSource};
pub use ioc_matcher::{IOCMatch, IOCMatcher, IOCType, ThreatType, IOC};
