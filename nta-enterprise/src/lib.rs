// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! NTA Enterprise - 闭源企业版功能
//!
//! 本crate包含NTA系统的闭源企业版功能，包括：
//!
//! ## 模块结构
//!
//! - [`input_parser`]: 输入解析器（Layer 0）
//!   - JSON Schema验证
//!   - MessagePack反序列化
//!   - HMAC-SHA256签名验证
//!   - 序列号防重放检查
//! - [`rete_network`]: RETE规则引擎（Layer 1）
//!   - Alpha网络（单条件过滤）
//!   - Beta网络（多条件连接）
//!   - 冲突消解器
//!   - Working Memory
//! - [`rule_engine`]: 规则引擎（Layer 2）
//!   - DSL规则定义
//!   - 规则编译器
//!   - 时序算子
//!   - 引擎整合
//! - [`persistence`]: SQLite持久化层
//!   - 规则库存储与版本控制
//!   - 审计日志存储（W3C VC格式）
//!   - Merkle链不可篡改验证
//!   - 连接池管理
//! - [`ipc`]: IPC通信协议
//!   - 神经节与验证器安全通信
//!   - HMAC-SHA256签名+序列号防重放
//!   - 分级超时与降级策略
//! - [`validator_service`]: 验证器服务整合
//!   - 6状态生命周期管理
//!   - 断路器模式
//!   - Prometheus指标收集
//!   - 降级与自动恢复
//! - [`advanced_rules`]: 企业版高级规则
//!   - 合规模板（GDPR/HIPAA/PCI DSS）
//!   - 威胁情报集成（IOC匹配）
//! - [`ml_enhanced`]: ML增强功能
//!   - 语义相似度计算
//!   - 用户行为异常检测
//!
//! ## 许可说明
//!
//! 本crate为闭源软件，保留所有权利。

pub mod advanced_rules;
pub mod input_parser;
pub mod ipc;
pub mod ml_enhanced;
pub mod persistence;
pub mod rete_network;
pub mod rule_engine;
pub mod validator_service;

// 版本信息
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
