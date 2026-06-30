// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Apache-2.0

//! 共享类型模块 - 跨组件共享的基础数据结构
//!
//! 本模块定义了NTA系统中神经节(NTA-Ganglion)与验证器(NTA-Validator)之间
//! 通信使用的基础数据结构，包括动作描述、验证结果和审计日志。
//!
//! ## 核心类型
//!
//! - [`NTAAction`][]: 动作描述结构，表示神经节输出的结构化动作
//! - [`ValidationResult`][]: 验证结果，包含验证决策和修正记录
//! - [`NTAAuditLog`]: W3C VC格式的审计日志

mod action_schema;
mod audit_log;
mod modification;
mod semantic;
mod validation_result;

// 错误类型
mod error;

pub use action_schema::{
    ActionComponent, ComponentMetadata, ComponentType, HttpMethod, NTAAction, QueryType,
    RiskIndicator, TransportProtocol,
};
pub use audit_log::{CredentialSubject, DecisionSummary, NTAAuditLog, Proof, RequestSummary};
pub use error::TypeError;
pub use modification::{AuditMetadata, ModificationRecord, ModificationType};
pub use semantic::SemanticFingerprint;
pub use validation_result::{ValidationResult, ValidationStatus};
