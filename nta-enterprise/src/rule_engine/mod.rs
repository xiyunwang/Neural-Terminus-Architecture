// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! 规则引擎模块 - DSL规则编译与RETE网络集成
//!
//! 本模块实现NTA验证器的规则引擎核心，提供类YAML语法的DSL规则定义、
//! 编译和执行功能。
//!
//! ## 模块结构
//!
//! ```text
//! DSL规则定义 → 规则编译器 → RETE网络 → 规则匹配 → 动作执行
//!     ↑              ↑            ↑           ↑           ↑
//!   dsl.rs      compiler.rs    rete      conflict    engine.rs
//!                               network   resolver
//! ```
//!
//! ## DSL示例
//!
//! ```yaml
//! rule_id: "RULE-FILE-001"
//! name: "保护用户工作目录"
//! priority: 90
//! conditions:
//!   all:
//!     - atomic:
//!         field: "$.type"
//!         operator: equals
//!         value: "file_delete"
//!     - atomic:
//!         field: "$.path"
//!         operator: starts_with
//!         value: "/home/user"
//! actions:
//!   - type: block
//!     reason: "禁止删除用户目录"
//! ```
//!
//! ## 使用示例
//!
//! ```rust,ignore
//! use nta_enterprise::rule_engine::{RuleEngine, Rule, Action};
//!
//! // 创建规则引擎
//! let mut engine = RuleEngine::new();
//!
//! // 加载规则
//! let rules = vec![
//!     Rule::builder("BLOCK-DELETE", "阻断删除")
//!         .priority(90)
//!         .action(Action::block("禁止删除系统文件"))
//!         .build()
//! ];
//! engine.load_rules(rules).unwrap();
//!
//! // 评估动作
//! let result = engine.evaluate(&action);
//! ```

// 子模块
mod compiler;
mod dsl;
mod engine;
mod error;
mod operators;
mod temporal;
mod types;

// 公开导出
pub use compiler::{CompileStats, RuleCompiler};
pub use dsl::{
    Action, AlertLevel, AtomicCondition, ConditionNode, LogLevel, Operator, Rule, RuleBuilder,
    TemporalCondition, TransformOp, Transformation,
};
pub use engine::{EngineStats, RuleEngine};
pub use error::{CompileError, EngineError};
pub use operators::{JsonPathParser, OperatorEvaluator};
pub use temporal::{TemporalEvaluator, TemporalEvent, TemporalStore};
pub use types::{CompiledRule, EvaluationResult, RuleId, RuleMetadata};
