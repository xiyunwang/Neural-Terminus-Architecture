// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! RETE网络核心模块 - 高性能规则匹配引擎
//!
//! 本模块实现NTA验证器的Layer 1 RETE规则引擎，提供Alpha+Beta网络架构：
//!
//! ## 网络架构
//!
//! ```text
//!                     事实对象 (Fact)
//!                           ↓
//! ┌─────────────────────────────────────────────────────────┐
//! │                      Alpha 网络                          │
//! │  Root Node → TypeEquals → FieldContains → ...            │
//! │                ↓                ↓                       │
//! │          Alpha Memory      Alpha Memory                  │
//! │          (BTreeSet)        (BTreeSet)                    │
//! └─────────────────────────────────────────────────────────┘
//!                ↓                    ↓
//! ┌─────────────────────────────────────────────────────────┐
//! │                       Beta 网络                          │
//! │    Join Node (等值连接) → Production Node → 规则触发      │
//! │         ↓                                               │
//! │    Token Memory (Vec)                                    │
//! └─────────────────────────────────────────────────────────┘
//!                           ↓
//!                  ┌─────────────────┐
//!                  │   冲突消解器      │
//!                  │ (优先级+广度优先) │
//!                  └─────────────────┘
//!                           ↓
//!                  ┌─────────────────┐
//!                  │   规则执行       │
//!                  └─────────────────┘
//! ```
//!
//! ## 核心特性
//!
//! - **Alpha节点共享**: 相同条件的规则自动共享Alpha节点，目标复用率>60%
//! - **哈希连接优化**: Beta网络等值连接使用O(1)查找而非O(n×m)
//! - **引用计数管理**: Working Memory自动生命周期管理
//! - **确定性消解**: 冲突消解策略保证可复现的输出
//! - **零unsafe代码**: 通过cargo geiger验证
//!
//! ## 性能目标
//!
//! | 指标 | 目标值 |
//! |:---|:---|
//! | Alpha节点复用率 | >60% |
//! | 单事实匹配延迟 | <5ms P99 (1000规则) |
//! | 内存使用 | <100MB (10000事实) |
//!
//! ## 使用示例
//!
//! ```rust,ignore
//! use nta_enterprise::rete_network::{
//!     RETEEngine, RuleBuilder, RuleAction,
//!     Fact, AlphaCondition
//! };
//!
//! // 定义规则
//! let rule = RuleBuilder::new("block-system-files", "阻断系统文件操作")
//!     .priority(90)
//!     .when_type_equals("file_delete")
//!     .when_field_contains("path", "/etc")
//!     .then(RuleAction::Block { reason: "系统保护".to_string() })
//!     .build();
//!
//! // 构建引擎
//! let engine = RETEEngine::build_network(&[rule]).unwrap();
//!
//! // 匹配事实
//! let fact = Fact::new("file_delete")
//!     .with_attribute("path", "/etc/passwd");
//! let actions = engine.assert_fact(fact).unwrap();
//! ```

// 子模块
mod alpha_network;
mod beta_network;
mod conflict_resolver;
mod error;
mod rule_engine;
mod types;
mod working_memory;

// 公开导出
pub use alpha_network::{AlphaNetwork, AlphaNetworkBuilder, AlphaNode, AlphaNodeRef};
pub use beta_network::{bind, BetaNetwork, BetaNetworkBuilder, BetaNode, BetaNodeRef};
pub use conflict_resolver::{BatchConflictResolver, ConflictResolver, ResolutionResult};
pub use error::{ActionError, NetworkError};
pub use rule_engine::{EngineStats, RETEEngine, RuleBuilder};
pub use types::{
    Activation, AlphaCondition, ConflictResolutionStrategy, Fact, FactId, FactValue, JoinCondition,
    NodeId, Rule, RuleAction, RuleId, Token, VariableBinding,
};
pub use working_memory::{FactPool, MemoryStats, WorkingMemory};
