// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! 验证器服务整合模块 (Step 7)
//!
//! 整合状态机、断路器、生命周期管理、指标收集等组件，
//! 提供完整的gRPC验证服务。
//!
//! ## 架构图
//!
//! ```text
//! ┌─────────────────────────────────────────────────────────────┐
//! │                  ValidatorService                           │
//! ├─────────────────────────────────────────────────────────────┤
//! │  ┌─────────────┐  ┌─────────────┐  ┌─────────────────────┐  │
//! │  │ StateMachine │  │CircuitBreaker│  │ LifecycleManager   │  │
//! │  │ (6 states)  │  │(C/O/HalfOpen)│  │ (Phase management) │  │
//! │  └─────────────┘  └─────────────┘  └─────────────────────┘  │
//! │  ┌─────────────┐  ┌─────────────┐  ┌─────────────────────┐  │
//! │  │Metrics      │  │ Degradation  │  │ RecoveryDetector   │  │
//! │  │(Prometheus) │  │(StrategySel) │  │ (Auto-recovery)    │  │
//! │  └─────────────┘  └─────────────┘  └─────────────────────┘  │
//! └─────────────────────────────────────────────────────────────┘
//! ```

pub mod circuit_breaker;
pub mod degradation;
pub mod error;
pub mod lifecycle;
pub mod metrics;
pub mod service;
pub mod state_machine;

pub use crate::ipc::DegradationManager;
pub use circuit_breaker::{CircuitBreaker, CircuitBreakerConfig, CircuitBreakerState};
pub use degradation::{DegradationStrategy, DegradationStrategySelector, RecoveryDetector};
pub use error::{ExitReason, FaultType, ValidatorError, ValidatorResult};
pub use lifecycle::{LifecycleConfig, LifecycleManager, LifecyclePhase};
pub use metrics::{MetricsCollector, MetricsSnapshot, ServiceLevelObjectives, ValidatorMetrics};
pub use service::{run_service, ValidatorService, ValidatorServiceConfig};
pub use state_machine::{StateEvent, ValidatorState, ValidatorStateMachine};

/// 协议版本
pub const SERVICE_VERSION: &str = "2.0.0";

/// 错误码前缀
pub const ERROR_CODE_PREFIX: &str = "SVC";

/// 构建信息
pub const BUILD_INFO: &str = concat!("nta-validator-service ", env!("CARGO_PKG_VERSION"));
