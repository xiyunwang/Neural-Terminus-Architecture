// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! 验证器状态机实现 (SVC-001)
//!
//! 实现6状态验证器生命周期管理：
//! Initializing → Ready → Validating → Executing → Ready
//!                    ↓
//!              Degraded → Ready
//!                    ↓
//!              Terminated

use std::fmt;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::{Duration, Instant};

use super::error::{ExitReason, FaultType, ValidatorError, ValidatorResult};

/// 验证器状态
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ValidatorState {
    /// 初始化中 - 进程启动
    Initializing = 0x01,
    /// 就绪 - 自检通过，等待请求
    Ready = 0x02,
    /// 验证中 - 正在处理请求
    Validating = 0x03,
    /// 执行中 - 验证通过，委托执行
    Executing = 0x04,
    /// 降级模式 - 检测到故障
    Degraded = 0x05,
    /// 已终止 - 优雅退出
    Terminated = 0xFF,
}

impl ValidatorState {
    /// 检查状态转换是否有效
    pub fn can_transition_to(&self, target: ValidatorState) -> bool {
        match (*self, target) {
            // Initializing可以转换到Ready或Terminated
            (Self::Initializing, Self::Ready) => true,
            (Self::Initializing, Self::Terminated) => true,

            // Ready可以转换到Validating、Degraded或Terminated
            (Self::Ready, Self::Validating) => true,
            (Self::Ready, Self::Degraded) => true,
            (Self::Ready, Self::Terminated) => true,

            // Validating可以转换到Executing、Ready（Block/Escalate）、Degraded或Terminated
            (Self::Validating, Self::Executing) => true,
            (Self::Validating, Self::Ready) => true,
            (Self::Validating, Self::Degraded) => true,
            (Self::Validating, Self::Terminated) => true,

            // Executing可以转换到Ready、Degraded或Terminated
            (Self::Executing, Self::Ready) => true,
            (Self::Executing, Self::Degraded) => true,
            (Self::Executing, Self::Terminated) => true,

            // Degraded可以转换到Ready或Terminated
            (Self::Degraded, Self::Ready) => true,
            (Self::Degraded, Self::Terminated) => true,

            // Terminated是终态
            (Self::Terminated, _) => false,

            // 其他转换无效
            _ => false,
        }
    }

    /// 获取状态名称
    pub fn name(&self) -> &'static str {
        match self {
            Self::Initializing => "Initializing",
            Self::Ready => "Ready",
            Self::Validating => "Validating",
            Self::Executing => "Executing",
            Self::Degraded => "Degraded",
            Self::Terminated => "Terminated",
        }
    }

    /// 转换为u8
    pub fn as_u8(&self) -> u8 {
        *self as u8
    }
}

impl fmt::Display for ValidatorState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.name())
    }
}

impl TryFrom<u8> for ValidatorState {
    type Error = ValidatorError;

    fn try_from(value: u8) -> ValidatorResult<Self> {
        match value {
            0x01 => Ok(Self::Initializing),
            0x02 => Ok(Self::Ready),
            0x03 => Ok(Self::Validating),
            0x04 => Ok(Self::Executing),
            0x05 => Ok(Self::Degraded),
            0xFF => Ok(Self::Terminated),
            _ => Err(ValidatorError::InvalidStateTransition {
                from: "Unknown".to_string(),
                to: format!("0x{:02X}", value),
            }),
        }
    }
}

/// 状态转换事件
#[derive(Debug, Clone)]
pub enum StateEvent {
    /// 自检完成
    SelfCheckPassed,
    /// 收到验证请求
    ValidationRequestReceived,
    /// 验证完成（Pass/Modify）
    ValidationPassed,
    /// 验证完成（Block/Escalate）
    ValidationBlocked,
    /// 执行完成
    ExecutionCompleted,
    /// 检测到故障
    FaultDetected(FaultType),
    /// 恢复检测成功
    RecoveryDetected,
    /// 收到终止信号
    ShutdownRequested,
    /// 资源清理完成
    CleanupCompleted,
    /// 初始化超时
    InitializationTimeout,
    /// 验证超时
    ValidationTimeout,
}

/// 状态机
pub struct ValidatorStateMachine {
    /// 当前状态
    current_state: AtomicU8,
    /// 状态历史（用于审计）
    state_history: Vec<(ValidatorState, Instant)>,
    /// 初始化开始时间
    init_start: Option<Instant>,
    /// 初始化超时（30秒）
    init_timeout: Duration,
    /// 验证超时（100毫秒）
    validation_timeout: Duration,
    /// 当前请求开始时间
    request_start: Option<Instant>,
}

impl ValidatorStateMachine {
    /// 创建新的状态机
    pub fn new() -> Self {
        let initial_state = ValidatorState::Initializing;
        Self {
            current_state: AtomicU8::new(initial_state as u8),
            state_history: vec![(initial_state, Instant::now())],
            init_start: Some(Instant::now()),
            init_timeout: Duration::from_secs(30),
            validation_timeout: Duration::from_millis(100),
            request_start: None,
        }
    }

    /// 自定义配置创建
    pub fn with_config(init_timeout_secs: u64, validation_timeout_ms: u64) -> Self {
        let initial_state = ValidatorState::Initializing;
        Self {
            current_state: AtomicU8::new(initial_state as u8),
            state_history: vec![(initial_state, Instant::now())],
            init_start: Some(Instant::now()),
            init_timeout: Duration::from_secs(init_timeout_secs),
            validation_timeout: Duration::from_millis(validation_timeout_ms),
            request_start: None,
        }
    }

    /// 获取当前状态
    pub fn current_state(&self) -> ValidatorState {
        ValidatorState::try_from(self.current_state.load(Ordering::SeqCst))
            .unwrap_or(ValidatorState::Terminated)
    }

    /// 处理事件并可能转换状态
    pub fn handle_event(&mut self, event: StateEvent) -> ValidatorResult<Option<ExitReason>> {
        let current = self.current_state();

        // 检查初始化超时
        if current == ValidatorState::Initializing {
            if let Some(start) = self.init_start {
                if start.elapsed() > self.init_timeout {
                    return Err(ValidatorError::InitializationTimeout);
                }
            }
        }

        // 检查验证超时
        if current == ValidatorState::Validating {
            if let Some(start) = self.request_start {
                if start.elapsed() > self.validation_timeout {
                    return Err(ValidatorError::ValidationTimeout);
                }
            }
        }

        match (current, event.clone()) {
            // Initializing状态
            (ValidatorState::Initializing, StateEvent::SelfCheckPassed) => {
                self.transition_to(ValidatorState::Ready);
                Ok(None)
            }
            (ValidatorState::Initializing, StateEvent::ShutdownRequested) => {
                self.transition_to(ValidatorState::Terminated);
                Ok(Some(ExitReason::GracefulShutdown))
            }
            (ValidatorState::Initializing, StateEvent::FaultDetected(_)) => {
                self.transition_to(ValidatorState::Terminated);
                Ok(Some(ExitReason::ErrorExit(
                    ValidatorError::UnexpectedError("初始化失败".to_string()),
                )))
            }

            // Ready状态
            (ValidatorState::Ready, StateEvent::ValidationRequestReceived) => {
                self.request_start = Some(Instant::now());
                self.transition_to(ValidatorState::Validating);
                Ok(None)
            }
            (ValidatorState::Ready, StateEvent::FaultDetected(_)) => {
                self.transition_to(ValidatorState::Degraded);
                Ok(None)
            }
            (ValidatorState::Ready, StateEvent::ShutdownRequested) => {
                self.transition_to(ValidatorState::Terminated);
                Ok(Some(ExitReason::GracefulShutdown))
            }

            // Validating状态
            (ValidatorState::Validating, StateEvent::ValidationPassed) => {
                self.transition_to(ValidatorState::Executing);
                Ok(None)
            }
            (ValidatorState::Validating, StateEvent::ValidationBlocked) => {
                self.request_start = None;
                self.transition_to(ValidatorState::Ready);
                Ok(None)
            }
            (ValidatorState::Validating, StateEvent::FaultDetected(_)) => {
                self.request_start = None;
                self.transition_to(ValidatorState::Degraded);
                Ok(None)
            }
            (ValidatorState::Validating, StateEvent::ShutdownRequested) => {
                self.transition_to(ValidatorState::Terminated);
                Ok(Some(ExitReason::GracefulShutdown))
            }

            // Executing状态
            (ValidatorState::Executing, StateEvent::ExecutionCompleted) => {
                self.request_start = None;
                self.transition_to(ValidatorState::Ready);
                Ok(None)
            }
            (ValidatorState::Executing, StateEvent::FaultDetected(_)) => {
                self.request_start = None;
                self.transition_to(ValidatorState::Degraded);
                Ok(None)
            }
            (ValidatorState::Executing, StateEvent::ShutdownRequested) => {
                self.transition_to(ValidatorState::Terminated);
                Ok(Some(ExitReason::GracefulShutdown))
            }

            // Degraded状态
            (ValidatorState::Degraded, StateEvent::RecoveryDetected) => {
                self.transition_to(ValidatorState::Ready);
                Ok(None)
            }
            (ValidatorState::Degraded, StateEvent::ShutdownRequested) => {
                self.transition_to(ValidatorState::Terminated);
                Ok(Some(ExitReason::GracefulShutdown))
            }

            // Terminated状态
            (ValidatorState::Terminated, _) => Err(ValidatorError::ServiceTerminated),

            // 无效转换
            _ => Err(ValidatorError::InvalidStateTransition {
                from: current.name().to_string(),
                to: format!("{:?}", event),
            }),
        }
    }

    /// 强制状态转换（用于测试和恢复）
    pub fn force_transition(&mut self, target: ValidatorState) -> ValidatorResult<()> {
        let current = self.current_state();
        if !current.can_transition_to(target) {
            return Err(ValidatorError::InvalidStateTransition {
                from: current.name().to_string(),
                to: target.name().to_string(),
            });
        }
        self.transition_to(target);
        Ok(())
    }

    /// 执行状态转换
    fn transition_to(&mut self, new_state: ValidatorState) {
        let old_state = self.current_state();
        self.current_state.store(new_state as u8, Ordering::SeqCst);
        self.state_history.push((new_state, Instant::now()));

        tracing::info!(
            old_state = %old_state,
            new_state = %new_state,
            "状态转换"
        );
    }

    /// 获取状态历史
    pub fn state_history(&self) -> &[(ValidatorState, Instant)] {
        &self.state_history
    }

    /// 检查是否已初始化完成
    pub fn is_ready(&self) -> bool {
        self.current_state() == ValidatorState::Ready
    }

    /// 检查是否可以处理请求
    pub fn can_process_requests(&self) -> bool {
        matches!(
            self.current_state(),
            ValidatorState::Ready | ValidatorState::Degraded
        )
    }

    /// 获取初始化耗时
    pub fn initialization_time(&self) -> Option<Duration> {
        self.init_start.map(|start| start.elapsed())
    }

    /// 获取当前请求处理时间
    pub fn current_request_duration(&self) -> Option<Duration> {
        self.request_start.map(|start| start.elapsed())
    }
}

impl Default for ValidatorStateMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for ValidatorStateMachine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatorStateMachine")
            .field("current_state", &self.current_state())
            .field("state_count", &self.state_history.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_state_transition_rules() {
        // Initializing可以转换到Ready和Terminated
        assert!(ValidatorState::Initializing.can_transition_to(ValidatorState::Ready));
        assert!(ValidatorState::Initializing.can_transition_to(ValidatorState::Terminated));
        assert!(!ValidatorState::Initializing.can_transition_to(ValidatorState::Validating));

        // Ready可以转换到Validating、Degraded、Terminated
        assert!(ValidatorState::Ready.can_transition_to(ValidatorState::Validating));
        assert!(ValidatorState::Ready.can_transition_to(ValidatorState::Degraded));
        assert!(ValidatorState::Ready.can_transition_to(ValidatorState::Terminated));

        // Terminated是终态
        assert!(!ValidatorState::Terminated.can_transition_to(ValidatorState::Ready));
    }

    #[test]
    fn test_state_machine_lifecycle() {
        let mut sm = ValidatorStateMachine::new();
        assert_eq!(sm.current_state(), ValidatorState::Initializing);

        // 初始化完成
        sm.handle_event(StateEvent::SelfCheckPassed).unwrap();
        assert_eq!(sm.current_state(), ValidatorState::Ready);

        // 收到请求
        sm.handle_event(StateEvent::ValidationRequestReceived)
            .unwrap();
        assert_eq!(sm.current_state(), ValidatorState::Validating);

        // 验证通过
        sm.handle_event(StateEvent::ValidationPassed).unwrap();
        assert_eq!(sm.current_state(), ValidatorState::Executing);

        // 执行完成
        sm.handle_event(StateEvent::ExecutionCompleted).unwrap();
        assert_eq!(sm.current_state(), ValidatorState::Ready);
    }

    #[test]
    fn test_degradation_flow() {
        let mut sm = ValidatorStateMachine::new();

        // 初始化
        sm.handle_event(StateEvent::SelfCheckPassed).unwrap();
        assert!(sm.is_ready());

        // 检测到故障，降级
        sm.handle_event(StateEvent::FaultDetected(FaultType::RuleEngineFailure(
            ValidatorError::OutOfMemory,
        )))
        .unwrap();
        assert_eq!(sm.current_state(), ValidatorState::Degraded);

        // 恢复
        sm.handle_event(StateEvent::RecoveryDetected).unwrap();
        assert!(sm.is_ready());
    }

    #[test]
    fn test_invalid_transition() {
        let mut sm = ValidatorStateMachine::new();

        // 不能从Initializing直接到Validating
        let result = sm.handle_event(StateEvent::ValidationRequestReceived);
        assert!(result.is_err());
    }

    #[test]
    fn test_state_from_u8() {
        assert_eq!(
            ValidatorState::try_from(0x01).unwrap(),
            ValidatorState::Initializing
        );
        assert_eq!(
            ValidatorState::try_from(0x02).unwrap(),
            ValidatorState::Ready
        );
        assert_eq!(
            ValidatorState::try_from(0xFF).unwrap(),
            ValidatorState::Terminated
        );
        assert!(ValidatorState::try_from(0x99).is_err());
    }
}
