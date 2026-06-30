// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! 断路器模式实现
//!
//! 实现三态断路器：Closed（闭合）→ Open（开启）→ HalfOpen（半开）

use std::fmt;
use std::future::Future;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::RwLock;
use std::time::{Duration, Instant};

use super::error::{ValidatorError, ValidatorResult};

/// 断路器状态
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitBreakerState {
    /// 闭合 - 正常处理请求
    Closed,
    /// 开启 - 拒绝请求，触发降级
    Open,
    /// 半开 - 允许试探请求
    HalfOpen,
}

impl CircuitBreakerState {
    /// 状态名称
    pub fn name(&self) -> &'static str {
        match self {
            Self::Closed => "Closed",
            Self::Open => "Open",
            Self::HalfOpen => "HalfOpen",
        }
    }
}

/// 断路器错误
#[derive(Error, Debug, Clone, PartialEq)]
pub enum CircuitBreakerError {
    /// 断路器开启
    #[error("断路器开启，服务暂时不可用")]
    CircuitOpen,
    /// 操作执行失败
    #[error("操作执行失败: {0}")]
    OperationFailed(ValidatorError),
}

impl From<CircuitBreakerError> for ValidatorError {
    fn from(err: CircuitBreakerError) -> Self {
        match err {
            CircuitBreakerError::CircuitOpen => ValidatorError::CircuitBreakerOpen,
            CircuitBreakerError::OperationFailed(e) => e,
        }
    }
}

use thiserror::Error;

/// 断路器配置
#[derive(Debug, Clone)]
pub struct CircuitBreakerConfig {
    /// 故障阈值（触发开启）
    pub failure_threshold: u32,
    /// 成功阈值（半开状态恢复）
    pub success_threshold: u32,
    /// 超时时间（开启状态持续时间）
    pub timeout_duration: Duration,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            failure_threshold: 5,
            success_threshold: 3,
            timeout_duration: Duration::from_secs(30),
        }
    }
}

/// 断路器
pub struct CircuitBreaker {
    state: RwLock<CircuitBreakerState>,
    failure_count: AtomicU32,
    success_count: AtomicU32,
    last_failure_time: RwLock<Option<Instant>>,
    last_state_change: RwLock<Instant>,
    config: CircuitBreakerConfig,
}

impl CircuitBreaker {
    /// 创建新的断路器
    pub fn new() -> Self {
        Self::with_config(CircuitBreakerConfig::default())
    }

    /// 自定义配置创建
    pub fn with_config(config: CircuitBreakerConfig) -> Self {
        Self {
            state: RwLock::new(CircuitBreakerState::Closed),
            failure_count: AtomicU32::new(0),
            success_count: AtomicU32::new(0),
            last_failure_time: RwLock::new(None),
            last_state_change: RwLock::new(Instant::now()),
            config,
        }
    }

    /// 获取当前状态
    pub fn current_state(&self) -> CircuitBreakerState {
        *self.state.read().unwrap()
    }

    /// 获取失败计数
    pub fn failure_count(&self) -> u32 {
        self.failure_count.load(Ordering::Relaxed)
    }

    /// 执行操作（带断路器保护）
    pub async fn call<F, Fut, T>(&self, operation: F) -> Result<T, CircuitBreakerError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = ValidatorResult<T>>,
    {
        // 检查当前状态
        {
            let state = *self.state.read().unwrap();
            match state {
                CircuitBreakerState::Open => {
                    // 检查是否可以转为半开
                    if self.should_attempt_reset() {
                        *self.state.write().unwrap() = CircuitBreakerState::HalfOpen;
                        self.success_count.store(0, Ordering::Relaxed);
                        *self.last_state_change.write().unwrap() = Instant::now();
                        tracing::info!("断路器状态转换: Open → HalfOpen");
                    } else {
                        return Err(CircuitBreakerError::CircuitOpen);
                    }
                }
                CircuitBreakerState::HalfOpen => {
                    // 半开状态下允许有限请求
                    tracing::debug!("断路器状态: HalfOpen，允许试探请求");
                }
                CircuitBreakerState::Closed => {}
            }
        }

        // 执行操作
        match operation().await {
            Ok(result) => {
                self.on_success();
                Ok(result)
            }
            Err(err) => {
                self.on_failure();
                Err(CircuitBreakerError::OperationFailed(err))
            }
        }
    }

    /// 同步执行操作
    pub fn call_sync<F, T>(&self, operation: F) -> Result<T, CircuitBreakerError>
    where
        F: FnOnce() -> ValidatorResult<T>,
    {
        // 检查当前状态
        {
            let state = *self.state.read().unwrap();
            match state {
                CircuitBreakerState::Open => {
                    if self.should_attempt_reset() {
                        *self.state.write().unwrap() = CircuitBreakerState::HalfOpen;
                        self.success_count.store(0, Ordering::Relaxed);
                        *self.last_state_change.write().unwrap() = Instant::now();
                        tracing::info!("断路器状态转换: Open → HalfOpen");
                    } else {
                        return Err(CircuitBreakerError::CircuitOpen);
                    }
                }
                CircuitBreakerState::HalfOpen => {}
                CircuitBreakerState::Closed => {}
            }
        }

        // 执行操作
        match operation() {
            Ok(result) => {
                self.on_success();
                Ok(result)
            }
            Err(err) => {
                self.on_failure();
                Err(CircuitBreakerError::OperationFailed(err))
            }
        }
    }

    /// 成功回调
    fn on_success(&self) {
        let state = *self.state.read().unwrap();

        match state {
            CircuitBreakerState::HalfOpen => {
                let count = self.success_count.fetch_add(1, Ordering::Relaxed) + 1;
                self.failure_count.store(0, Ordering::Relaxed);

                if count >= self.config.success_threshold {
                    *self.state.write().unwrap() = CircuitBreakerState::Closed;
                    *self.last_state_change.write().unwrap() = Instant::now();
                    tracing::info!("断路器状态转换: HalfOpen → Closed (连续{}次成功)", count);
                }
            }
            CircuitBreakerState::Closed => {
                // 重置失败计数
                self.failure_count.store(0, Ordering::Relaxed);
            }
            CircuitBreakerState::Open => {}
        }
    }

    /// 失败回调
    fn on_failure(&self) {
        let count = self.failure_count.fetch_add(1, Ordering::Relaxed) + 1;
        *self.last_failure_time.write().unwrap() = Some(Instant::now());

        let state = *self.state.read().unwrap();

        match state {
            CircuitBreakerState::Closed => {
                if count >= self.config.failure_threshold {
                    *self.state.write().unwrap() = CircuitBreakerState::Open;
                    *self.last_state_change.write().unwrap() = Instant::now();
                    tracing::error!(
                        "断路器开启：故障次数达到阈值({})",
                        self.config.failure_threshold
                    );
                }
            }
            CircuitBreakerState::HalfOpen => {
                // 半开状态下失败，立即回到开启
                *self.state.write().unwrap() = CircuitBreakerState::Open;
                *self.last_state_change.write().unwrap() = Instant::now();
                self.success_count.store(0, Ordering::Relaxed);
                tracing::warn!("断路器状态转换: HalfOpen → Open (试探失败)");
            }
            CircuitBreakerState::Open => {}
        }
    }

    /// 是否应该尝试重置（从Open到HalfOpen）
    fn should_attempt_reset(&self) -> bool {
        self.last_failure_time
            .read()
            .unwrap()
            .map(|t| t.elapsed() >= self.config.timeout_duration)
            .unwrap_or(false)
    }

    /// 强制重置（用于手动恢复）
    pub fn force_reset(&self) {
        *self.state.write().unwrap() = CircuitBreakerState::Closed;
        self.failure_count.store(0, Ordering::Relaxed);
        self.success_count.store(0, Ordering::Relaxed);
        *self.last_state_change.write().unwrap() = Instant::now();
        tracing::info!("断路器手动重置: Closed");
    }

    /// 获取状态持续时间
    pub fn state_duration(&self) -> Duration {
        self.last_state_change.read().unwrap().elapsed()
    }
}

impl Default for CircuitBreaker {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for CircuitBreaker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CircuitBreaker")
            .field("state", &self.current_state())
            .field("failure_count", &self.failure_count())
            .field("state_duration", &self.state_duration())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_circuit_breaker_flow() {
        let cb = CircuitBreaker::new();

        // 初始状态：Closed
        assert_eq!(cb.current_state(), CircuitBreakerState::Closed);

        // 连续成功，保持在Closed
        for _ in 0..10 {
            let result: Result<i32, _> = cb.call(|| async { Ok(42) }).await;
            assert!(result.is_ok());
        }
        assert_eq!(cb.current_state(), CircuitBreakerState::Closed);
    }

    #[tokio::test]
    async fn test_circuit_opens_on_failures() {
        let config = CircuitBreakerConfig {
            failure_threshold: 3,
            success_threshold: 2,
            timeout_duration: Duration::from_millis(100),
        };
        let cb = CircuitBreaker::with_config(config);

        // 连续失败触发断路器开启
        for i in 0..3 {
            let result: Result<i32, _> = cb
                .call(|| async { Err(ValidatorError::UnexpectedError(format!("error {}", i))) })
                .await;
            assert!(result.is_err());
        }

        assert_eq!(cb.current_state(), CircuitBreakerState::Open);

        // 断路器开启时，请求被拒绝
        let result: Result<i32, _> = cb.call(|| async { Ok(42) }).await;
        assert!(matches!(result, Err(CircuitBreakerError::CircuitOpen)));
    }

    #[tokio::test]
    async fn test_half_open_recovery() {
        let config = CircuitBreakerConfig {
            failure_threshold: 2,
            success_threshold: 2,
            timeout_duration: Duration::from_millis(50),
        };
        let cb = CircuitBreaker::with_config(config);

        // 触发断路器开启
        for _ in 0..2 {
            let _: Result<i32, _> = cb.call(|| async { Err(ValidatorError::OutOfMemory) }).await;
        }
        assert_eq!(cb.current_state(), CircuitBreakerState::Open);

        // 等待超时
        tokio::time::sleep(Duration::from_millis(60)).await;

        // 试探请求，进入HalfOpen
        let result: Result<i32, _> = cb.call(|| async { Ok(42) }).await;
        assert!(result.is_ok());
        assert_eq!(cb.current_state(), CircuitBreakerState::HalfOpen);

        // 连续成功恢复
        let result: Result<i32, _> = cb.call(|| async { Ok(42) }).await;
        assert!(result.is_ok());
        assert_eq!(cb.current_state(), CircuitBreakerState::Closed);
    }

    #[tokio::test]
    async fn test_half_open_failure() {
        let config = CircuitBreakerConfig {
            failure_threshold: 2,
            success_threshold: 2,
            timeout_duration: Duration::from_millis(50),
        };
        let cb = CircuitBreaker::with_config(config);

        // 触发断路器开启
        for _ in 0..2 {
            let _: Result<i32, _> = cb.call(|| async { Err(ValidatorError::OutOfMemory) }).await;
        }

        // 等待超时
        tokio::time::sleep(Duration::from_millis(60)).await;

        // 试探请求成功，进入HalfOpen
        let _: Result<i32, _> = cb.call(|| async { Ok(42) }).await;
        assert_eq!(cb.current_state(), CircuitBreakerState::HalfOpen);

        // 试探失败，回到Open
        let _: Result<i32, _> = cb.call(|| async { Err(ValidatorError::OutOfMemory) }).await;
        assert_eq!(cb.current_state(), CircuitBreakerState::Open);
    }

    #[test]
    fn test_force_reset() {
        let cb = CircuitBreaker::new();

        // 触发断路器开启
        for _ in 0..10 {
            let _: Result<i32, _> = cb.call_sync(|| Err(ValidatorError::OutOfMemory));
        }
        assert_eq!(cb.current_state(), CircuitBreakerState::Open);

        // 强制重置
        cb.force_reset();
        assert_eq!(cb.current_state(), CircuitBreakerState::Closed);
        assert_eq!(cb.failure_count(), 0);
    }
}
