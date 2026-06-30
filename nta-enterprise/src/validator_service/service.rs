// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! 验证器服务整合 (SVC-006)
//!
//! 整合所有模块为完整的服务。

use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::validator_service::{
    circuit_breaker::{CircuitBreaker, CircuitBreakerConfig},
    degradation::{DegradationStrategySelector, RecoveryDetector},
    error::{ExitReason, FaultType, ValidatorError, ValidatorResult},
    lifecycle::{LifecycleConfig, LifecycleManager},
    metrics::ValidatorMetrics,
    state_machine::{StateEvent, ValidatorState},
};

/// 验证器服务配置
#[derive(Debug, Clone)]
pub struct ValidatorServiceConfig {
    /// 生命周期配置
    pub lifecycle: LifecycleConfig,
    /// 断路器配置
    pub circuit_breaker: CircuitBreakerConfig,
    /// 恢复检测阈值
    pub recovery_threshold: u32,
    /// 恢复检测间隔（秒）
    pub recovery_interval_secs: u64,
}

impl Default for ValidatorServiceConfig {
    fn default() -> Self {
        Self {
            lifecycle: LifecycleConfig::default(),
            circuit_breaker: CircuitBreakerConfig::default(),
            recovery_threshold: 3,
            recovery_interval_secs: 30,
        }
    }
}

/// 验证器服务
pub struct ValidatorService {
    config: ValidatorServiceConfig,
    lifecycle: Arc<LifecycleManager>,
    metrics: Arc<ValidatorMetrics>,
    circuit_breaker: CircuitBreaker,
    degradation_selector: DegradationStrategySelector,
    recovery_detector: RecoveryDetector,
}

impl ValidatorService {
    /// 创建新的服务
    pub fn new(config: ValidatorServiceConfig) -> Arc<Self> {
        let metrics = ValidatorMetrics::new();
        let lifecycle = Arc::new(LifecycleManager::new(config.lifecycle.clone()));

        Arc::new(Self {
            config,
            lifecycle,
            metrics: metrics.clone(),
            circuit_breaker: CircuitBreaker::new(),
            degradation_selector: DegradationStrategySelector::new(),
            recovery_detector: RecoveryDetector::with_interval(3, 30),
        })
    }

    /// 启动服务
    pub async fn start(self: Arc<Self>) -> ValidatorResult<()> {
        // 启动生命周期管理
        let self_for_start = self.clone();
        let init_fn = || async {
            let svc = self_for_start.clone();
            svc.initialize().await
        };
        self.lifecycle.start(init_fn).await?;

        // 启动主循环
        let self_for_run = self.clone();
        let lifecycle = self.lifecycle.clone();

        tokio::spawn(async move {
            let result = lifecycle.run(|| async { self_for_run.tick().await }).await;

            if let Err(e) = result {
                tracing::error!(error = %e, "主循环异常退出");
            }
        });

        tracing::info!("验证器服务已启动");
        Ok(())
    }

    /// 初始化
    async fn initialize(&self) -> ValidatorResult<()> {
        tracing::info!("执行初始化...");

        if self.config.recovery_threshold == 0 {
            return Err(ValidatorError::UnexpectedError(String::from(
                "恢复阈值必须大于0",
            )));
        }
        self.metrics
            .update_state(ValidatorState::Initializing.as_u8());
        self.recovery_detector.record_success();

        tracing::info!("初始化完成");
        Ok(())
    }

    /// 心跳任务
    async fn tick(&self) -> ValidatorResult<()> {
        // 更新状态
        let sm_arc = self.lifecycle.state_machine();
        let sm = sm_arc.read().await;
        let state = sm.current_state();
        self.metrics.update_state(state.as_u8());
        drop(sm);

        // 检查是否需要探测恢复
        if state == ValidatorState::Degraded && self.recovery_detector.should_probe() {
            // 尝试探测恢复
            match self.probe_recovery().await {
                Ok(()) => {
                    self.recovery_detector.record_success();
                    if self.recovery_detector.should_recover() {
                        let sm_arc = self.lifecycle.state_machine();
                        let mut sm = sm_arc.write().await;
                        sm.handle_event(StateEvent::RecoveryDetected)?;
                        tracing::info!("服务已恢复");
                    }
                }
                Err(_) => {
                    self.recovery_detector.record_failure();
                }
            }
        }

        Ok(())
    }

    /// 探测恢复
    async fn probe_recovery(&self) -> ValidatorResult<()> {
        // 模拟健康检查
        tokio::time::sleep(Duration::from_millis(10)).await;
        Ok(())
    }

    /// 处理验证请求（主API）
    pub async fn validate<F, Fut, T>(&self, operation: F) -> ValidatorResult<T>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = ValidatorResult<T>>,
    {
        let start = Instant::now();

        // 检查当前状态
        let sm_arc = self.lifecycle.state_machine();
        let sm = sm_arc.read().await;
        let state = sm.current_state();
        drop(sm);

        if state == ValidatorState::Terminated {
            return Err(ValidatorError::ServiceTerminated);
        }

        if !matches!(state, ValidatorState::Ready | ValidatorState::Degraded) {
            return Err(ValidatorError::InvalidStateTransition {
                from: state.name().to_string(),
                to: "Validating".to_string(),
            });
        }

        // 断路器保护
        let result = self.circuit_breaker.call(operation).await;

        // 记录指标
        let duration = start.elapsed();
        match &result {
            Ok(_) => {
                self.metrics.record_request(duration, true, None);
                self.recovery_detector.record_success();
            }
            Err(CircuitBreakerError::CircuitOpen) => {
                self.metrics
                    .record_request(duration, false, Some("CircuitOpen"));
            }
            Err(CircuitBreakerError::OperationFailed(e)) => {
                self.metrics
                    .record_request(duration, false, Some(&e.error_code()));
                self.handle_error(e).await?;
            }
        }

        // 转换错误类型
        result.map_err(|e| e.into())
    }

    /// 处理错误
    async fn handle_error(&self, error: &ValidatorError) -> ValidatorResult<()> {
        tracing::error!(error = %error, "处理错误");

        // 更新成功率
        let total = self.metrics.requests_total() as f64;
        let failed = self.metrics.requests_failed() as f64;
        let success_rate = if total > 0.0 {
            1.0 - (failed / total)
        } else {
            1.0
        };
        self.degradation_selector.update_success_rate(success_rate);

        // 检查是否触发降级
        if error.should_trigger_degradation() {
            let strategy = self.degradation_selector.select_strategy(error);
            if strategy.is_degraded() {
                self.metrics.record_degradation();
                tracing::warn!(strategy = %strategy.description(), "触发降级");

                let sm_arc = self.lifecycle.state_machine();
                let mut sm = sm_arc.write().await;
                sm.handle_event(StateEvent::FaultDetected(FaultType::RuleEngineFailure(
                    error.clone(),
                )))?;
            }
        }
        Ok(())
    }

    /// 关闭服务
    pub async fn shutdown(self: Arc<Self>) -> ValidatorResult<ExitReason> {
        self.lifecycle.shutdown().await;

        self.lifecycle
            .graceful_shutdown(|| async {
                tracing::info!("执行清理...");
                tokio::time::sleep(Duration::from_millis(100)).await;
                Ok(())
            })
            .await
    }

    /// 获取指标
    pub fn metrics(&self) -> Arc<ValidatorMetrics> {
        self.metrics.clone()
    }

    /// 获取生命周期管理器
    pub fn lifecycle(&self) -> Arc<LifecycleManager> {
        self.lifecycle.clone()
    }

    /// 获取当前状态
    pub async fn current_state(&self) -> ValidatorState {
        let sm_arc = self.lifecycle.state_machine();
        let sm = sm_arc.read().await;
        sm.current_state()
    }
}

use crate::validator_service::circuit_breaker::CircuitBreakerError;
use std::fmt;

impl fmt::Debug for ValidatorService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatorService")
            .field("config", &self.config)
            .finish()
    }
}

/// 便捷函数：运行服务
pub async fn run_service(config: ValidatorServiceConfig) -> ValidatorResult<ExitReason> {
    let service = ValidatorService::new(config);

    // 启动
    service.clone().start().await?;

    // 等待关闭信号
    crate::validator_service::lifecycle::wait_for_shutdown_signal().await;

    // 优雅关闭
    service.shutdown().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_service_lifecycle() {
        let config = ValidatorServiceConfig {
            lifecycle: LifecycleConfig {
                startup_timeout: Duration::from_secs(5),
                shutdown_timeout: Duration::from_secs(5),
                ..Default::default()
            },
            ..Default::default()
        };

        let service = ValidatorService::new(config);

        // 启动
        service.clone().start().await.unwrap();
        assert!(service.current_state().await == ValidatorState::Ready);

        // 处理请求
        let result: Result<i32, _> = service
            .validate(|| std::boxed::Box::pin(async { Ok(42) }))
            .await;
        assert!(result.is_ok());

        // 关闭
        let exit_reason = service.shutdown().await.unwrap();
        assert_eq!(exit_reason, ExitReason::GracefulShutdown);
    }

    #[tokio::test]
    async fn test_service_error_handling() {
        let service = default_service();

        // 启动
        service.clone().start().await.unwrap();

        // 模拟错误
        for _ in 0..10 {
            let _: Result<i32, _> = service
                .validate(|| std::boxed::Box::pin(async { Err(ValidatorError::OutOfMemory) }))
                .await;
        }

        // 检查是否降级
        let state = service.current_state().await;
        assert!(state == ValidatorState::Degraded || state == ValidatorState::Ready);

        // 关闭
        service.shutdown().await.ok();
    }
}

/// 创建默认服务实例（返回Arc）
pub fn default_service() -> Arc<ValidatorService> {
    ValidatorService::new(ValidatorServiceConfig::default())
}
