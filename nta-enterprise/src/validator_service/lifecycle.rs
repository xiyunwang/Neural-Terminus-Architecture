// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! 生命周期管理 (SVC-004)
//!
//! 管理验证器服务的启动、运行和优雅退出。

use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use tokio::time::interval;

use super::error::{ExitReason, ValidatorError, ValidatorResult};
use super::state_machine::{StateEvent, ValidatorStateMachine};

/// 生命周期配置
#[derive(Debug, Clone)]
pub struct LifecycleConfig {
    /// 启动超时（默认30秒）
    pub startup_timeout: Duration,
    /// 优雅退出超时（默认10秒）
    pub shutdown_timeout: Duration,
    /// 心跳间隔
    pub heartbeat_interval: Duration,
    /// 最大启动重试次数
    pub max_startup_retries: u32,
}

impl Default for LifecycleConfig {
    fn default() -> Self {
        Self {
            startup_timeout: Duration::from_secs(30),
            shutdown_timeout: Duration::from_secs(10),
            heartbeat_interval: Duration::from_secs(5),
            max_startup_retries: 3,
        }
    }
}

/// 生命周期阶段
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecyclePhase {
    /// 未启动
    NotStarted,
    /// 启动中
    Starting,
    /// 运行中
    Running,
    /// 关闭中
    ShuttingDown,
    /// 已停止
    Stopped,
}

/// 生命周期管理器
pub struct LifecycleManager {
    config: LifecycleConfig,
    state_machine: Arc<RwLock<ValidatorStateMachine>>,
    phase: RwLock<LifecyclePhase>,
    start_time: RwLock<Option<Instant>>,
    shutdown_signal: tokio::sync::watch::Sender<bool>,
    shutdown_receiver: tokio::sync::watch::Receiver<bool>,
}

impl LifecycleManager {
    /// 创建新的生命周期管理器
    pub fn new(config: LifecycleConfig) -> Self {
        let (tx, rx) = tokio::sync::watch::channel(false);
        Self {
            config: config.clone(),
            state_machine: Arc::new(RwLock::new(ValidatorStateMachine::with_config(
                config.startup_timeout.as_secs(),
                100, // 100ms验证超时
            ))),
            phase: RwLock::new(LifecyclePhase::NotStarted),
            start_time: RwLock::new(None),
            shutdown_signal: tx,
            shutdown_receiver: rx,
        }
    }

    /// 获取当前阶段
    pub async fn current_phase(&self) -> LifecyclePhase {
        *self.phase.read().await
    }

    /// 获取状态机
    pub fn state_machine(&self) -> Arc<RwLock<ValidatorStateMachine>> {
        self.state_machine.clone()
    }

    /// 启动服务
    pub async fn start<F, Fut>(&self, mut init_fn: F) -> ValidatorResult<()>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = ValidatorResult<()>>,
    {
        let mut phase = self.phase.write().await;
        if *phase != LifecyclePhase::NotStarted {
            return Err(ValidatorError::UnexpectedError(
                "服务已启动或正在启动".to_string(),
            ));
        }

        *phase = LifecyclePhase::Starting;
        *self.start_time.write().await = Some(Instant::now());
        drop(phase);

        tracing::info!("验证器服务启动中...");

        // 执行初始化
        let start = Instant::now();
        let mut last_error = None;

        for attempt in 1..=self.config.max_startup_retries {
            match init_fn().await {
                Ok(()) => {
                    tracing::info!(
                        attempt = attempt,
                        elapsed_ms = start.elapsed().as_millis(),
                        "初始化完成"
                    );
                    break;
                }
                Err(e) => {
                    tracing::warn!(attempt = attempt, error = %e, "初始化失败");
                    last_error = Some(e);

                    if attempt < self.config.max_startup_retries {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                }
            }
        }

        if let Some(_e) = last_error {
            if start.elapsed() > self.config.startup_timeout {
                return Err(ValidatorError::InitializationTimeout);
            }
            // 最后一次重试
            init_fn().await?;
        }

        // 状态机转换到Ready
        {
            let mut sm = self.state_machine.write().await;
            sm.handle_event(StateEvent::SelfCheckPassed)?;
        }

        let mut phase = self.phase.write().await;
        *phase = LifecyclePhase::Running;
        tracing::info!("验证器服务运行中");

        Ok(())
    }

    /// 请求关闭
    pub async fn shutdown(&self) {
        let phase = *self.phase.read().await;
        if phase == LifecyclePhase::NotStarted || phase == LifecyclePhase::Stopped {
            return;
        }

        tracing::info!("请求关闭服务...");
        let _ = self.shutdown_signal.send(true);

        let mut phase = self.phase.write().await;
        *phase = LifecyclePhase::ShuttingDown;
    }

    /// 优雅关闭
    pub async fn graceful_shutdown<F, Fut>(&self, cleanup_fn: F) -> ValidatorResult<ExitReason>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = ValidatorResult<()>>,
    {
        let start = Instant::now();
        tracing::info!("开始优雅关闭...");

        // 状态机转换
        {
            let mut sm = self.state_machine.write().await;
            sm.handle_event(StateEvent::ShutdownRequested).ok();
        }

        // 执行清理
        let cleanup_result = tokio::time::timeout(self.config.shutdown_timeout, cleanup_fn()).await;

        match cleanup_result {
            Ok(Ok(())) => {
                tracing::info!(elapsed_ms = start.elapsed().as_millis(), "优雅关闭完成");

                let mut phase = self.phase.write().await;
                *phase = LifecyclePhase::Stopped;

                Ok(ExitReason::GracefulShutdown)
            }
            Ok(Err(e)) => {
                tracing::error!(error = %e, "清理失败");
                Ok(ExitReason::ErrorExit(e))
            }
            Err(_) => {
                tracing::error!("优雅关闭超时");
                Ok(ExitReason::ErrorExit(ValidatorError::ResponseTimeout))
            }
        }
    }

    /// 运行主循环
    pub async fn run<F, Fut>(&self, mut tick_fn: F) -> ValidatorResult<ExitReason>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = ValidatorResult<()>>,
    {
        let mut ticker = interval(self.config.heartbeat_interval);
        let mut shutdown_rx = self.shutdown_receiver.clone();

        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    // 执行心跳任务
                    if let Err(e) = tick_fn().await {
                        tracing::error!(error = %e, "心跳任务失败");

                        // 检查是否触发降级
                        if e.should_trigger_degradation() {
                            let mut sm = self.state_machine.write().await;
                            sm.handle_event(StateEvent::FaultDetected(
                                super::error::FaultType::RuleEngineFailure(e.clone())
                            )).ok();
                        }
                    }

                    // 发送心跳
                    self.heartbeat().await;
                }

                Ok(()) = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        tracing::info!("收到关闭信号");
                        break;
                    }
                }
            }
        }

        Ok(ExitReason::GracefulShutdown)
    }

    /// 心跳
    async fn heartbeat(&self) {
        let sm = self.state_machine.read().await;
        let state = sm.current_state();
        tracing::debug!(state = %state, "心跳");
    }

    /// 获取运行时间
    pub async fn uptime(&self) -> Option<Duration> {
        self.start_time.read().await.map(|start| start.elapsed())
    }

    /// 等待关闭信号
    pub fn shutdown_signal(&self) -> tokio::sync::watch::Receiver<bool> {
        self.shutdown_receiver.clone()
    }
}

impl std::fmt::Debug for LifecycleManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LifecycleManager")
            .field("config", &self.config)
            .finish()
    }
}

/// 信号处理
pub async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};

        let mut sigterm = signal(SignalKind::terminate()).expect("注册SIGTERM失败");
        let mut sigint = signal(SignalKind::interrupt()).expect("注册SIGINT失败");

        tokio::select! {
            _ = sigterm.recv() => {
                tracing::info!("收到SIGTERM信号");
            }
            _ = sigint.recv() => {
                tracing::info!("收到SIGINT信号");
            }
        }
    }

    #[cfg(windows)]
    {
        match tokio::signal::ctrl_c().await {
            Ok(()) => tracing::info!("收到Ctrl+C信号"),
            Err(e) => tracing::error!("信号处理错误: {}", e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_lifecycle_startup() {
        let manager = LifecycleManager::new(LifecycleConfig::default());

        assert_eq!(manager.current_phase().await, LifecyclePhase::NotStarted);

        // 启动
        manager.start(|| async { Ok(()) }).await.unwrap();

        assert_eq!(manager.current_phase().await, LifecyclePhase::Running);
        assert!(manager.uptime().await.is_some());
    }

    #[tokio::test]
    async fn test_lifecycle_shutdown() {
        let manager = LifecycleManager::new(LifecycleConfig::default());

        // 启动
        manager.start(|| async { Ok(()) }).await.unwrap();

        // 请求关闭
        manager.shutdown().await;
        assert_eq!(manager.current_phase().await, LifecyclePhase::ShuttingDown);
    }

    #[tokio::test]
    async fn test_graceful_shutdown() {
        let manager = LifecycleManager::new(LifecycleConfig::default());

        // 启动
        manager.start(|| async { Ok(()) }).await.unwrap();

        // 优雅关闭
        let result = manager
            .graceful_shutdown(|| async { Ok(()) })
            .await
            .unwrap();

        assert_eq!(result, ExitReason::GracefulShutdown);
        assert_eq!(manager.current_phase().await, LifecyclePhase::Stopped);
    }

    #[tokio::test]
    async fn test_startup_timeout() {
        let config = LifecycleConfig {
            startup_timeout: Duration::from_millis(100),
            ..Default::default()
        };
        let manager = LifecycleManager::new(config);

        // 模拟长时间初始化
        let result = manager
            .start(|| async {
                tokio::time::sleep(Duration::from_secs(1)).await;
                Ok(())
            })
            .await;

        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_run_loop() {
        let manager = LifecycleManager::new(LifecycleConfig {
            heartbeat_interval: Duration::from_millis(50),
            ..Default::default()
        });

        // 启动
        manager.start(|| async { Ok(()) }).await.unwrap();

        // 运行短暂时间
        let manager_clone = Arc::new(manager);

        tokio::time::sleep(Duration::from_millis(100)).await;

        // 清理
        manager_clone.shutdown().await;
    }
}
