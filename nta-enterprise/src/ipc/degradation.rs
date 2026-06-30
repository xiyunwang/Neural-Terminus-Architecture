// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! 降级策略实现 (IPC-005)
//!
//! 实现双组件容错机制，支持多种降级策略和自动恢复。

use std::sync::RwLock;
use std::time::Duration;
use tokio::time::interval;

use super::message::ResponseStatus;

/// 降级策略
#[derive(Debug, Clone, PartialEq)]
pub enum DegradationStrategy {
    /// 正常模式
    Normal,
    /// 直通模式 - 所有请求标记为PASS直接放行
    PassThrough { audit_enabled: bool },
    /// 全阻断模式 - 所有请求标记为BLOCK
    BlockAll { reason: String },
    /// 本地规则独立运行 - 跳过语义理解
    LocalRulesOnly,
    /// 缓存模式 - 使用缓存响应
    CacheOnly,
}

impl DegradationStrategy {
    /// 是否处于降级模式
    pub fn is_degraded(&self) -> bool {
        !matches!(self, DegradationStrategy::Normal)
    }

    /// 获取策略描述
    pub fn description(&self) -> &'static str {
        match self {
            DegradationStrategy::Normal => "正常模式",
            DegradationStrategy::PassThrough { .. } => "直通模式",
            DegradationStrategy::BlockAll { .. } => "全阻断模式",
            DegradationStrategy::LocalRulesOnly => "本地规则模式",
            DegradationStrategy::CacheOnly => "缓存模式",
        }
    }
}

impl Default for DegradationStrategy {
    fn default() -> Self {
        DegradationStrategy::Normal
    }
}

/// 健康检查结果
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum HealthStatus {
    /// 健康
    Healthy,
    /// 警告（性能下降）
    Warning,
    /// 不健康（需要降级）
    Unhealthy,
}

/// 健康检查器 trait
#[async_trait::async_trait]
pub trait HealthChecker: Send + Sync {
    /// 执行健康检查
    async fn check(&self) -> HealthStatus;

    /// 获取检查名称
    fn name(&self) -> &str;
}

/// 简单的健康检查器（基于成功率）
pub struct SuccessRateChecker {
    name: String,
    threshold_warning: f64,
    threshold_unhealthy: f64,
}

impl SuccessRateChecker {
    /// 创建基于成功率的健康检查器
    pub fn new(name: impl Into<String>, warning: f64, unhealthy: f64) -> Self {
        Self {
            name: name.into(),
            threshold_warning: warning,
            threshold_unhealthy: unhealthy,
        }
    }
}

#[async_trait::async_trait]
impl HealthChecker for SuccessRateChecker {
    async fn check(&self) -> HealthStatus {
        // 实际实现应统计最近的成功率
        // 这里简化处理，假设总是健康
        HealthStatus::Healthy
    }

    fn name(&self) -> &str {
        &self.name
    }
}

/// 恢复检测器
#[derive(Debug, Clone)]
pub struct RecoveryDetector {
    /// 连续成功次数阈值
    consecutive_success_threshold: u32,
    /// 当前连续成功次数
    consecutive_success: std::sync::Arc<std::sync::atomic::AtomicU32>,
}

impl RecoveryDetector {
    /// 创建恢复检测器
    pub fn new(threshold: u32) -> Self {
        Self {
            consecutive_success_threshold: threshold,
            consecutive_success: std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0)),
        }
    }

    /// 记录成功
    pub fn record_success(&self) {
        self.consecutive_success
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    /// 记录失败
    pub fn record_failure(&self) {
        self.consecutive_success
            .store(0, std::sync::atomic::Ordering::SeqCst);
    }

    /// 检查是否满足恢复条件
    pub fn should_recover(&self) -> bool {
        self.consecutive_success
            .load(std::sync::atomic::Ordering::SeqCst)
            >= self.consecutive_success_threshold
    }

    /// 重置计数器
    pub fn reset(&self) {
        self.consecutive_success
            .store(0, std::sync::atomic::Ordering::SeqCst);
    }
}

impl Default for RecoveryDetector {
    fn default() -> Self {
        Self::new(3) // 默认连续3次成功恢复
    }
}

/// 降级管理器
pub struct DegradationManager {
    strategy: RwLock<DegradationStrategy>,
    health_checkers: Vec<Box<dyn HealthChecker>>,
    recovery_detector: RecoveryDetector,
    check_interval: Duration,
}

impl std::fmt::Debug for DegradationManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DegradationManager")
            .field("strategy", &self.strategy)
            .field("health_checkers_count", &self.health_checkers.len())
            .field("check_interval", &self.check_interval)
            .finish()
    }
}

impl DegradationManager {
    /// 创建新的降级管理器
    pub fn new() -> Self {
        Self {
            strategy: RwLock::new(DegradationStrategy::Normal),
            health_checkers: Vec::new(),
            recovery_detector: RecoveryDetector::default(),
            check_interval: Duration::from_secs(30),
        }
    }

    /// 自定义配置创建
    pub fn with_config(check_interval: Duration, recovery_threshold: u32) -> Self {
        Self {
            strategy: RwLock::new(DegradationStrategy::Normal),
            health_checkers: Vec::new(),
            recovery_detector: RecoveryDetector::new(recovery_threshold),
            check_interval,
        }
    }

    /// 添加健康检查器
    pub fn add_health_checker(&mut self, checker: Box<dyn HealthChecker>) {
        self.health_checkers.push(checker);
    }

    /// 获取当前策略
    pub fn current_strategy(&self) -> DegradationStrategy {
        self.strategy.read().unwrap().clone()
    }

    /// 是否处于降级模式
    pub fn is_degraded(&self) -> bool {
        self.current_strategy().is_degraded()
    }

    /// 手动切换到降级模式
    pub fn degrade_to(&self, strategy: DegradationStrategy) {
        let mut current = self.strategy.write().unwrap();
        if *current != strategy {
            tracing::warn!(
                from = %current.description(),
                to = %strategy.description(),
                "服务降级"
            );
            *current = strategy;
        }
    }

    /// 手动恢复正常模式
    pub fn recover(&self) {
        let mut strategy = self.strategy.write().unwrap();
        if strategy.is_degraded() {
            tracing::info!("服务已从降级模式恢复");
            *strategy = DegradationStrategy::Normal;
            self.recovery_detector.reset();
        }
    }

    /// 处理请求（根据当前降级策略）
    ///
    /// # 返回
    /// - `Some(ResponseStatus)`: 降级响应
    /// - `None`: 正常处理（非降级模式）
    pub fn handle_request(&self) -> Option<DegradedResponse> {
        let strategy = self.current_strategy();

        match strategy {
            DegradationStrategy::Normal => None,
            DegradationStrategy::PassThrough { audit_enabled } => {
                tracing::warn!("降级模式：直通放行");
                Some(DegradedResponse {
                    status: ResponseStatus::Pass,
                    reason: "服务降级：直通模式".to_string(),
                    audit_enabled,
                    human_review_required: false,
                })
            }
            DegradationStrategy::BlockAll { reason } => {
                tracing::warn!("降级模式：全阻断");
                Some(DegradedResponse {
                    status: ResponseStatus::Block,
                    reason: format!("服务降级：全阻断 - {}", reason),
                    audit_enabled: true,
                    human_review_required: true,
                })
            }
            DegradationStrategy::LocalRulesOnly => {
                tracing::warn!("降级模式：本地规则独立运行");
                // 返回None，让上层使用本地规则处理
                None
            }
            DegradationStrategy::CacheOnly => {
                tracing::warn!("降级模式：缓存响应");
                // 返回None，让上层尝试缓存
                None
            }
        }
    }

    /// 记录处理成功（用于恢复检测）
    pub fn record_success(&self) {
        if self.is_degraded() {
            self.recovery_detector.record_success();
            if self.recovery_detector.should_recover() {
                self.recover();
            }
        }
    }

    /// 记录处理失败（用于恢复检测）
    pub fn record_failure(&self) {
        self.recovery_detector.record_failure();
    }

    /// 执行健康检查
    pub async fn check_health(&self) -> HealthStatus {
        let mut worst_status = HealthStatus::Healthy;

        for checker in &self.health_checkers {
            let status = checker.check().await;
            tracing::debug!(checker = %checker.name(), status = ?status, "健康检查结果");

            match status {
                HealthStatus::Unhealthy => return HealthStatus::Unhealthy,
                HealthStatus::Warning => worst_status = HealthStatus::Warning,
                HealthStatus::Healthy => {}
            }
        }

        worst_status
    }

    /// 启动健康检查循环（后台任务）
    ///
    /// 应在应用启动时调用
    pub async fn start_health_check_loop(self: std::sync::Arc<Self>) {
        let mut ticker = interval(self.check_interval);

        loop {
            ticker.tick().await;

            match self.check_health().await {
                HealthStatus::Unhealthy if !self.is_degraded() => {
                    tracing::error!("健康检查失败，触发降级");
                    self.degrade_to(DegradationStrategy::PassThrough { audit_enabled: true });
                }
                HealthStatus::Healthy if self.is_degraded() => {
                    self.record_success();
                }
                _ => {}
            }
        }
    }

    /// 获取检查间隔
    pub fn check_interval(&self) -> Duration {
        self.check_interval
    }
}

impl Default for DegradationManager {
    fn default() -> Self {
        Self::new()
    }
}

/// 降级响应
#[derive(Debug, Clone)]
pub struct DegradedResponse {
    /// 响应状态
    pub status: ResponseStatus,
    /// 原因说明
    pub reason: String,
    /// 是否记录审计
    pub audit_enabled: bool,
    /// 是否需要人工复核
    pub human_review_required: bool,
}

/// 便捷函数：快速创建降级管理器
pub fn create_degradation_manager(check_interval_secs: u64) -> std::sync::Arc<DegradationManager> {
    std::sync::Arc::new(DegradationManager::with_config(
        Duration::from_secs(check_interval_secs),
        3,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_strategy_degraded() {
        assert!(!DegradationStrategy::Normal.is_degraded());
        assert!(DegradationStrategy::PassThrough { audit_enabled: true }.is_degraded());
        assert!(DegradationStrategy::BlockAll { reason: "test".to_string() }.is_degraded());
        assert!(DegradationStrategy::LocalRulesOnly.is_degraded());
    }

    #[test]
    fn test_degradation_manager() {
        let manager = DegradationManager::new();

        // 初始状态
        assert!(!manager.is_degraded());
        assert_eq!(manager.current_strategy(), DegradationStrategy::Normal);

        // 降级到直通模式
        manager.degrade_to(DegradationStrategy::PassThrough { audit_enabled: true });
        assert!(manager.is_degraded());

        // 恢复
        manager.recover();
        assert!(!manager.is_degraded());
    }

    #[test]
    fn test_handle_request() {
        let manager = DegradationManager::new();

        // 正常模式
        assert!(manager.handle_request().is_none());

        // 直通模式
        manager.degrade_to(DegradationStrategy::PassThrough { audit_enabled: true });
        let response = manager.handle_request().unwrap();
        assert_eq!(response.status, ResponseStatus::Pass);

        // 阻断模式
        manager.degrade_to(DegradationStrategy::BlockAll {
            reason: "维护中".to_string()
        });
        let response = manager.handle_request().unwrap();
        assert_eq!(response.status, ResponseStatus::Block);
        assert!(response.human_review_required);
    }

    #[test]
    fn test_recovery_detector() {
        let detector = RecoveryDetector::new(3);

        // 连续3次成功
        detector.record_success();
        detector.record_success();
        assert!(!detector.should_recover());

        detector.record_success();
        assert!(detector.should_recover());

        // 一次失败重置
        detector.record_failure();
        assert!(!detector.should_recover());
    }

    #[tokio::test]
    async fn test_health_check() {
        let mut manager = DegradationManager::with_config(Duration::from_secs(1), 2);
        manager.add_health_checker(Box::new(SuccessRateChecker::new("test-checker", 0.8, 0.5)));

        // 健康检查
        let status = manager.check_health().await;
        assert_eq!(status, HealthStatus::Healthy);
    }
}
