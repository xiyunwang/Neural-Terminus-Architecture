// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! 服务降级逻辑 (SVC-003)
//!
//! 实现降级策略决策矩阵和自动恢复机制。

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;
use std::time::{Duration, Instant};

use super::error::{ErrorCategory, ValidatorError};

/// 负载等级
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadTier {
    /// 低负载
    Low,
    /// 中负载
    Medium,
    /// 高负载
    High,
}

impl LoadTier {
    /// 从负载百分比判断
    pub fn from_load_percent(percent: f64) -> Self {
        if percent < 50.0 {
            LoadTier::Low
        } else if percent < 80.0 {
            LoadTier::Medium
        } else {
            LoadTier::High
        }
    }
}

/// 负载指标
#[derive(Debug, Clone)]
pub struct LoadMetrics {
    /// 当前请求数
    pub current_requests: u32,
    /// 最大并发数
    pub max_concurrent: u32,
    /// CPU使用率（百分比）
    pub cpu_percent: f64,
    /// 内存使用率（百分比）
    pub memory_percent: f64,
}

impl LoadMetrics {
    /// 获取负载等级
    pub fn tier(&self) -> LoadTier {
        let request_load = if self.max_concurrent > 0 {
            (self.current_requests as f64 / self.max_concurrent as f64) * 100.0
        } else {
            0.0
        };

        let max_percent = request_load.max(self.cpu_percent).max(self.memory_percent);
        LoadTier::from_load_percent(max_percent)
    }
}

/// 降级策略
#[derive(Debug, Clone)]
pub enum DegradationStrategy {
    /// 正常处理
    Normal,
    /// 直通模式 + 审计
    PassThroughWithAudit,
    /// 回退到本地规则
    FallbackToLocalRules,
    /// 内存模式 + 异步重试
    InMemoryWithAsyncRetry,
    /// 分级重试
    GradedRetry { max_attempts: u32, backoff_ms: u64 },
    /// 有限重试
    LimitedRetry { max_attempts: u32 },
    /// 限流模式
    RateLimit { max_rps: u32 },
    /// 完全阻断
    BlockAll { reason: String },
}

impl DegradationStrategy {
    /// 是否处于降级模式
    pub fn is_degraded(&self) -> bool {
        !matches!(self, DegradationStrategy::Normal)
    }

    /// 策略描述
    pub fn description(&self) -> &'static str {
        match self {
            Self::Normal => "正常处理",
            Self::PassThroughWithAudit => "直通模式+审计",
            Self::FallbackToLocalRules => "回退本地规则",
            Self::InMemoryWithAsyncRetry => "内存模式+异步重试",
            Self::GradedRetry { .. } => "分级重试",
            Self::LimitedRetry { .. } => "有限重试",
            Self::RateLimit { .. } => "限流模式",
            Self::BlockAll { .. } => "完全阻断",
        }
    }
}

impl Default for DegradationStrategy {
    fn default() -> Self {
        DegradationStrategy::Normal
    }
}

/// 降级策略选择器
pub struct DegradationStrategySelector {
    /// 历史成功率（原子存储，万分比）
    historical_success_rate: AtomicU64,
    /// 当前负载
    current_load: RwLock<LoadMetrics>,
    /// 最后更新时间
    last_update: RwLock<Instant>,
}

impl DegradationStrategySelector {
    /// 创建新的选择器
    pub fn new() -> Self {
        Self {
            historical_success_rate: AtomicU64::new(10000), // 默认100%
            current_load: RwLock::new(LoadMetrics {
                current_requests: 0,
                max_concurrent: 100,
                cpu_percent: 0.0,
                memory_percent: 0.0,
            }),
            last_update: RwLock::new(Instant::now()),
        }
    }

    /// 更新负载指标
    pub fn update_load(&self, metrics: LoadMetrics) {
        *self.current_load.write().unwrap() = metrics;
        *self.last_update.write().unwrap() = Instant::now();
    }

    /// 更新成功率
    pub fn update_success_rate(&self, rate: f64) {
        let basis_points = (rate * 10000.0).round() as u64; // 转换为万分比
        self.historical_success_rate
            .store(basis_points.min(10000), Ordering::Relaxed);
    }

    /// 获取当前成功率
    pub fn success_rate(&self) -> f64 {
        self.historical_success_rate.load(Ordering::Relaxed) as f64 / 10000.0
    }

    /// 根据错误和系统状态选择降级策略
    pub fn select_strategy(&self, error: &ValidatorError) -> DegradationStrategy {
        let category = error.category();
        let load = self.current_load.read().unwrap().clone();
        let load_tier = load.tier();
        let success_rate = self.success_rate();

        tracing::debug!(
            error_category = ?category,
            load_tier = ?load_tier,
            success_rate = success_rate,
            "选择降级策略"
        );

        match (category, load_tier, success_rate) {
            // 高负载 + 低成功率 + 关键错误 → 激进降级
            (ErrorCategory::RuleEngine, LoadTier::High, s) if s < 0.5 => {
                DegradationStrategy::PassThroughWithAudit
            }

            // 规则引擎错误 → 回退本地规则
            (ErrorCategory::RuleEngine, LoadTier::Medium, _) => {
                DegradationStrategy::FallbackToLocalRules
            }
            (ErrorCategory::RuleEngine, _, _) => {
                DegradationStrategy::LimitedRetry { max_attempts: 3 }
            }

            // 持久化错误 → 内存模式 + 异步恢复
            (ErrorCategory::Persistence, LoadTier::High, _) => {
                DegradationStrategy::InMemoryWithAsyncRetry
            }
            (ErrorCategory::Persistence, _, _) => DegradationStrategy::GradedRetry {
                max_attempts: 5,
                backoff_ms: 100,
            },

            // 通信错误 → 分级重试
            (ErrorCategory::Communication, LoadTier::High, _) => DegradationStrategy::GradedRetry {
                max_attempts: 3,
                backoff_ms: 50,
            },
            (ErrorCategory::Communication, _, _) => {
                DegradationStrategy::LimitedRetry { max_attempts: 3 }
            }

            // 输入错误 → 限流
            (ErrorCategory::Input, LoadTier::High, _) => {
                DegradationStrategy::RateLimit { max_rps: 100 }
            }

            // 安全错误 → 阻断
            (ErrorCategory::Security, _, _) => DegradationStrategy::BlockAll {
                reason: "安全策略触发".to_string(),
            },

            // 默认 → 有限重试
            _ => DegradationStrategy::LimitedRetry { max_attempts: 3 },
        }
    }

    /// 快速选择策略（仅基于错误类型）
    pub fn select_quick(&self, error: &ValidatorError) -> DegradationStrategy {
        match error.category() {
            ErrorCategory::RuleEngine => DegradationStrategy::FallbackToLocalRules,
            ErrorCategory::Persistence => DegradationStrategy::InMemoryWithAsyncRetry,
            ErrorCategory::Communication => DegradationStrategy::GradedRetry {
                max_attempts: 3,
                backoff_ms: 100,
            },
            ErrorCategory::Security => DegradationStrategy::BlockAll {
                reason: "安全检查失败".to_string(),
            },
            _ => DegradationStrategy::LimitedRetry { max_attempts: 2 },
        }
    }
}

impl Default for DegradationStrategySelector {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for DegradationStrategySelector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DegradationStrategySelector")
            .field("success_rate", &self.success_rate())
            .finish()
    }
}

use std::fmt;

/// 恢复检测器
pub struct RecoveryDetector {
    /// 连续成功阈值
    success_threshold: u32,
    /// 当前连续成功数
    consecutive_success: AtomicU64,
    /// 最后检测时间
    last_check: RwLock<Instant>,
    /// 检测间隔
    check_interval: Duration,
}

impl RecoveryDetector {
    /// 创建新的恢复检测器
    pub fn new(threshold: u32) -> Self {
        Self {
            success_threshold: threshold,
            consecutive_success: AtomicU64::new(0),
            last_check: RwLock::new(Instant::now()),
            check_interval: Duration::from_secs(30), // 默认30秒探测
        }
    }

    /// 自定义配置
    pub fn with_interval(threshold: u32, interval_secs: u64) -> Self {
        Self {
            success_threshold: threshold,
            consecutive_success: AtomicU64::new(0),
            last_check: RwLock::new(Instant::now()),
            check_interval: Duration::from_secs(interval_secs),
        }
    }

    /// 记录成功
    pub fn record_success(&self) {
        let count = self.consecutive_success.fetch_add(1, Ordering::Relaxed) + 1;
        *self.last_check.write().unwrap() = Instant::now();

        tracing::debug!(consecutive_success = count, "记录成功");

        if count >= self.success_threshold as u64 {
            tracing::info!(threshold = self.success_threshold, "恢复条件满足");
        }
    }

    /// 记录失败
    pub fn record_failure(&self) {
        self.consecutive_success.store(0, Ordering::Relaxed);
        *self.last_check.write().unwrap() = Instant::now();
        tracing::debug!("记录失败，重置计数器");
    }

    /// 检查是否应恢复
    pub fn should_recover(&self) -> bool {
        self.consecutive_success.load(Ordering::Relaxed) >= self.success_threshold as u64
    }

    /// 获取连续成功数
    pub fn consecutive_success(&self) -> u64 {
        self.consecutive_success.load(Ordering::Relaxed)
    }

    /// 检查是否需要探测
    pub fn should_probe(&self) -> bool {
        self.last_check.read().unwrap().elapsed() >= self.check_interval
    }

    /// 重置计数器
    pub fn reset(&self) {
        self.consecutive_success.store(0, Ordering::Relaxed);
    }
}

impl Default for RecoveryDetector {
    fn default() -> Self {
        Self::new(3)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_load_tier() {
        assert_eq!(LoadTier::from_load_percent(30.0), LoadTier::Low);
        assert_eq!(LoadTier::from_load_percent(60.0), LoadTier::Medium);
        assert_eq!(LoadTier::from_load_percent(90.0), LoadTier::High);
    }

    #[test]
    fn test_load_metrics_tier() {
        let metrics = LoadMetrics {
            current_requests: 90,
            max_concurrent: 100,
            cpu_percent: 50.0,
            memory_percent: 30.0,
        };
        assert_eq!(metrics.tier(), LoadTier::High);
    }

    #[test]
    fn test_strategy_selection() {
        let selector = DegradationStrategySelector::new();

        // 设置中负载
        selector.update_load(LoadMetrics {
            current_requests: 50,
            max_concurrent: 100,
            cpu_percent: 60.0,
            memory_percent: 50.0,
        });

        // 规则引擎错误 + 中负载
        let error = ValidatorError::ReteNetworkFailure("test".to_string());
        let strategy = selector.select_strategy(&error);
        assert!(matches!(
            strategy,
            DegradationStrategy::FallbackToLocalRules
        ));

        // 持久化错误
        let error = ValidatorError::DatabaseLockTimeout;
        let strategy = selector.select_strategy(&error);
        assert!(
            matches!(strategy, DegradationStrategy::GradedRetry { .. })
                || matches!(strategy, DegradationStrategy::InMemoryWithAsyncRetry)
        );
    }

    #[test]
    fn test_recovery_detector() {
        let detector = RecoveryDetector::new(3);

        assert!(!detector.should_recover());

        detector.record_success();
        detector.record_success();
        assert!(!detector.should_recover());

        detector.record_success();
        assert!(detector.should_recover());

        // 失败重置
        detector.record_failure();
        assert!(!detector.should_recover());
        assert_eq!(detector.consecutive_success(), 0);
    }

    #[test]
    fn test_success_rate_tracking() {
        let selector = DegradationStrategySelector::new();

        assert_eq!(selector.success_rate(), 1.0);

        selector.update_success_rate(0.85);
        assert_eq!(selector.success_rate(), 0.85);

        selector.update_success_rate(0.9999);
        assert!((selector.success_rate() - 0.9999).abs() < 0.0001);
    }
}
