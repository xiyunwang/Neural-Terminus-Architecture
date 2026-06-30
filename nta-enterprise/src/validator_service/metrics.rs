// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! 指标收集 (SVC-005)
//!
//! Prometheus指标收集和SLI/SLO监控。

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// 验证器指标集合
pub struct ValidatorMetrics {
    /// 请求总数
    requests_total: AtomicU64,
    /// 请求成功数
    requests_success: AtomicU64,
    /// 请求失败数
    requests_failed: AtomicU64,
    /// 降级次数
    degradation_total: AtomicU64,
    /// 当前状态（状态码）
    current_state: AtomicU64,
    /// 活跃会话数
    active_sessions: AtomicU64,
    /// 总延迟（微秒）
    total_latency_us: AtomicU64,
    /// 延迟计数（用于计算平均）
    latency_count: AtomicU64,
    /// 各错误码计数
    error_counts: std::sync::Mutex<std::collections::HashMap<String, u64>>,
}

impl ValidatorMetrics {
    /// 创建新的指标集合
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            requests_total: AtomicU64::new(0),
            requests_success: AtomicU64::new(0),
            requests_failed: AtomicU64::new(0),
            degradation_total: AtomicU64::new(0),
            current_state: AtomicU64::new(1), // Initializing
            active_sessions: AtomicU64::new(0),
            total_latency_us: AtomicU64::new(0),
            latency_count: AtomicU64::new(0),
            error_counts: std::sync::Mutex::new(std::collections::HashMap::new()),
        })
    }

    /// 记录请求
    pub fn record_request(&self, duration: Duration, success: bool, error_code: Option<&str>) {
        self.requests_total.fetch_add(1, Ordering::Relaxed);
        self.total_latency_us
            .fetch_add(duration.as_micros() as u64, Ordering::Relaxed);
        self.latency_count.fetch_add(1, Ordering::Relaxed);

        if success {
            self.requests_success.fetch_add(1, Ordering::Relaxed);
        } else {
            self.requests_failed.fetch_add(1, Ordering::Relaxed);
            if let Some(code) = error_code {
                self.record_error(code);
            }
        }
    }

    /// 记录错误
    pub fn record_error(&self, error_code: &str) {
        let mut errors = self.error_counts.lock().unwrap();
        *errors.entry(error_code.to_string()).or_insert(0) += 1;
    }

    /// 记录降级事件
    pub fn record_degradation(&self) {
        self.degradation_total.fetch_add(1, Ordering::Relaxed);
    }

    /// 更新当前状态
    pub fn update_state(&self, state_code: u8) {
        self.current_state
            .store(state_code as u64, Ordering::Relaxed);
    }

    /// 增加活跃会话
    pub fn inc_sessions(&self) {
        self.active_sessions.fetch_add(1, Ordering::Relaxed);
    }

    /// 减少活跃会话
    pub fn dec_sessions(&self) {
        self.active_sessions.fetch_sub(1, Ordering::Relaxed);
    }

    /// 获取请求总数
    pub fn requests_total(&self) -> u64 {
        self.requests_total.load(Ordering::Relaxed)
    }

    /// 获取成功率
    pub fn success_rate(&self) -> f64 {
        let total = self.requests_total();
        if total == 0 {
            return 1.0;
        }
        let success = self.requests_success.load(Ordering::Relaxed);
        success as f64 / total as f64
    }

    /// 获取失败请求数
    pub fn requests_failed(&self) -> u64 {
        self.requests_failed.load(Ordering::Relaxed)
    }

    /// 获取平均延迟（毫秒）
    pub fn avg_latency_ms(&self) -> f64 {
        let total_us = self.total_latency_us.load(Ordering::Relaxed);
        let count = self.latency_count.load(Ordering::Relaxed);
        if count == 0 {
            return 0.0;
        }
        (total_us as f64 / count as f64) / 1000.0
    }

    /// 获取当前状态码
    pub fn current_state(&self) -> u8 {
        self.current_state.load(Ordering::Relaxed) as u8
    }

    /// 获取活跃会话数
    pub fn active_sessions(&self) -> u64 {
        self.active_sessions.load(Ordering::Relaxed)
    }

    /// 获取降级次数
    pub fn degradation_count(&self) -> u64 {
        self.degradation_total.load(Ordering::Relaxed)
    }

    /// 获取所有指标快照
    pub fn snapshot(&self) -> MetricsSnapshot {
        let errors = self.error_counts.lock().unwrap().clone();
        MetricsSnapshot {
            requests_total: self.requests_total(),
            success_rate: self.success_rate(),
            avg_latency_ms: self.avg_latency_ms(),
            current_state: self.current_state(),
            active_sessions: self.active_sessions(),
            degradation_count: self.degradation_count(),
            error_breakdown: errors,
        }
    }

    /// 导出Prometheus格式
    pub fn export_prometheus(&self) -> String {
        let snapshot = self.snapshot();
        format!(
            "# HELP nta_validator_requests_total Total number of validation requests\n\
             # TYPE nta_validator_requests_total counter\n\
             nta_validator_requests_total {}\n\n\
             # HELP nta_validator_success_rate Success rate (0.0-1.0)\n\
             # TYPE nta_validator_success_rate gauge\n\
             nta_validator_success_rate {:.4}\n\n\
             # HELP nta_validator_avg_latency_ms Average latency in milliseconds\n\
             # TYPE nta_validator_avg_latency_ms gauge\n\
             nta_validator_avg_latency_ms {:.4}\n\n\
             # HELP nta_validator_current_state Current validator state\n\
             # TYPE nta_validator_current_state gauge\n\
             nta_validator_current_state {}\n\n\
             # HELP nta_validator_active_sessions Number of active sessions\n\
             # TYPE nta_validator_active_sessions gauge\n\
             nta_validator_active_sessions {}\n\n\
             # HELP nta_validator_degradation_total Total degradation events\n\
             # TYPE nta_validator_degradation_total counter\n\
             nta_validator_degradation_total {}\n",
            snapshot.requests_total,
            snapshot.success_rate,
            snapshot.avg_latency_ms,
            snapshot.current_state,
            snapshot.active_sessions,
            snapshot.degradation_count,
        )
    }
}

impl Default for ValidatorMetrics {
    fn default() -> Self {
        // 无法直接构造Arc，仅用于占位
        panic!("Use ValidatorMetrics::new() instead")
    }
}

/// 指标快照
#[derive(Debug, Clone)]
pub struct MetricsSnapshot {
    pub requests_total: u64,
    pub success_rate: f64,
    pub avg_latency_ms: f64,
    pub current_state: u8,
    pub active_sessions: u64,
    pub degradation_count: u64,
    pub error_breakdown: std::collections::HashMap<String, u64>,
}

/// SLI/SLO定义
pub struct ServiceLevelObjectives;

impl ServiceLevelObjectives {
    /// 可用性目标：99.9%
    pub const AVAILABILITY_TARGET: f64 = 0.999;

    /// 延迟目标：P99 < 50ms
    pub const LATENCY_P99_TARGET_MS: f64 = 50.0;

    /// 错误率目标：< 0.1%
    pub const ERROR_RATE_TARGET: f64 = 0.001;

    /// 检查可用性是否达标
    pub fn check_availability(success_rate: f64) -> bool {
        success_rate >= Self::AVAILABILITY_TARGET
    }

    /// 检查延迟是否达标
    pub fn check_latency(latency_ms: f64) -> bool {
        latency_ms < Self::LATENCY_P99_TARGET_MS
    }

    /// 检查错误率是否达标
    pub fn check_error_rate(error_rate: f64) -> bool {
        error_rate < Self::ERROR_RATE_TARGET
    }
}

/// 指标收集器
pub struct MetricsCollector {
    metrics: Arc<ValidatorMetrics>,
    start_time: Instant,
}

impl MetricsCollector {
    /// 创建新的收集器
    pub fn new(metrics: Arc<ValidatorMetrics>) -> Self {
        Self {
            metrics,
            start_time: Instant::now(),
        }
    }

    /// 记录请求完成
    pub fn record_request(&self, duration: Duration, success: bool, error_code: Option<&str>) {
        self.metrics.record_request(duration, success, error_code);
    }

    /// 获取运行时间
    pub fn uptime(&self) -> Duration {
        self.start_time.elapsed()
    }

    /// 导出指标
    pub fn export(&self) -> String {
        self.metrics.export_prometheus()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_metrics_recording() {
        let metrics = ValidatorMetrics::new();

        // 记录成功请求
        metrics.record_request(Duration::from_millis(10), true, None);
        metrics.record_request(Duration::from_millis(20), true, None);

        assert_eq!(metrics.requests_total(), 2);
        assert_eq!(metrics.success_rate(), 1.0);

        // 记录失败请求
        metrics.record_request(Duration::from_millis(30), false, None);

        assert_eq!(metrics.requests_total(), 3);
        assert!((metrics.success_rate() - 0.6667).abs() < 0.001);
    }

    #[test]
    fn test_metrics_snapshot() {
        let metrics = ValidatorMetrics::new();

        metrics.record_request(Duration::from_millis(10), true, None);
        metrics.record_request(Duration::from_millis(10), false, Some("E0101"));
        metrics.record_request(Duration::from_millis(10), false, Some("E0101"));
        metrics.record_request(Duration::from_millis(10), false, Some("E0201"));

        let snapshot = metrics.snapshot();

        assert_eq!(snapshot.requests_total, 4);
        assert_eq!(snapshot.error_breakdown.get("E0101"), Some(&2));
        assert_eq!(snapshot.error_breakdown.get("E0201"), Some(&1));
    }

    #[test]
    fn test_slo_checks() {
        assert!(ServiceLevelObjectives::check_availability(0.9995));
        assert!(!ServiceLevelObjectives::check_availability(0.99));

        assert!(ServiceLevelObjectives::check_latency(40.0));
        assert!(!ServiceLevelObjectives::check_latency(60.0));

        assert!(ServiceLevelObjectives::check_error_rate(0.0005));
        assert!(!ServiceLevelObjectives::check_error_rate(0.002));
    }

    #[test]
    fn test_prometheus_export() {
        let metrics = ValidatorMetrics::new();
        metrics.record_request(Duration::from_millis(10), true, None);

        let export = metrics.export_prometheus();

        assert!(export.contains("nta_validator_requests_total"));
        assert!(export.contains("nta_validator_success_rate"));
        assert!(export.contains("nta_validator_avg_latency_ms"));
    }
}
