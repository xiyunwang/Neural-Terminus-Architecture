// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Apache-2.0

//! 后端切换机制
//!
//! 实现Hook后端的自动检测和灰度切换。

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::error::{HookError, HookResult};

/// Hook后端类型
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HookBackend {
    /// Frida（默认）
    Frida,
    /// Inline Hook（平台特定）
    Inline,
    /// IAT Hook（Windows）
    IAT,
    /// __interpose（macOS）
    Interpose,
    /// LD_PRELOAD（Linux/macOS）
    LDPreload,
    /// 系统特定
    PlatformSpecific,
}

impl HookBackend {
    /// 获取后端名称
    pub fn name(&self) -> &'static str {
        match self {
            Self::Frida => "Frida",
            Self::Inline => "Inline",
            Self::IAT => "IAT",
            Self::Interpose => "__interpose",
            Self::LDPreload => "LD_PRELOAD",
            Self::PlatformSpecific => "PlatformSpecific",
        }
    }

    /// 是否支持当前平台
    pub fn is_supported(&self) -> bool {
        match self {
            Self::Frida => true, // Frida支持多平台
            Self::Inline => cfg!(target_os = "windows"),
            Self::IAT => cfg!(target_os = "windows"),
            Self::Interpose => cfg!(target_os = "macos"),
            Self::LDPreload => cfg!(target_family = "unix"),
            Self::PlatformSpecific => true,
        }
    }
}

impl fmt::Display for HookBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.name())
    }
}

/// Hook后端管理器
pub struct BackendManager {
    current: HookBackend,
    metrics: Arc<BackendMetrics>,
    parallel_mode: Mutex<bool>,
    degradation_candidate: Mutex<Option<HookBackend>>,
    switch_history: Mutex<Vec<BackendSwitchRecord>>,
}

/// 后端切换记录
#[derive(Debug, Clone)]
struct BackendSwitchRecord {
    from: HookBackend,
    to: HookBackend,
    timestamp: Instant,
    success: bool,
    reason: String,
}

impl BackendManager {
    /// 创建新的后端管理器
    pub fn new() -> Self {
        Self {
            current: HookBackend::Frida,
            metrics: Arc::new(BackendMetrics::new()),
            parallel_mode: Mutex::new(false),
            degradation_candidate: Mutex::new(None),
            switch_history: Mutex::new(Vec::new()),
        }
    }

    /// 获取当前后端
    pub fn current_backend(&self) -> HookBackend {
        self.current
    }

    /// 检查是否需要切换后端
    pub fn check_switch_triggers(&self) -> Option<HookBackend> {
        let metrics = self.metrics.snapshot();

        // 崩溃频率 ≥3次/24h
        if metrics.crashes_24h >= 3 {
            return self.fallback_backend();
        }

        // 误报率 > 5%
        if metrics.false_positive_rate > 0.05 {
            return Some(HookBackend::PlatformSpecific);
        }

        // Hook延迟P99 > 10ms
        if metrics.hook_latency_p99 > Duration::from_millis(10) {
            return self.fallback_backend();
        }

        // 内存泄漏 > 50MB/h
        if metrics.memory_leak_rate > 50 * 1024 * 1024 {
            return self.fallback_backend();
        }

        None
    }

    /// 获取备选后端
    fn fallback_backend(&self) -> Option<HookBackend> {
        match self.current {
            HookBackend::Frida => Some(HookBackend::LDPreload),
            HookBackend::Inline => Some(HookBackend::IAT),
            HookBackend::IAT => Some(HookBackend::Inline),
            HookBackend::Interpose => Some(HookBackend::LDPreload),
            HookBackend::LDPreload => None, // 无更底层备选
            HookBackend::PlatformSpecific => Some(HookBackend::LDPreload),
        }
    }

    /// 标记降级候选
    fn mark_degradation_candidate(&self, backend: HookBackend) {
        *self.degradation_candidate.lock().unwrap() = Some(backend);
    }

    /// 启用新后端（并行模式）
    fn enable_new_backend(&self, backend: HookBackend) -> HookResult<()> {
        if !backend.is_supported() {
            return Err(HookError::PlatformNotSupported { platform: backend.to_string() });
        }

        *self.parallel_mode.lock().unwrap() = true;
        tracing::info!("Enabled parallel mode with backend: {}", backend);
        Ok(())
    }

    /// 并行运行指定时长
    async fn run_parallel_for(&self, duration: Duration) {
        tokio::time::sleep(duration).await;
    }

    /// 比较新旧后端指标差异
    fn compare_metrics(&self) -> BackendComparison {
        let metrics = self.metrics.snapshot();
        // 简化实现：实际应比较新旧后端的详细指标
        BackendComparison {
            difference: metrics.error_rate,
            new_backend_better: false,
        }
    }

    /// 禁用旧后端
    fn disable_old_backend(&self) {
        *self.parallel_mode.lock().unwrap() = false;
    }

    /// 执行后端切换
    pub async fn switch_backend(&mut self, new_backend: HookBackend) -> HookResult<()> {
        if self.current == new_backend {
            return Ok(());
        }

        tracing::warn!(
            from = %self.current,
            to = %new_backend,
            "Initiating backend switch"
        );

        // 1. 标记降级候选
        self.mark_degradation_candidate(new_backend);

        // 2. 新请求路由到新后端
        self.enable_new_backend(new_backend)?;

        // 3. 并行双路径运行24小时
        self.run_parallel_for(Duration::from_secs(86400)).await;

        // 4. 无差异则完全切换
        let comparison = self.compare_metrics();
        if comparison.difference < 0.01 {
            self.disable_old_backend();

            let old_backend = self.current;
            self.current = new_backend;

            // 记录切换历史
            self.switch_history
                .lock()
                .unwrap()
                .push(BackendSwitchRecord {
                    from: old_backend,
                    to: new_backend,
                    timestamp: Instant::now(),
                    success: true,
                    reason: "Metrics comparison passed".to_string(),
                });

            tracing::info!(
                "Backend switch completed: {} -> {}",
                old_backend,
                new_backend
            );
        } else {
            // 切换失败，回退
            self.disable_old_backend();

            self.switch_history
                .lock()
                .unwrap()
                .push(BackendSwitchRecord {
                    from: self.current,
                    to: new_backend,
                    timestamp: Instant::now(),
                    success: false,
                    reason: format!("Metrics difference too high: {:.2}", comparison.difference),
                });

            return Err(HookError::BackendSwitchFailed {
                from: self.current.to_string(),
                to: new_backend.to_string(),
            });
        }

        Ok(())
    }

    /// 紧急切换到指定后端
    pub async fn emergency_switch(&mut self, backend: HookBackend) -> HookResult<()> {
        tracing::error!("Emergency backend switch to: {}", backend);

        // 立即切换，不进行并行验证
        let old_backend = self.current;
        self.current = backend;

        self.switch_history
            .lock()
            .unwrap()
            .push(BackendSwitchRecord {
                from: old_backend,
                to: backend,
                timestamp: Instant::now(),
                success: true,
                reason: "Emergency switch".to_string(),
            });

        Ok(())
    }

    /// 获取切换历史
    pub fn get_switch_history(&self) -> Vec<(String, String, String, bool)> {
        self.switch_history
            .lock()
            .unwrap()
            .iter()
            .map(|r| {
                (
                    r.from.to_string(),
                    r.to.to_string(),
                    r.reason.clone(),
                    r.success,
                )
            })
            .collect()
    }

    /// 是否在并行模式
    pub fn is_parallel_mode(&self) -> bool {
        *self.parallel_mode.lock().unwrap()
    }
}

impl Default for BackendManager {
    fn default() -> Self {
        Self::new()
    }
}

/// 后端指标
pub struct BackendMetrics {
    total_calls: AtomicU64,
    error_calls: AtomicU64,
    crashes_24h: AtomicU64,
    false_positives: AtomicU64,
    total_validations: AtomicU64,
    latency_histogram: Mutex<Vec<Duration>>,
    memory_usage: AtomicU64,
    memory_samples: Mutex<Vec<(Instant, u64)>>,
}

impl BackendMetrics {
    /// 创建新指标
    pub fn new() -> Self {
        Self {
            total_calls: AtomicU64::new(0),
            error_calls: AtomicU64::new(0),
            crashes_24h: AtomicU64::new(0),
            false_positives: AtomicU64::new(0),
            total_validations: AtomicU64::new(0),
            latency_histogram: Mutex::new(Vec::with_capacity(1000)),
            memory_usage: AtomicU64::new(0),
            memory_samples: Mutex::new(Vec::with_capacity(100)),
        }
    }

    /// 记录调用
    pub fn record_call(&self, latency: Duration, success: bool) {
        self.total_calls.fetch_add(1, Ordering::Relaxed);
        if !success {
            self.error_calls.fetch_add(1, Ordering::Relaxed);
        }

        let mut histogram = self.latency_histogram.lock().unwrap();
        histogram.push(latency);
        if histogram.len() > 1000 {
            histogram.remove(0);
        }
    }

    /// 记录崩溃
    pub fn record_crash(&self) {
        self.crashes_24h.fetch_add(1, Ordering::Relaxed);
    }

    /// 记录误报
    pub fn record_false_positive(&self) {
        self.false_positives.fetch_add(1, Ordering::Relaxed);
        self.total_validations.fetch_add(1, Ordering::Relaxed);
    }

    /// 记录内存使用
    pub fn record_memory(&self, bytes: u64) {
        self.memory_usage.store(bytes, Ordering::Relaxed);

        let mut samples = self.memory_samples.lock().unwrap();
        samples.push((Instant::now(), bytes));

        // 清理24小时前的样本
        let cutoff = Instant::now() - Duration::from_secs(86400);
        samples.retain(|(t, _)| *t > cutoff);
    }

    /// 获取指标快照
    pub fn snapshot(&self) -> MetricsSnapshot {
        let total = self.total_calls.load(Ordering::Relaxed).max(1);
        let errors = self.error_calls.load(Ordering::Relaxed);
        let false_pos = self.false_positives.load(Ordering::Relaxed);
        let validations = self.total_validations.load(Ordering::Relaxed).max(1);

        let histogram = self.latency_histogram.lock().unwrap();
        let p99_latency = if !histogram.is_empty() {
            let mut sorted = histogram.clone();
            sorted.sort();
            let idx = (sorted.len() as f64 * 0.99) as usize;
            sorted.get(idx).copied().unwrap_or_default()
        } else {
            Duration::default()
        };

        let samples = self.memory_samples.lock().unwrap();
        let leak_rate = if samples.len() >= 2 {
            let first = samples.first().unwrap().1;
            let last = samples.last().unwrap().1;
            let time_span = samples
                .last()
                .unwrap()
                .0
                .duration_since(samples.first().unwrap().0);
            if time_span.as_secs() > 0 {
                let bytes_per_second =
                    (last.saturating_sub(first)) as f64 / time_span.as_secs_f64();
                (bytes_per_second * 3600.0) as u64 // 转换为MB/h
            } else {
                0
            }
        } else {
            0
        };

        MetricsSnapshot {
            total_calls: total,
            error_rate: errors as f64 / total as f64,
            crashes_24h: self.crashes_24h.load(Ordering::Relaxed),
            false_positive_rate: false_pos as f64 / validations as f64,
            hook_latency_p99: p99_latency,
            memory_leak_rate: leak_rate,
        }
    }
}

impl Default for BackendMetrics {
    fn default() -> Self {
        Self::new()
    }
}

/// 指标快照
#[derive(Debug, Clone, Copy)]
pub struct MetricsSnapshot {
    /// 总调用次数
    pub total_calls: u64,
    /// 错误率
    pub error_rate: f64,
    /// 24小时内崩溃次数
    pub crashes_24h: u64,
    /// 误报率
    pub false_positive_rate: f64,
    /// P99延迟
    pub hook_latency_p99: Duration,
    /// 内存泄漏率（字节/小时）
    pub memory_leak_rate: u64,
}

/// 后端比较结果
struct BackendComparison {
    /// 指标差异
    difference: f64,
    /// 新后端是否更好
    new_backend_better: bool,
}

use std::fmt;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_backend_manager_creation() {
        let manager = BackendManager::new();
        assert_eq!(manager.current_backend(), HookBackend::Frida);
    }

    #[test]
    fn test_backend_support() {
        assert!(HookBackend::Frida.is_supported());
        assert_eq!(
            HookBackend::Inline.is_supported(),
            cfg!(target_os = "windows")
        );
        assert_eq!(
            HookBackend::Interpose.is_supported(),
            cfg!(target_os = "macos")
        );
    }

    #[test]
    fn test_metrics_recording() {
        let metrics = BackendMetrics::new();

        metrics.record_call(Duration::from_millis(5), true);
        metrics.record_call(Duration::from_millis(10), false);
        metrics.record_crash();

        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.total_calls, 2);
        assert_eq!(snapshot.error_rate, 0.5);
        assert_eq!(snapshot.crashes_24h, 1);
    }

    #[test]
    fn test_emergency_switch() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let mut manager = BackendManager::new();
            manager
                .emergency_switch(HookBackend::LDPreload)
                .await
                .unwrap();
            assert_eq!(manager.current_backend(), HookBackend::LDPreload);
        });
    }
}
