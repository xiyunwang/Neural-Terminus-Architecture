// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! 异常检测模块
//!
//! 提供基于用户行为基线的异常检测功能，支持无监督学习模型。
//!
//! ## 核心功能
//!
//! - **行为基线建模**: 学习用户正常行为模式
//! - **实时异常检测**: 检测偏离基线的行为
//! - **多模型支持**: 统计模型、隔离森林
//! - **自适应更新**: 基线随时间自动更新
//!
//! ## 检测维度
//!
//! - 操作频率异常
//! - 资源访问模式异常
//! - 时间模式异常（工作时间vs非工作时间）
//! - 地理位置异常
//!
//! ## 使用示例
//!
//! ```rust
//! use nta_enterprise::ml_enhanced::{
//!     AnomalyDetector, StatisticalModel, BehaviorFeatures
//! };
//! use std::time::{Duration, Instant};
//!
//! # fn example() {
//! // 创建异常检测器
//! let detector = AnomalyDetector::new(Box::new(StatisticalModel::new()));
//!
//! // 创建行为特征
//! let features = BehaviorFeatures {
//!     user_id: "user123".to_string(),
//!     operation_type: "file_delete".to_string(),
//!     resource: "/home/user/documents".to_string(),
//!     timestamp: Instant::now(),
//!     location: None,
//! };
//!
//! // 检测异常
//! if let Some(alert) = detector.detect("user123", &features) {
//!     println!("异常检测: 分数={}, 类型={:?}",
//!         alert.anomaly_score, alert.anomaly_type);
//! }
//! # }
//! ```

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use chrono::Timelike;
use dashmap::DashMap;

/// 行为异常检测器
///
/// 基于用户行为基线检测异常活动。
pub struct AnomalyDetector {
    /// 用户行为基线
    user_baselines: DashMap<String, UserBehaviorProfile>,
    /// 检测模型
    model: Box<dyn AnomalyModel>,
    /// 检测窗口
    window_size: Duration,
    /// 异常阈值
    anomaly_threshold: f32,
    /// 全局统计
    stats: Arc<DetectionStats>,
}

/// 检测统计
struct DetectionStats {
    /// 总检测次数
    total_checks: AtomicU64,
    /// 异常检测次数
    anomaly_detected: AtomicU64,
}

impl DetectionStats {
    fn new() -> Self {
        Self {
            total_checks: AtomicU64::new(0),
            anomaly_detected: AtomicU64::new(0),
        }
    }

    fn increment_checks(&self) {
        self.total_checks.fetch_add(1, Ordering::Relaxed);
    }

    fn increment_anomalies(&self) {
        self.anomaly_detected.fetch_add(1, Ordering::Relaxed);
    }

    fn get_stats(&self) -> (u64, u64) {
        (
            self.total_checks.load(Ordering::Relaxed),
            self.anomaly_detected.load(Ordering::Relaxed),
        )
    }
}

impl AnomalyDetector {
    /// 创建新的异常检测器
    ///
    /// # 参数
    ///
    /// - `model`: 异常检测模型
    ///
    /// # 示例
    ///
    /// ```rust
    /// use nta_enterprise::ml_enhanced::{AnomalyDetector, StatisticalModel};
    ///
    /// let detector = AnomalyDetector::new(Box::new(StatisticalModel::new()));
    /// ```
    pub fn new(model: Box<dyn AnomalyModel>) -> Self {
        Self {
            user_baselines: DashMap::new(),
            model,
            window_size: Duration::from_secs(3600), // 1小时窗口
            anomaly_threshold: 0.8,
            stats: Arc::new(DetectionStats::new()),
        }
    }

    /// 设置检测窗口大小
    pub fn with_window(mut self, window: Duration) -> Self {
        self.window_size = window;
        self
    }

    /// 设置异常阈值
    pub fn with_threshold(mut self, threshold: f32) -> Self {
        self.anomaly_threshold = threshold.clamp(0.0, 1.0);
        self
    }

    /// 检测异常行为
    ///
    /// # 参数
    ///
    /// - `user_id`: 用户ID
    /// - `features`: 行为特征
    ///
    /// # 返回
    ///
    /// 如果检测到异常返回`Some(AnomalyAlert)`，否则返回`None`
    ///
    /// # 示例
    ///
    /// ```rust
    /// use nta_enterprise::ml_enhanced::{
    ///     AnomalyDetector, StatisticalModel, BehaviorFeatures
    /// };
    /// use std::time::Instant;
    ///
    /// # fn example() {
    /// let detector = AnomalyDetector::new(Box::new(StatisticalModel::new()));
    ///
    /// let features = BehaviorFeatures {
    ///     user_id: "user123".to_string(),
    ///     operation_type: "file_delete".to_string(),
    ///     resource: "/home/user".to_string(),
    ///     timestamp: Instant::now(),
    ///     location: None,
    /// };
    ///
    /// if let Some(alert) = detector.detect("user123", &features) {
    ///     println!("检测到异常: {:?}", alert);
    /// }
    /// # }
    /// ```
    pub fn detect(&self, user_id: &str, features: &BehaviorFeatures) -> Option<AnomalyAlert> {
        self.stats.increment_checks();

        // 1. 获取或创建用户基线
        let baseline = self
            .user_baselines
            .entry(user_id.to_string())
            .or_insert_with(UserBehaviorProfile::new);

        // 2. 计算异常分数
        let anomaly_score = self.model.score(features, &baseline);

        // 3. 判断是否为异常
        if anomaly_score > self.anomaly_threshold {
            self.stats.increment_anomalies();

            // 4. 分类异常类型
            let anomaly_type = self.classify_anomaly(features, &baseline);

            // 5. 记录但不更新基线（异常不应影响基线）
            return Some(AnomalyAlert {
                user_id: user_id.to_string(),
                action_id: format!("action_{}", self.stats.total_checks.load(Ordering::Relaxed)),
                anomaly_score,
                anomaly_type,
                timestamp: Instant::now(),
            });
        }

        // 6. 正常行为，更新基线
        drop(baseline);
        if let Some(mut baseline) = self.user_baselines.get_mut(user_id) {
            baseline.update(features);
        }

        None
    }

    /// 批量检测
    ///
    /// 对多个行为进行批量异常检测。
    pub fn batch_detect(
        &self,
        user_id: &str,
        features_list: &[BehaviorFeatures],
    ) -> Vec<Option<AnomalyAlert>> {
        features_list
            .iter()
            .map(|features| self.detect(user_id, features))
            .collect()
    }

    /// 获取用户基线
    pub fn get_baseline(&self, user_id: &str) -> Option<UserBehaviorProfile> {
        self.user_baselines.get(user_id).map(|b| b.clone())
    }

    /// 重置用户基线
    pub fn reset_baseline(&self, user_id: &str) {
        self.user_baselines.remove(user_id);
    }

    /// 获取所有用户基线统计
    pub fn baseline_stats(&self) -> usize {
        self.user_baselines.len()
    }

    /// 获取检测统计
    pub fn get_stats(&self) -> (u64, u64) {
        self.stats.get_stats()
    }

    /// 分类异常类型
    fn classify_anomaly(
        &self,
        features: &BehaviorFeatures,
        baseline: &UserBehaviorProfile,
    ) -> AnomalyType {
        let mut anomaly_types = Vec::new();

        // 检查操作频率异常
        if baseline
            .operation_frequency
            .get_rate(&features.operation_type)
            < 0.1
        {
            anomaly_types.push(AnomalyType::Frequency);
        }

        // 检查资源访问异常
        if !baseline.resource_patterns.is_frequent(&features.resource) {
            anomaly_types.push(AnomalyType::Resource);
        }

        // 检查时间异常
        if !baseline
            .temporal_patterns
            .is_working_hours(features.timestamp)
        {
            anomaly_types.push(AnomalyType::Temporal);
        }

        // 检查地理位置异常
        if let Some(ref location) = features.location {
            if !baseline.geo_patterns.is_frequent(location) {
                anomaly_types.push(AnomalyType::Geographic);
            }
        }

        // 返回主要异常类型或综合类型
        if anomaly_types.is_empty() {
            AnomalyType::Unknown
        } else if anomaly_types.len() == 1 {
            anomaly_types
                .get(0)
                .cloned()
                .unwrap_or(AnomalyType::Unknown)
        } else {
            AnomalyType::Combined(anomaly_types)
        }
    }
}

/// 行为特征
#[derive(Debug, Clone)]
pub struct BehaviorFeatures {
    /// 用户ID
    pub user_id: String,
    /// 操作类型
    pub operation_type: String,
    /// 访问资源
    pub resource: String,
    /// 时间戳
    pub timestamp: Instant,
    /// 地理位置（可选）
    pub location: Option<String>,
}

/// 用户行为画像
#[derive(Debug, Clone)]
pub struct UserBehaviorProfile {
    /// 操作频率（时间序列）
    pub operation_frequency: TimeSeries<String>,
    /// 访问资源模式
    pub resource_patterns: ResourceAccessPattern,
    /// 时间模式（工作时间vs非工作时间）
    pub temporal_patterns: TemporalPattern,
    /// 地理位置模式
    pub geo_patterns: GeoPattern,
    /// 创建时间
    created_at: Instant,
    /// 最后更新时间
    last_updated: Instant,
}

impl UserBehaviorProfile {
    /// 创建新的行为画像
    pub fn new() -> Self {
        let now = Instant::now();
        Self {
            operation_frequency: TimeSeries::new(Duration::from_secs(86400)), // 24小时窗口
            resource_patterns: ResourceAccessPattern::default(),
            temporal_patterns: TemporalPattern::default(),
            geo_patterns: GeoPattern::default(),
            created_at: now,
            last_updated: now,
        }
    }

    /// 更新画像
    pub fn update(&mut self, features: &BehaviorFeatures) {
        self.operation_frequency
            .add(features.timestamp, features.operation_type.clone());
        self.resource_patterns.update(&features.resource);
        self.temporal_patterns.update(features.timestamp);

        if let Some(ref location) = features.location {
            self.geo_patterns.update(location);
        }

        self.last_updated = Instant::now();
    }

    /// 转换为特征向量（用于机器学习模型）
    pub fn to_vector(&self) -> Vec<f32> {
        let mut vector = Vec::new();

        // 添加操作频率特征
        vector.extend(self.operation_frequency.to_vector());

        // 添加资源模式特征
        vector.extend(self.resource_patterns.to_vector());

        // 添加时间模式特征
        vector.extend(self.temporal_patterns.to_vector());

        vector
    }
}

impl Default for UserBehaviorProfile {
    fn default() -> Self {
        Self::new()
    }
}

/// 时间序列
#[derive(Debug, Clone)]
pub struct TimeSeries<T: Clone + std::hash::Hash + Eq> {
    /// 数据点（时间戳，值）
    data: Vec<(Instant, T)>,
    /// 窗口大小
    window: Duration,
    /// 计数器
    counts: HashMap<T, u64>,
}

impl<T: Clone + std::hash::Hash + Eq> TimeSeries<T> {
    /// 创建新的时间序列
    pub fn new(window: Duration) -> Self {
        Self {
            data: Vec::new(),
            window,
            counts: HashMap::new(),
        }
    }

    /// 添加数据点
    pub fn add(&mut self, timestamp: Instant, value: T) {
        // 清理过期数据
        self.cleanup(timestamp);

        // 添加新数据
        self.data.push((timestamp, value.clone()));
        *self.counts.entry(value).or_insert(0) += 1;
    }

    /// 获取特定值的发生频率
    pub fn get_rate(&self, value: &T) -> f32 {
        let count = self.counts.get(value).copied().unwrap_or(0);
        let total: u64 = self.counts.values().sum();

        if total == 0 {
            0.0
        } else {
            count as f32 / total as f32
        }
    }

    /// 转换为特征向量
    pub fn to_vector(&self) -> Vec<f32> {
        // 简化：返回归一化计数
        let total: u64 = self.counts.values().sum();
        if total == 0 {
            vec![0.0]
        } else {
            vec![(self.counts.len() as f32 / total as f32).min(1.0)]
        }
    }

    /// 清理过期数据
    fn cleanup(&mut self, now: Instant) {
        // 安全计算截止时间，避免溢出
        if let Some(cutoff) = now.checked_sub(self.window) {
            self.data.retain(|(ts, _)| *ts > cutoff);
        }
        // 如果减法溢出，不清除任何数据（认为所有数据都有效）

        // 重新计算计数
        self.counts.clear();
        for (_, value) in &self.data {
            *self.counts.entry(value.clone()).or_insert(0) += 1;
        }
    }
}

impl<T: Clone + std::hash::Hash + Eq> Default for TimeSeries<T> {
    fn default() -> Self {
        Self::new(Duration::from_secs(3600))
    }
}

/// 资源访问模式
#[derive(Debug, Clone, Default)]
pub struct ResourceAccessPattern {
    /// 资源访问计数
    resource_counts: HashMap<String, u64>,
    /// 总访问次数
    total_accesses: u64,
}

impl ResourceAccessPattern {
    /// 更新模式
    pub fn update(&mut self, resource: &str) {
        *self
            .resource_counts
            .entry(resource.to_string())
            .or_insert(0) += 1;
        self.total_accesses += 1;
    }

    /// 检查资源是否为频繁访问
    pub fn is_frequent(&self, resource: &str) -> bool {
        let count = self.resource_counts.get(resource).copied().unwrap_or(0);
        if self.total_accesses == 0 {
            return false;
        }
        let frequency = count as f32 / self.total_accesses as f32;
        frequency > 0.05 // 5%阈值
    }

    /// 转换为特征向量
    pub fn to_vector(&self) -> Vec<f32> {
        vec![
            (self.resource_counts.len() as f32 / 100.0).min(1.0),
            (self.total_accesses as f32 / 1000.0).min(1.0),
        ]
    }
}

/// 时间模式
#[derive(Debug, Clone, Default)]
pub struct TemporalPattern {
    /// 工作时间访问计数（9:00-18:00）
    working_hours_count: u64,
    /// 非工作时间访问计数
    non_working_hours_count: u64,
}

impl TemporalPattern {
    /// 更新时间模式
    pub fn update(&mut self, timestamp: Instant) {
        // 简化：基于系统时间判断
        let now = SystemTime::now();
        let datetime: chrono::DateTime<chrono::Local> = now.into();
        let hour = datetime.hour();

        if (9..18).contains(&hour) {
            self.working_hours_count += 1;
        } else {
            self.non_working_hours_count += 1;
        }
    }

    /// 检查是否为工作时间
    pub fn is_working_hours(&self, _timestamp: Instant) -> bool {
        let now = SystemTime::now();
        let datetime: chrono::DateTime<chrono::Local> = now.into();
        let hour = datetime.hour();
        (9..18).contains(&hour)
    }

    /// 获取工作时间比例
    pub fn working_hours_ratio(&self) -> f32 {
        let total = self.working_hours_count + self.non_working_hours_count;
        if total == 0 {
            0.5 // 默认值
        } else {
            self.working_hours_count as f32 / total as f32
        }
    }

    /// 转换为特征向量
    pub fn to_vector(&self) -> Vec<f32> {
        vec![self.working_hours_ratio()]
    }
}

/// 地理位置模式
#[derive(Debug, Clone, Default)]
pub struct GeoPattern {
    /// 位置访问计数
    location_counts: HashMap<String, u64>,
    /// 总访问次数
    total_visits: u64,
}

impl GeoPattern {
    /// 更新地理位置模式
    pub fn update(&mut self, location: &str) {
        *self
            .location_counts
            .entry(location.to_string())
            .or_insert(0) += 1;
        self.total_visits += 1;
    }

    /// 检查位置是否为频繁访问
    pub fn is_frequent(&self, location: &str) -> bool {
        let count = self.location_counts.get(location).copied().unwrap_or(0);
        if self.total_visits == 0 {
            return false;
        }
        let frequency = count as f32 / self.total_visits as f32;
        frequency > 0.1 // 10%阈值
    }

    /// 转换为特征向量
    pub fn to_vector(&self) -> Vec<f32> {
        vec![
            (self.location_counts.len() as f32 / 10.0).min(1.0),
            (self.total_visits as f32 / 100.0).min(1.0),
        ]
    }
}

/// 异常类型
#[derive(Debug, Clone)]
pub enum AnomalyType {
    /// 频率异常
    Frequency,
    /// 资源访问异常
    Resource,
    /// 时间模式异常
    Temporal,
    /// 地理位置异常
    Geographic,
    /// 综合异常
    Combined(Vec<AnomalyType>),
    /// 未知类型
    Unknown,
}

/// 异常告警
#[derive(Debug, Clone)]
pub struct AnomalyAlert {
    /// 用户ID
    pub user_id: String,
    /// 动作ID
    pub action_id: String,
    /// 异常分数（0.0-1.0）
    pub anomaly_score: f32,
    /// 异常类型
    pub anomaly_type: AnomalyType,
    /// 检测时间戳
    pub timestamp: Instant,
}

/// 异常检测模型trait
///
/// 定义异常检测算法的通用接口。
pub trait AnomalyModel: Send + Sync {
    /// 计算异常分数（0.0-1.0）
    ///
    /// # 参数
    ///
    /// - `features`: 行为特征
    /// - `baseline`: 用户行为基线
    ///
    /// # 返回
    ///
    /// 异常分数，越接近1表示越异常
    fn score(&self, features: &BehaviorFeatures, baseline: &UserBehaviorProfile) -> f32;
}

/// 基于统计的模型（无监督）
///
/// 使用简单的统计方法检测异常。
pub struct StatisticalModel;

impl StatisticalModel {
    /// 创建新的统计模型
    pub fn new() -> Self {
        Self
    }

    /// 检查频率异常
    fn check_frequency_anomaly(&self, operation_type: &str, frequency: &TimeSeries<String>) -> f32 {
        let rate = frequency.get_rate(&operation_type.to_string());
        // 频率越低越异常（新操作类型）
        if rate == 0.0 {
            0.9 // 从未见过的操作
        } else if rate < 0.1 {
            0.7 // 很少见的操作
        } else if rate < 0.3 {
            0.4 // 较少见的操作
        } else {
            0.1 // 常见操作
        }
    }

    /// 检查资源访问异常
    fn check_resource_anomaly(&self, resource: &str, patterns: &ResourceAccessPattern) -> f32 {
        if patterns.is_frequent(resource) {
            0.1 // 频繁访问的资源，正常
        } else if patterns.total_accesses > 0 {
            0.8 // 不常访问的资源，可能异常
        } else {
            0.5 // 没有历史数据，中性
        }
    }

    /// 检查时间异常
    fn check_temporal_anomaly(&self, _timestamp: Instant, patterns: &TemporalPattern) -> f32 {
        let ratio = patterns.working_hours_ratio();
        if ratio > 0.8 {
            // 主要在白天工作
            0.2 // 当前时间正常
        } else if ratio < 0.3 {
            // 主要在夜间工作
            0.8 // 当前时间可能异常
        } else {
            0.5 // 混合模式，中性
        }
    }
}

impl Default for StatisticalModel {
    fn default() -> Self {
        Self::new()
    }
}

impl AnomalyModel for StatisticalModel {
    fn score(&self, features: &BehaviorFeatures, baseline: &UserBehaviorProfile) -> f32 {
        let mut scores = Vec::new();

        // 1. 操作频率异常
        let freq_score =
            self.check_frequency_anomaly(&features.operation_type, &baseline.operation_frequency);
        scores.push(freq_score);

        // 2. 资源访问异常
        let resource_score =
            self.check_resource_anomaly(&features.resource, &baseline.resource_patterns);
        scores.push(resource_score);

        // 3. 时间异常
        let time_score =
            self.check_temporal_anomaly(features.timestamp, &baseline.temporal_patterns);
        scores.push(time_score);

        // 4. 综合分数（取加权平均）
        let weights = [0.4, 0.4, 0.2]; // 频率、资源、时间的权重
        let weighted_sum: f32 = scores.iter().zip(weights.iter()).map(|(s, w)| s * w).sum();
        let total_weight: f32 = weights.iter().sum();

        (weighted_sum / total_weight).clamp(0.0, 1.0)
    }
}

/// 基于隔离森林的模型
///
/// 使用隔离森林算法检测异常（简化实现）。
pub struct IsolationForestModel {
    /// 树的数量
    n_trees: usize,
    /// 子采样大小
    subsample_size: usize,
    /// 存储的样本
    samples: Vec<Vec<f32>>,
}

impl IsolationForestModel {
    /// 创建新的隔离森林模型
    ///
    /// # 参数
    ///
    /// - `n_trees`: 树的数量，默认100
    pub fn new(n_trees: usize) -> Self {
        Self {
            n_trees,
            subsample_size: 256,
            samples: Vec::new(),
        }
    }

    /// 训练模型（添加正常样本）
    pub fn fit(&mut self, profile: &UserBehaviorProfile) {
        let sample = profile.to_vector();
        if self.samples.len() < self.subsample_size * self.n_trees {
            self.samples.push(sample);
        }
    }

    /// 计算路径长度
    fn path_length(&self, sample: &[f32]) -> f32 {
        // 简化：使用到最近样本的平均距离
        if self.samples.is_empty() {
            return 0.0;
        }

        let total_distance: f32 = self
            .samples
            .iter()
            .map(|s| euclidean_distance(sample, s))
            .sum();

        total_distance / self.samples.len() as f32
    }
}

impl Default for IsolationForestModel {
    fn default() -> Self {
        Self::new(100)
    }
}

impl AnomalyModel for IsolationForestModel {
    fn score(&self, features: &BehaviorFeatures, baseline: &UserBehaviorProfile) -> f32 {
        // 转换为特征向量
        let feature_vector = features_to_vector(features, baseline);

        // 计算路径长度
        let path_length = self.path_length(&feature_vector);

        // 转换为异常分数（路径越短越异常）
        let max_path = (self.subsample_size as f32).log2();
        let normalized = (path_length / max_path).clamp(0.0, 1.0);

        // 反转：路径短 = 异常高
        1.0 - normalized
    }
}

/// 计算欧几里得距离
fn euclidean_distance(a: &[f32], b: &[f32]) -> f32 {
    a.iter()
        .zip(b.iter())
        .map(|(x, y)| (x - y).powi(2))
        .sum::<f32>()
        .sqrt()
}

/// 将行为特征转换为向量
fn features_to_vector(features: &BehaviorFeatures, baseline: &UserBehaviorProfile) -> Vec<f32> {
    let mut vector = baseline.to_vector();

    // 添加当前特征
    let freq = baseline
        .operation_frequency
        .get_rate(&features.operation_type);
    vector.push(freq);

    let is_frequent = if baseline.resource_patterns.is_frequent(&features.resource) {
        1.0
    } else {
        0.0
    };
    vector.push(is_frequent);

    vector
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_anomaly_detector_new() {
        let detector = AnomalyDetector::new(Box::new(StatisticalModel::new()));
        assert_eq!(detector.baseline_stats(), 0);
    }

    #[test]
    fn test_anomaly_detector_configuration() {
        let detector = AnomalyDetector::new(Box::new(StatisticalModel::new()))
            .with_window(Duration::from_secs(7200))
            .with_threshold(0.75);

        let (total, anomalies) = detector.get_stats();
        assert_eq!(total, 0);
        assert_eq!(anomalies, 0);
    }

    #[test]
    fn test_user_behavior_profile() {
        let mut profile = UserBehaviorProfile::new();

        let features = BehaviorFeatures {
            user_id: "user1".to_string(),
            operation_type: "read".to_string(),
            resource: "/home/user/file.txt".to_string(),
            timestamp: Instant::now(),
            location: None,
        };

        profile.update(&features);

        assert_eq!(
            profile.operation_frequency.get_rate(&"read".to_string()),
            1.0
        );
    }

    #[test]
    fn test_time_series() {
        let mut ts: TimeSeries<String> = TimeSeries::new(Duration::from_secs(3600));
        let now = Instant::now();

        ts.add(now, "op1".to_string());
        ts.add(now, "op1".to_string());
        ts.add(now, "op2".to_string());

        assert_eq!(ts.get_rate(&"op1".to_string()), 0.6666667);
        assert_eq!(ts.get_rate(&"op2".to_string()), 0.33333334);
    }

    #[test]
    fn test_resource_pattern() {
        let mut pattern = ResourceAccessPattern::default();

        // 添加足够的数据使统计有意义
        for _ in 0..20 {
            pattern.update("/home/user/file1.txt");
        }
        for _ in 0..5 {
            pattern.update("/home/user/file2.txt");
        }
        // file3.txt只访问1次，在26次总访问中占比3.8%，低于5%阈值
        pattern.update("/home/user/file3.txt");

        assert!(pattern.is_frequent("/home/user/file1.txt")); // 76.9%
        assert!(pattern.is_frequent("/home/user/file2.txt")); // 19.2%
        assert!(!pattern.is_frequent("/home/user/file3.txt")); // 3.8%
    }

    #[test]
    fn test_temporal_pattern() {
        let mut pattern = TemporalPattern::default();
        pattern.update(Instant::now());

        // 不能精确测试，因为取决于当前时间
        assert!(pattern.working_hours_ratio() >= 0.0 && pattern.working_hours_ratio() <= 1.0);
    }

    #[test]
    fn test_geo_pattern() {
        let mut pattern = GeoPattern::default();

        // 添加足够的数据使统计有意义
        for _ in 0..10 {
            pattern.update("Beijing");
        }
        for _ in 0..2 {
            pattern.update("Shanghai");
        }
        // Guangzhou只访问1次，在13次总访问中占比7.7%，低于10%阈值
        pattern.update("Guangzhou");

        assert!(pattern.is_frequent("Beijing")); // 76.9%
        assert!(pattern.is_frequent("Shanghai")); // 15.4%
        assert!(!pattern.is_frequent("Guangzhou")); // 7.7%
    }

    #[test]
    fn test_statistical_model() {
        let model = StatisticalModel::new();
        let mut baseline = UserBehaviorProfile::new();

        // 添加一些正常行为数据
        for _ in 0..10 {
            let features = BehaviorFeatures {
                user_id: "user1".to_string(),
                operation_type: "read".to_string(),
                resource: "/home/user/file.txt".to_string(),
                timestamp: Instant::now(),
                location: None,
            };
            baseline.update(&features);
        }

        // 测试正常行为（应该低异常分数）
        let normal_features = BehaviorFeatures {
            user_id: "user1".to_string(),
            operation_type: "read".to_string(),
            resource: "/home/user/file.txt".to_string(),
            timestamp: Instant::now(),
            location: None,
        };
        let normal_score = model.score(&normal_features, &baseline);
        assert!(normal_score < 0.5);

        // 测试异常行为（应该高异常分数）
        let abnormal_features = BehaviorFeatures {
            user_id: "user1".to_string(),
            operation_type: "delete".to_string(),
            resource: "/etc/passwd".to_string(),
            timestamp: Instant::now(),
            location: Some("Unknown".to_string()),
        };
        let abnormal_score = model.score(&abnormal_features, &baseline);
        assert!(abnormal_score > normal_score);
    }

    #[test]
    fn test_isolation_forest_model() {
        let model = IsolationForestModel::new(10);
        let baseline = UserBehaviorProfile::new();

        let features = BehaviorFeatures {
            user_id: "user1".to_string(),
            operation_type: "read".to_string(),
            resource: "/home/user/file.txt".to_string(),
            timestamp: Instant::now(),
            location: None,
        };

        let score = model.score(&features, &baseline);
        assert!(score >= 0.0 && score <= 1.0);
    }

    #[test]
    fn test_detector_detect() {
        let detector = AnomalyDetector::new(Box::new(StatisticalModel::new())).with_threshold(0.5);

        // 首次检测（没有基线，可能检测为异常）
        let features = BehaviorFeatures {
            user_id: "user1".to_string(),
            operation_type: "read".to_string(),
            resource: "/home/user/file.txt".to_string(),
            timestamp: Instant::now(),
            location: None,
        };

        let result = detector.detect("user1", &features);
        // 首次检测可能返回异常（没有基线）

        // 再次检测相同行为（应该有基线）
        let result2 = detector.detect("user1", &features);
        // 这次应该正常
    }

    #[test]
    fn test_batch_detect() {
        let detector = AnomalyDetector::new(Box::new(StatisticalModel::new()));

        let features_list: Vec<_> = (0..5)
            .map(|i| BehaviorFeatures {
                user_id: "user1".to_string(),
                operation_type: format!("op{}", i),
                resource: "/home/user/file.txt".to_string(),
                timestamp: Instant::now(),
                location: None,
            })
            .collect();

        let results = detector.batch_detect("user1", &features_list);
        assert_eq!(results.len(), 5);
    }

    #[test]
    fn test_baseline_management() {
        let detector = AnomalyDetector::new(Box::new(StatisticalModel::new()));

        // 初始没有基线
        assert_eq!(detector.baseline_stats(), 0);

        // 添加基线
        let features = BehaviorFeatures {
            user_id: "user1".to_string(),
            operation_type: "read".to_string(),
            resource: "/home/user/file.txt".to_string(),
            timestamp: Instant::now(),
            location: None,
        };

        detector.detect("user1", &features);
        assert_eq!(detector.baseline_stats(), 1);

        // 重置基线
        detector.reset_baseline("user1");
        assert_eq!(detector.baseline_stats(), 0);
    }

    #[test]
    fn test_anomaly_type() {
        let single = AnomalyType::Frequency;
        let combined = AnomalyType::Combined(vec![AnomalyType::Frequency, AnomalyType::Temporal]);

        // 确保可以匹配
        match single {
            AnomalyType::Frequency => {}
            _ => panic!("期望Frequency类型"),
        }

        match combined {
            AnomalyType::Combined(types) => assert_eq!(types.len(), 2),
            _ => panic!("期望Combined类型"),
        }
    }
}
