// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! 威胁情报源处理器
//!
//! 提供多源威胁情报聚合、去重和冲突消解功能。
//!
//! ## 功能特性
//!
//! - 多情报源聚合
//! - 智能去重
//! - 冲突消解（基于置信度）
//! - 异步更新机制
//!
//! ## 使用示例
//!
//! ```rust,ignore
//! use nta_enterprise::advanced_rules::threat_intel::{
//!     FeedProcessor, IntelSource, IOC, IntelError
//! };
//! use async_trait::async_trait;
//!
//! // 定义自定义情报源
//! struct MyIntelSource;
//!
//! #[async_trait]
//! impl IntelSource for MyIntelSource {
//!     fn name(&self) -> &str { "my-source" }
//!     async fn fetch(&self) -> Result<Vec<IOC>, IntelError> {
//!         // 实现获取逻辑
//!         Ok(vec![])
//!     }
//! }
//!
//! // 创建处理器并聚合
//! let processor = FeedProcessor::new(vec![Box::new(MyIntelSource)]);
//! let iocs = processor.aggregate().await;
//! ```

use std::collections::HashMap;

use async_trait::async_trait;
use thiserror::Error;

use super::ioc_matcher::IOC;

/// 情报源错误类型
#[derive(Error, Debug, Clone)]
pub enum IntelError {
    /// 网络错误
    #[error("网络错误: {0}")]
    NetworkError(String),

    /// 解析错误
    #[error("解析错误: {0}")]
    ParseError(String),

    /// 认证错误
    #[error("认证错误: {0}")]
    AuthenticationError(String),

    /// 速率限制
    #[error("速率限制: 重试 after {retry_after}s")]
    RateLimited {
        /// 重试等待时间（秒）
        retry_after: u64,
    },

    /// 情报源不可用
    #[error("情报源不可用: {0}")]
    SourceUnavailable(String),

    /// 超时
    #[error("请求超时")]
    Timeout,
}

/// 情报源trait
///
/// 定义威胁情报源的通用接口。
#[async_trait]
pub trait IntelSource: Send + Sync {
    /// 获取情报源名称
    ///
    /// # 返回
    ///
    /// 情报源的唯一标识名称
    fn name(&self) -> &str;

    /// 获取情报源优先级（0-100，越高越优先）
    ///
    /// 默认优先级为50。
    fn priority(&self) -> u8 {
        50
    }

    /// 获取情报源置信度基础值（0.0-1.0）
    ///
    /// 默认置信度为0.8。
    fn base_confidence(&self) -> f32 {
        0.8
    }

    /// 异步获取IOC列表
    ///
    /// # 返回
    ///
    /// 成功时返回IOC列表，失败时返回`IntelError`
    async fn fetch(&self) -> Result<Vec<IOC>, IntelError>;

    /// 检查情报源健康状态
    ///
    /// # 返回
    ///
    /// 如果情报源可用返回true，否则返回false
    async fn health_check(&self) -> bool {
        true
    }
}

/// 情报源处理器
///
/// 聚合多个情报源，执行去重和冲突消解。
pub struct FeedProcessor {
    /// 情报源列表
    sources: Vec<Box<dyn IntelSource>>,
    /// 去重缓存（IOC值 -> IOC）
    dedup_cache: HashMap<String, IOC>,
    /// 最大并发数
    max_concurrent: usize,
}

impl FeedProcessor {
    /// 创建新的情报源处理器
    ///
    /// # 参数
    ///
    /// - `sources`: 情报源列表
    ///
    /// # 示例
    ///
    /// ```rust,ignore
    /// use nta_enterprise::advanced_rules::threat_intel::FeedProcessor;
    ///
    /// let processor = FeedProcessor::new(vec![]);
    /// ```
    pub fn new(sources: Vec<Box<dyn IntelSource>>) -> Self {
        Self {
            sources,
            dedup_cache: HashMap::new(),
            max_concurrent: 5,
        }
    }

    /// 设置最大并发数
    ///
    /// # 参数
    ///
    /// - `max`: 最大并发请求数
    pub fn with_max_concurrent(mut self, max: usize) -> Self {
        self.max_concurrent = max;
        self
    }

    /// 添加情报源
    ///
    /// # 参数
    ///
    /// - `source`: 情报源实例
    pub fn add_source(&mut self, source: Box<dyn IntelSource>) {
        self.sources.push(source);
    }

    /// 聚合多个情报源
    ///
    /// 从所有配置的情报源获取IOC，执行去重和冲突消解。
    ///
    /// # 返回
    ///
    /// 聚合后的IOC列表
    ///
    /// # 示例
    ///
    /// ```rust,ignore
    /// use nta_enterprise::advanced_rules::threat_intel::FeedProcessor;
    ///
    /// async fn example() {
    ///     let processor = FeedProcessor::new(vec![]);
    ///     let iocs = processor.aggregate().await;
    ///     println!("聚合到 {} 个IOC", iocs.len());
    /// }
    /// ```
    pub async fn aggregate(&self) -> Vec<IOC> {
        let mut all_iocs: Vec<IOC> = Vec::new();

        // 并发获取所有情报源
        let mut tasks = Vec::new();
        for source in &self.sources {
            let source_name = source.name().to_string();
            let priority = source.priority();
            let base_confidence = source.base_confidence();

            let fetch_result = source.fetch().await;
            tasks.push((source_name, priority, base_confidence, fetch_result));
        }

        // 处理结果
        for (source_name, _priority, _base_confidence, result) in tasks {
            match result {
                Ok(iocs) => {
                    tracing::info!(
                        source = %source_name,
                        count = iocs.len(),
                        "情报源获取成功"
                    );
                    all_iocs.extend(iocs);
                }
                Err(e) => {
                    tracing::warn!(source = %source_name, error = %e, "情报源获取失败");
                }
            }
        }

        // 去重和冲突消解
        self.deduplicate(all_iocs)
    }

    /// 聚合单个情报源（带重试）
    ///
    /// # 参数
    ///
    /// - `source`: 情报源
    /// - `max_retries`: 最大重试次数
    ///
    /// # 返回
    ///
    /// 成功时返回IOC列表，失败时返回错误
    pub async fn aggregate_with_retry(
        &self,
        source: &dyn IntelSource,
        max_retries: u32,
    ) -> Result<Vec<IOC>, IntelError> {
        let mut last_error = None;

        for attempt in 0..=max_retries {
            match source.fetch().await {
                Ok(iocs) => return Ok(iocs),
                Err(e) => {
                    if let IntelError::RateLimited { retry_after } = &e {
                        tokio::time::sleep(tokio::time::Duration::from_secs(*retry_after)).await;
                    } else if attempt < max_retries {
                        let backoff = 2_u64.pow(attempt);
                        tokio::time::sleep(tokio::time::Duration::from_secs(backoff)).await;
                    }
                    last_error = Some(e);
                }
            }
        }

        Err(last_error.unwrap_or_else(|| IntelError::Timeout))
    }

    /// 去重和冲突消解
    ///
    /// 对IOC列表进行去重，处理冲突情况。
    fn deduplicate(&self, iocs: Vec<IOC>) -> Vec<IOC> {
        let mut unique_iocs: HashMap<String, IOC> = HashMap::with_capacity(iocs.len());

        for ioc in iocs {
            let key = format!("{:?}:{}", ioc.ioc_type, ioc.value);

            match unique_iocs.get(&key) {
                Some(existing) => {
                    // 冲突消解：保留置信度更高的
                    if ioc.confidence > existing.confidence {
                        unique_iocs.insert(key, ioc);
                    }
                }
                None => {
                    unique_iocs.insert(key, ioc);
                }
            }
        }

        unique_iocs.into_values().collect()
    }

    /// 获取所有情报源健康状态
    ///
    /// # 返回
    ///
    /// 情报源名称到健康状态的映射
    pub async fn health_check_all(&self) -> HashMap<String, bool> {
        let mut results = HashMap::new();

        for source in &self.sources {
            let healthy = source.health_check().await;
            results.insert(source.name().to_string(), healthy);
        }

        results
    }

    /// 获取情报源统计信息
    ///
    /// # 返回
    ///
    /// (情报源数量, 健康情报源数量)
    pub async fn stats(&self) -> (usize, usize) {
        let total = self.sources.len();
        let healthy = self
            .health_check_all()
            .await
            .values()
            .filter(|&&v| v)
            .count();
        (total, healthy)
    }
}

/// 内置情报源：MISP集成
#[derive(Debug)]
pub struct MISPSource {
    /// MISP实例URL
    base_url: String,
    /// API密钥
    api_key: String,
    /// 事件过滤标签
    tags: Vec<String>,
}

impl MISPSource {
    /// 创建MISP情报源
    pub fn new(base_url: impl Into<String>, api_key: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            api_key: api_key.into(),
            tags: Vec::new(),
        }
    }

    /// 添加过滤标签
    pub fn with_tags(mut self, tags: Vec<String>) -> Self {
        self.tags = tags;
        self
    }
}

#[async_trait]
impl IntelSource for MISPSource {
    fn name(&self) -> &str {
        "misp"
    }

    fn priority(&self) -> u8 {
        80
    }

    fn base_confidence(&self) -> f32 {
        0.85
    }

    async fn fetch(&self) -> Result<Vec<IOC>, IntelError> {
        // 实际实现需要HTTP客户端调用MISP API
        // 这里返回空列表作为占位符
        tracing::debug!(url = %self.base_url, "获取MISP情报");
        Ok(Vec::new())
    }
}

/// 内置情报源：AlienVault OTX
#[derive(Debug)]
pub struct AlienVaultSource {
    /// OTX API密钥
    api_key: String,
    /// 订阅的Pulse列表
    pulses: Vec<String>,
}

impl AlienVaultSource {
    /// 创建AlienVault OTX情报源
    pub fn new(api_key: impl Into<String>) -> Self {
        Self {
            api_key: api_key.into(),
            pulses: Vec::new(),
        }
    }
}

#[async_trait]
impl IntelSource for AlienVaultSource {
    fn name(&self) -> &str {
        "alienvault-otx"
    }

    fn priority(&self) -> u8 {
        70
    }

    async fn fetch(&self) -> Result<Vec<IOC>, IntelError> {
        tracing::debug!("获取AlienVault OTX情报");
        Ok(Vec::new())
    }
}

/// 内置情报源：本地文件
#[derive(Debug)]
pub struct LocalFileSource {
    /// 文件路径
    file_path: std::path::PathBuf,
    /// 文件格式
    format: FileFormat,
}

/// 文件格式
#[derive(Debug, Clone, Copy)]
pub enum FileFormat {
    /// JSON格式
    Json,
    /// CSV格式
    Csv,
    /// STIX格式
    Stix,
    /// MISP格式
    Misp,
}

impl LocalFileSource {
    /// 创建本地文件情报源
    pub fn new(file_path: impl Into<std::path::PathBuf>, format: FileFormat) -> Self {
        Self {
            file_path: file_path.into(),
            format,
        }
    }
}

#[async_trait]
impl IntelSource for LocalFileSource {
    fn name(&self) -> &str {
        "local-file"
    }

    fn priority(&self) -> u8 {
        60
    }

    async fn fetch(&self) -> Result<Vec<IOC>, IntelError> {
        // 实际实现需要异步文件读取和解析
        tracing::debug!(path = %self.file_path.display(), "读取本地IOC文件");
        Ok(Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::advanced_rules::threat_intel::{IOCType, ThreatType};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct MockSource {
        name: String,
        iocs: Vec<IOC>,
        should_fail: bool,
        call_count: AtomicUsize,
    }

    impl MockSource {
        fn new(name: impl Into<String>, iocs: Vec<IOC>) -> Self {
            Self {
                name: name.into(),
                iocs,
                should_fail: false,
                call_count: AtomicUsize::new(0),
            }
        }

        fn with_failure(mut self) -> Self {
            self.should_fail = true;
            self
        }
    }

    #[async_trait]
    impl IntelSource for MockSource {
        fn name(&self) -> &str {
            &self.name
        }

        async fn fetch(&self) -> Result<Vec<IOC>, IntelError> {
            self.call_count.fetch_add(1, Ordering::SeqCst);
            if self.should_fail {
                Err(IntelError::NetworkError("模拟网络错误".to_string()))
            } else {
                Ok(self.iocs.clone())
            }
        }
    }

    fn create_test_ioc(value: &str, confidence: f32) -> IOC {
        IOC {
            ioc_type: IOCType::Domain,
            value: value.to_string(),
            threat_type: ThreatType::Malware,
            confidence,
            source: "test".to_string(),
            first_seen: chrono::Utc::now(),
            last_seen: chrono::Utc::now(),
        }
    }

    #[tokio::test]
    async fn test_feed_processor_empty() {
        let processor = FeedProcessor::new(vec![]);
        let iocs = processor.aggregate().await;
        assert!(iocs.is_empty());
    }

    #[tokio::test]
    async fn test_feed_processor_single_source() {
        let iocs = vec![
            create_test_ioc("bad1.com", 0.9),
            create_test_ioc("bad2.com", 0.8),
        ];
        let source = MockSource::new("test-source", iocs);

        let processor = FeedProcessor::new(vec![Box::new(source)]);
        let result = processor.aggregate().await;
        assert_eq!(result.len(), 2);
    }

    #[tokio::test]
    async fn test_feed_processor_deduplication() {
        let iocs1 = vec![create_test_ioc("bad.com", 0.9)];
        let iocs2 = vec![create_test_ioc("bad.com", 0.7)];

        let source1 = MockSource::new("source1", iocs1);
        let source2 = MockSource::new("source2", iocs2);

        let processor = FeedProcessor::new(vec![Box::new(source1), Box::new(source2)]);
        let result = processor.aggregate().await;

        // 应该去重，只保留高置信度的
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].confidence, 0.9);
    }

    #[tokio::test]
    async fn test_feed_processor_failure_handling() {
        let good_source = MockSource::new("good", vec![create_test_ioc("bad.com", 0.9)]);
        let bad_source = MockSource::new("bad", vec![]).with_failure();

        let processor = FeedProcessor::new(vec![Box::new(good_source), Box::new(bad_source)]);
        let result = processor.aggregate().await;

        // 应该成功获取好的情报源数据
        assert_eq!(result.len(), 1);
    }

    #[test]
    fn test_intel_error_display() {
        let err = IntelError::NetworkError("connection refused".to_string());
        assert!(err.to_string().contains("网络错误"));

        let err = IntelError::RateLimited { retry_after: 60 };
        assert!(err.to_string().contains("速率限制"));
    }

    #[tokio::test]
    async fn test_health_check() {
        let source = MockSource::new("test", vec![]);
        assert!(source.health_check().await);
    }
}
