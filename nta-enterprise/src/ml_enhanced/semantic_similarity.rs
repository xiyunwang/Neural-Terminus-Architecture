// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! 语义相似度模块
//!
//! 提供基于向量嵌入的语义相似度计算功能，用于验证修正后动作是否保持原始意图。
//!
//! ## 核心功能
//!
//! - **余弦相似度计算**: 基于向量点积的相似度度量
//! - **意图保持度验证**: 阈值>0.85判定为意图保持
//! - **嵌入模型**: 本地轻量级sentence-transformers兼容实现
//!
//! ## 算法说明
//!
//! 余弦相似度公式:
//! ```text
//! similarity = (A·B) / (||A|| * ||B||)
//! ```
//!
//! 其中:
//! - A·B 是向量点积
//! - ||A|| 是向量A的L2范数
//! - ||B|| 是向量B的L2范数
//!
//! ## 使用示例
//!
//! ```rust
//! use nta_enterprise::ml_enhanced::{
//!     SemanticSimilarity, LocalEmbeddingModel
//! };
//! use std::sync::Arc;
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! // 创建语义相似度计算器
//! let model = Arc::new(LocalEmbeddingModel::new(384));
//! let similarity = SemanticSimilarity::new(model);
//!
//! // 计算意图保持度
//! let score = similarity
//!     .compute_intent_preservation("删除文件", "移动文件到回收站")
//!     .await?;
//!
//! // 判断是否保持意图
//! if similarity.is_intent_preserved(score) {
//!     println!("意图保持 (相似度: {})", score);
//! }
//! # Ok(())
//! # }
//! ```

use std::sync::Arc;

use async_trait::async_trait;
use dashmap::DashMap;
use thiserror::Error;

/// 相似度错误类型
#[derive(Error, Debug, Clone)]
pub enum SimilarityError {
    /// 模型错误
    #[error("模型错误: {0}")]
    ModelError(String),

    /// 维度不匹配
    #[error("维度不匹配: 期望{expected}, 实际{actual}")]
    DimensionMismatch { expected: usize, actual: usize },

    /// 向量归一化错误
    #[error("向量归一化错误: 零向量")]
    NormalizationError,

    /// 缓存错误
    #[error("缓存错误: {0}")]
    CacheError(String),
}

/// 语义相似度计算器
///
/// 基于嵌入模型计算文本间的语义相似度，支持缓存机制。
pub struct SemanticSimilarity {
    /// 嵌入模型（轻量级，本地运行）
    model: Arc<dyn EmbeddingModel>,
    /// 缓存（避免重复计算）
    cache: DashMap<String, Vec<f32>>,
    /// 意图保持阈值
    intent_threshold: f32,
}

impl SemanticSimilarity {
    /// 创建新的语义相似度计算器
    ///
    /// # 参数
    ///
    /// - `model`: 嵌入模型实例
    ///
    /// # 示例
    ///
    /// ```rust
    /// use nta_enterprise::ml_enhanced::{
    ///     SemanticSimilarity, LocalEmbeddingModel
    /// };
    /// use std::sync::Arc;
    ///
    /// let model = Arc::new(LocalEmbeddingModel::new(384));
    /// let similarity = SemanticSimilarity::new(model);
    /// ```
    pub fn new(model: Arc<dyn EmbeddingModel>) -> Self {
        Self {
            model,
            cache: DashMap::new(),
            intent_threshold: 0.85,
        }
    }

    /// 设置意图保持阈值
    ///
    /// # 参数
    ///
    /// - `threshold`: 阈值（0.0-1.0），默认0.85
    ///
    /// # 示例
    ///
    /// ```rust
    /// use nta_enterprise::ml_enhanced::{
    ///     SemanticSimilarity, LocalEmbeddingModel
    /// };
    /// use std::sync::Arc;
    ///
    /// let model = Arc::new(LocalEmbeddingModel::new(384));
    /// let similarity = SemanticSimilarity::new(model).with_threshold(0.90);
    /// ```
    pub fn with_threshold(mut self, threshold: f32) -> Self {
        self.intent_threshold = threshold.clamp(0.0, 1.0);
        self
    }

    /// 计算余弦相似度
    ///
    /// 计算两个向量之间的余弦相似度，范围[-1, 1]。
    ///
    /// # 参数
    ///
    /// - `a`: 向量A
    /// - `b`: 向量B
    ///
    /// # 返回
    ///
    /// 相似度分数，越接近1表示越相似
    ///
    /// # 公式
    ///
    /// ```text
    /// similarity = (A·B) / (||A|| * ||B||)
    /// ```
    ///
    /// # 示例
    ///
    /// ```rust
    /// use nta_enterprise::ml_enhanced::SemanticSimilarity;
    ///
    /// let a = vec![1.0, 0.0, 0.0];
    /// let b = vec![0.0, 1.0, 0.0];
    /// let similarity = SemanticSimilarity::cosine_similarity(&a, &b);
    ///
    /// // 正交向量相似度为0
    /// assert!(similarity < 0.01);
    /// ```
    pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
        if a.len() != b.len() {
            return 0.0;
        }

        let dot_product: f32 = a.iter().zip(b.iter()).map(|(x, y)| x * y).sum();
        let norm_a: f32 = a.iter().map(|x| x * x).sum::<f32>().sqrt();
        let norm_b: f32 = b.iter().map(|x| x * x).sum::<f32>().sqrt();

        if norm_a == 0.0 || norm_b == 0.0 {
            0.0
        } else {
            (dot_product / (norm_a * norm_b)).clamp(-1.0, 1.0)
        }
    }

    /// 计算欧几里得距离
    ///
    /// 计算两个向量之间的L2距离。
    ///
    /// # 参数
    ///
    /// - `a`: 向量A
    /// - `b`: 向量B
    ///
    /// # 返回
    ///
    /// 欧几里得距离
    pub fn euclidean_distance(a: &[f32], b: &[f32]) -> f32 {
        a.iter()
            .zip(b.iter())
            .map(|(x, y)| (x - y).powi(2))
            .sum::<f32>()
            .sqrt()
    }

    /// 计算意图保持度
    ///
    /// 用于验证修正后动作是否保持原始意图。
    ///
    /// # 参数
    ///
    /// - `original`: 原始意图文本
    /// - `modified`: 修正后动作文本
    ///
    /// # 返回
    ///
    /// 相似度分数（0.0-1.0），越接近1表示意图保持越好
    ///
    /// # 示例
    ///
    /// ```rust
    /// use nta_enterprise::ml_enhanced::{
    ///     SemanticSimilarity, LocalEmbeddingModel
    /// };
    /// use std::sync::Arc;
    ///
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let model = Arc::new(LocalEmbeddingModel::new(384));
    /// let similarity = SemanticSimilarity::new(model);
    ///
    /// let score = similarity
    ///     .compute_intent_preservation("删除文件", "移动文件到回收站")
    ///     .await?;
    ///
    /// println!("意图保持度: {}", score);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn compute_intent_preservation(
        &self,
        original: &str,
        modified: &str,
    ) -> Result<f32, SimilarityError> {
        // 1. 获取或计算嵌入向量
        let original_embedding = self.get_or_compute_embedding(original).await?;
        let modified_embedding = self.get_or_compute_embedding(modified).await?;

        // 2. 计算相似度
        let similarity = Self::cosine_similarity(&original_embedding, &modified_embedding);

        // 3. 转换为0-1范围（余弦相似度范围是-1到1）
        let normalized = (similarity + 1.0) / 2.0;

        Ok(normalized)
    }

    /// 判断意图是否保持
    ///
    /// 基于阈值判断相似度是否满足意图保持要求。
    ///
    /// # 参数
    ///
    /// - `similarity`: 相似度分数
    ///
    /// # 返回
    ///
    /// 如果相似度大于阈值返回true，否则返回false
    ///
    /// # 示例
    ///
    /// ```rust
    /// use nta_enterprise::ml_enhanced::{
    ///     SemanticSimilarity, LocalEmbeddingModel
    /// };
    /// use std::sync::Arc;
    ///
    /// let model = Arc::new(LocalEmbeddingModel::new(384));
    /// let similarity = SemanticSimilarity::new(model);
    ///
    /// // 高相似度，意图保持
    /// assert!(similarity.is_intent_preserved(0.90));
    ///
    /// // 低相似度，意图未保持
    /// assert!(!similarity.is_intent_preserved(0.70));
    /// ```
    pub fn is_intent_preserved(&self, similarity: f32) -> bool {
        similarity > self.intent_threshold
    }

    /// 批量计算相似度
    ///
    /// 高效计算多个文本对之间的相似度。
    ///
    /// # 参数
    ///
    /// - `pairs`: (原始文本, 修正文本) 对列表
    ///
    /// # 返回
    ///
    /// 相似度分数列表
    pub async fn batch_compute(
        &self,
        pairs: &[(String, String)],
    ) -> Result<Vec<f32>, SimilarityError> {
        let mut results = Vec::with_capacity(pairs.len());

        for (original, modified) in pairs {
            let score = self.compute_intent_preservation(original, modified).await?;
            results.push(score);
        }

        Ok(results)
    }

    /// 获取缓存统计
    ///
    /// # 返回
    ///
    /// 缓存条目数量
    pub fn cache_stats(&self) -> usize {
        self.cache.len()
    }

    /// 清空缓存
    pub fn clear_cache(&self) {
        self.cache.clear();
    }

    /// 获取或计算嵌入向量
    async fn get_or_compute_embedding(&self, text: &str) -> Result<Vec<f32>, SimilarityError> {
        // 检查缓存
        if let Some(embedding) = self.cache.get(text) {
            return Ok(embedding.clone());
        }

        // 计算嵌入
        let embedding = self.model.embed(text).await?;

        // 存入缓存
        self.cache.insert(text.to_string(), embedding.clone());

        Ok(embedding)
    }
}

/// 嵌入模型trait
///
/// 定义文本嵌入模型的通用接口。
#[async_trait]
pub trait EmbeddingModel: Send + Sync {
    /// 生成文本嵌入向量
    ///
    /// # 参数
    ///
    /// - `text`: 输入文本
    ///
    /// # 返回
    ///
    /// 嵌入向量
    async fn embed(&self, text: &str) -> Result<Vec<f32>, SimilarityError>;

    /// 向量维度
    ///
    /// # 返回
    ///
    /// 输出向量的维度
    fn dimension(&self) -> usize;

    /// 模型名称
    fn name(&self) -> &str {
        "unknown"
    }
}

/// 本地轻量级嵌入模型
///
/// 简化版的sentence-transformers兼容模型，用于本地推理。
/// 实际生产环境应使用真实的ONNX模型或调用外部服务。
pub struct LocalEmbeddingModel {
    /// 向量维度
    dimension: usize,
    /// 模型名称
    name: String,
}

impl LocalEmbeddingModel {
    /// 创建本地嵌入模型
    ///
    /// # 参数
    ///
    /// - `dimension`: 向量维度，默认384（all-MiniLM-L6-v2）
    ///
    /// # 示例
    ///
    /// ```rust,ignore
    /// use nta_enterprise::ml_enhanced::LocalEmbeddingModel;
    ///
    /// let model = LocalEmbeddingModel::new(384);
    /// assert_eq!(model.dimension(), 384);
    /// ```
    pub fn new(dimension: usize) -> Self {
        Self {
            dimension,
            name: String::from("local-mini-lm"),
        }
    }

    /// 使用默认维度创建模型（384维）
    ///
    /// # 示例
    ///
    /// ```rust,ignore
    /// use nta_enterprise::ml_enhanced::LocalEmbeddingModel;
    ///
    /// let model = LocalEmbeddingModel::default();
    /// assert_eq!(model.dimension(), 384);
    /// ```
    pub fn default() -> Self {
        Self::new(384)
    }

    /// 简单哈希嵌入（占位符实现）
    ///
    /// 生产环境应替换为真实的神经网络推理。
    fn simple_hash_embedding(&self, text: &str) -> Vec<f32> {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};

        // 基于哈希的简单嵌入（仅用于测试）
        let mut hasher = DefaultHasher::new();
        text.hash(&mut hasher);
        let hash = hasher.finish();

        let mut embedding = Vec::with_capacity(self.dimension);
        let mut seed = hash;

        for _ in 0..self.dimension {
            // 使用LCG生成伪随机数
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            let value = (seed as f64 / u64::MAX as f64) as f32 * 2.0 - 1.0;
            embedding.push(value);
        }

        // L2归一化
        let norm: f32 = embedding.iter().map(|x| x * x).sum::<f32>().sqrt();
        if norm > 0.0 {
            for x in &mut embedding {
                *x /= norm;
            }
        }

        embedding
    }
}

#[async_trait]
impl EmbeddingModel for LocalEmbeddingModel {
    async fn embed(&self, text: &str) -> Result<Vec<f32>, SimilarityError> {
        // 实际生产环境应使用ONNX Runtime调用真实模型
        // 这里使用简化哈希作为占位符
        Ok(self.simple_hash_embedding(text))
    }

    fn dimension(&self) -> usize {
        self.dimension
    }

    fn name(&self) -> &str {
        &self.name
    }
}

/// 远程API嵌入模型
///
/// 通过HTTP API调用外部嵌入服务。
///
/// 注意：需要启用`remote-model` feature才能使用
#[cfg(feature = "remote-model")]
pub struct RemoteEmbeddingModel {
    /// API端点
    endpoint: String,
    /// API密钥
    api_key: String,
    /// 向量维度
    dimension: usize,
}

#[cfg(feature = "remote-model")]
impl RemoteEmbeddingModel {
    /// 创建远程嵌入模型
    pub fn new(endpoint: impl Into<String>, api_key: impl Into<String>, dimension: usize) -> Self {
        Self {
            endpoint: endpoint.into(),
            api_key: api_key.into(),
            dimension,
        }
    }
}

#[cfg(feature = "remote-model")]
#[async_trait]
impl EmbeddingModel for RemoteEmbeddingModel {
    async fn embed(&self, _text: &str) -> Result<Vec<f32>, SimilarityError> {
        // 实际实现需要HTTP调用外部API
        Err(SimilarityError::ModelError("远程模型未实现".to_string()))
    }

    fn dimension(&self) -> usize {
        self.dimension
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cosine_similarity_identical() {
        let a = vec![1.0, 0.0, 0.0];
        let b = vec![1.0, 0.0, 0.0];
        let sim = SemanticSimilarity::cosine_similarity(&a, &b);
        assert!((sim - 1.0).abs() < 0.001);
    }

    #[test]
    fn test_cosine_similarity_orthogonal() {
        let a = vec![1.0, 0.0, 0.0];
        let b = vec![0.0, 1.0, 0.0];
        let sim = SemanticSimilarity::cosine_similarity(&a, &b);
        assert!(sim.abs() < 0.001);
    }

    #[test]
    fn test_cosine_similarity_opposite() {
        let a = vec![1.0, 0.0, 0.0];
        let b = vec![-1.0, 0.0, 0.0];
        let sim = SemanticSimilarity::cosine_similarity(&a, &b);
        assert!((sim - (-1.0)).abs() < 0.001);
    }

    #[test]
    fn test_cosine_similarity_zero_vector() {
        let a = vec![0.0, 0.0, 0.0];
        let b = vec![1.0, 0.0, 0.0];
        let sim = SemanticSimilarity::cosine_similarity(&a, &b);
        assert_eq!(sim, 0.0);
    }

    #[test]
    fn test_cosine_similarity_different_dimension() {
        let a = vec![1.0, 0.0];
        let b = vec![1.0, 0.0, 0.0];
        let sim = SemanticSimilarity::cosine_similarity(&a, &b);
        assert_eq!(sim, 0.0);
    }

    #[test]
    fn test_euclidean_distance() {
        let a = vec![0.0, 0.0, 0.0];
        let b = vec![1.0, 1.0, 1.0];
        let dist = SemanticSimilarity::euclidean_distance(&a, &b);
        assert!((dist - 1.732).abs() < 0.01); // sqrt(3)
    }

    #[test]
    fn test_is_intent_preserved() {
        let model = Arc::new(LocalEmbeddingModel::new(384));
        let similarity = SemanticSimilarity::new(model);

        assert!(similarity.is_intent_preserved(0.90));
        assert!(similarity.is_intent_preserved(0.86)); // > 0.85 threshold
        assert!(!similarity.is_intent_preserved(0.85)); // equal to threshold, not greater
        assert!(!similarity.is_intent_preserved(0.50));
    }

    #[test]
    fn test_threshold_customization() {
        let model = Arc::new(LocalEmbeddingModel::new(384));
        let similarity = SemanticSimilarity::new(model).with_threshold(0.90);

        assert!(similarity.is_intent_preserved(0.95));
        assert!(!similarity.is_intent_preserved(0.85));
    }

    #[tokio::test]
    async fn test_compute_intent_preservation() {
        let model = Arc::new(LocalEmbeddingModel::new(384));
        let similarity = SemanticSimilarity::new(model);

        // 相同文本应该有高相似度
        let score = similarity
            .compute_intent_preservation("测试文本", "测试文本")
            .await
            .unwrap();
        assert!(score > 0.9);
    }

    #[test]
    fn test_cache_operations() {
        let model = Arc::new(LocalEmbeddingModel::new(384));
        let similarity = SemanticSimilarity::new(model);

        assert_eq!(similarity.cache_stats(), 0);

        // 缓存被异步填充，这里只测试接口
        similarity.clear_cache();
        assert_eq!(similarity.cache_stats(), 0);
    }

    #[test]
    fn test_local_embedding_model() {
        let model = LocalEmbeddingModel::new(384);
        assert_eq!(model.dimension(), 384);
        assert_eq!(model.name(), "local-mini-lm");
    }

    #[test]
    fn test_local_embedding_model_default() {
        let model = LocalEmbeddingModel::default();
        assert_eq!(model.dimension(), 384);
    }

    #[tokio::test]
    async fn test_embedding_generation() {
        let model = LocalEmbeddingModel::new(384);
        let embedding = model.embed("测试文本").await.unwrap();

        assert_eq!(embedding.len(), 384);

        // 检查归一化
        let norm: f32 = embedding.iter().map(|x| x * x).sum::<f32>().sqrt();
        assert!((norm - 1.0).abs() < 0.01 || norm == 0.0);
    }

    #[test]
    fn test_similarity_error_display() {
        let err = SimilarityError::ModelError("test error".to_string());
        assert!(err.to_string().contains("模型错误"));

        let err = SimilarityError::DimensionMismatch { expected: 384, actual: 512 };
        assert!(err.to_string().contains("维度不匹配"));
    }
}
