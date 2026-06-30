// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! ML增强模块 - 企业版机器学习功能
//!
//! 本模块提供基于机器学习的增强功能，包括：
//!
//! - **语义相似度**: 余弦相似度计算、意图保持度验证
//! - **异常检测**: 用户行为基线建模、无监督学习
//!
//! ## 性能特性
//!
//! - 轻量级本地模型，无外部依赖
//! - 缓存机制避免重复计算
//! - <10ms延迟保证
//!
//! ## 使用示例
//!
//! ```rust,ignore
//! use nta_enterprise::ml_enhanced::{
//!     SemanticSimilarity, EmbeddingModel, LocalEmbeddingModel,
//!     AnomalyDetector, StatisticalModel
//! };
//!
//! // 语义相似度
//! let similarity = SemanticSimilarity::new(Arc::new(LocalEmbeddingModel::new()));
//! let score = similarity.compute_intent_preservation(
//!     "原始意图", "修正后动作"
//! ).await?;
//!
//! // 异常检测
//! let detector = AnomalyDetector::new(Box::new(StatisticalModel::new()));
//! let alert = detector.detect("user123", &action);
//! ```

pub mod anomaly_detection;
pub mod semantic_similarity;

pub use anomaly_detection::{
    AnomalyAlert, AnomalyDetector, AnomalyModel, BehaviorFeatures, IsolationForestModel,
    StatisticalModel, UserBehaviorProfile,
};
pub use semantic_similarity::{
    EmbeddingModel, LocalEmbeddingModel, SemanticSimilarity, SimilarityError,
};
