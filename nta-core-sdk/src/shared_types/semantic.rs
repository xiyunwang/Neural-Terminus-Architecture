// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Apache-2.0

//! 语义特征指纹定义
//!
//! 本模块提供语义特征指纹类型，用于意图相似度计算和快速比较。

use serde::{Deserialize, Serialize};

/// 默认语义向量维度
pub const DEFAULT_EMBEDDING_DIMENSION: usize = 384;

/// 语义特征指纹 - 用于意图相似度计算
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SemanticFingerprint {
    /// SHA-256意图摘要（用于快速比较）
    pub intent_hash: [u8; 32],
    /// 384维语义嵌入向量
    pub embedding_vector: Vec<f32>,
    /// 相似度判断阈值
    pub similarity_threshold: f32,
}

impl SemanticFingerprint {
    /// 创建新的语义指纹（生产使用，强制384维）
    ///
    /// # 参数
    /// - `intent_hash`: SHA-256意图摘要
    /// - `embedding_vector`: 语义嵌入向量
    /// - `similarity_threshold`: 相似度判断阈值
    ///
    /// # 错误
    /// 如果embedding_vector维度不是384，返回错误
    pub fn new(
        intent_hash: [u8; 32],
        embedding_vector: Vec<f32>,
        similarity_threshold: f32,
    ) -> Result<Self, crate::shared_types::TypeError> {
        if embedding_vector.len() != DEFAULT_EMBEDDING_DIMENSION {
            return Err(crate::shared_types::TypeError::InvalidEmbeddingDimension(
                embedding_vector.len(),
            ));
        }

        Ok(Self {
            intent_hash,
            embedding_vector,
            similarity_threshold,
        })
    }

    /// 创建语义指纹（测试专用，不验证维度）
    ///
    /// # 警告
    /// 此方法仅用于测试，生产代码应使用 `new()` 以确保维度正确
    #[cfg(test)]
    pub fn new_unchecked(
        intent_hash: [u8; 32],
        embedding_vector: Vec<f32>,
        similarity_threshold: f32,
    ) -> Self {
        Self {
            intent_hash,
            embedding_vector,
            similarity_threshold,
        }
    }

    /// 验证指纹结构完整性
    pub fn validate(&self) -> Result<(), crate::shared_types::TypeError> {
        if self.embedding_vector.len() != DEFAULT_EMBEDDING_DIMENSION {
            return Err(crate::shared_types::TypeError::InvalidEmbeddingDimension(
                self.embedding_vector.len(),
            ));
        }
        Ok(())
    }

    /// 计算与另一个指纹的余弦相似度
    ///
    /// 复杂度: O(n)，其中n为embedding_vector维度（默认384）
    ///
    /// # 参数
    /// - `other`: 另一个语义指纹
    ///
    /// # 返回值
    /// 余弦相似度值，范围为[-1.0, 1.0]
    pub fn cosine_similarity(&self, other: &Self) -> f32 {
        let dim = self.embedding_vector.len();
        if dim != other.embedding_vector.len() {
            return 0.0;
        }

        let mut dot_product: f32 = 0.0;
        let mut norm_a: f32 = 0.0;
        let mut norm_b: f32 = 0.0;

        for i in 0..dim {
            let a = self.embedding_vector[i];
            let b = other.embedding_vector[i];
            dot_product += a * b;
            norm_a += a * a;
            norm_b += b * b;
        }

        if norm_a == 0.0 || norm_b == 0.0 {
            return 0.0;
        }

        dot_product / (norm_a.sqrt() * norm_b.sqrt())
    }

    /// 检查与另一个指纹是否相似（超过阈值）
    pub fn is_similar(&self, other: &Self) -> bool {
        self.cosine_similarity(other) >= self.similarity_threshold
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_fingerprint(vector: Vec<f32>) -> SemanticFingerprint {
        SemanticFingerprint::new([0u8; 32], vector, 0.85).unwrap()
    }

    #[test]
    fn test_cosine_similarity_identical() {
        let vector = vec![1.0; DEFAULT_EMBEDDING_DIMENSION];
        let fp1 = create_fingerprint(vector.clone());
        let fp2 = create_fingerprint(vector);

        let similarity = fp1.cosine_similarity(&fp2);
        assert!((similarity - 1.0).abs() < 0.001);
    }

    #[test]
    fn test_cosine_similarity_orthogonal() {
        // 简化为3维测试
        let fp1 = SemanticFingerprint::new_unchecked([0u8; 32], vec![1.0, 0.0, 0.0], 0.85);
        let fp2 = SemanticFingerprint::new_unchecked([0u8; 32], vec![0.0, 1.0, 0.0], 0.85);

        let similarity = fp1.cosine_similarity(&fp2);
        assert!((similarity - 0.0).abs() < 0.001);
    }

    #[test]
    fn test_cosine_similarity_opposite() {
        // 简化为3维测试
        let fp1 = SemanticFingerprint::new_unchecked([0u8; 32], vec![1.0, 0.0, 0.0], 0.85);
        let fp2 = SemanticFingerprint::new_unchecked([0u8; 32], vec![-1.0, 0.0, 0.0], 0.85);

        let similarity = fp1.cosine_similarity(&fp2);
        assert!((similarity - (-1.0)).abs() < 0.001);
    }

    #[test]
    fn test_cosine_similarity_45_degree() {
        // 简化为2维测试，45度角
        let fp1 = SemanticFingerprint::new_unchecked([0u8; 32], vec![1.0, 0.0], 0.85);
        let fp2 = SemanticFingerprint::new_unchecked([0u8; 32], vec![1.0, 1.0], 0.85);

        let similarity = fp1.cosine_similarity(&fp2);
        let expected = 1.0 / f32::sqrt(2.0);
        assert!((similarity - expected).abs() < 0.001);
    }

    #[test]
    fn test_invalid_dimension() {
        let result = SemanticFingerprint::new([0u8; 32], vec![1.0; 100], 0.85);
        assert!(result.is_err());
    }

    #[test]
    fn test_is_similar() {
        let fp1 = SemanticFingerprint::new_unchecked([0u8; 32], vec![1.0, 0.0, 0.0], 0.9);
        let fp2 = SemanticFingerprint::new_unchecked([0u8; 32], vec![0.95, 0.05, 0.0], 0.9);

        // 相似度约为0.998，超过阈值0.9
        assert!(fp1.is_similar(&fp2));

        let fp3 = SemanticFingerprint::new_unchecked([0u8; 32], vec![0.0, 1.0, 0.0], 0.9);
        // 相似度为0，低于阈值
        assert!(!fp1.is_similar(&fp3));
    }

    #[test]
    fn test_default_dimension() {
        let fp = create_fingerprint(vec![0.0; DEFAULT_EMBEDDING_DIMENSION]);
        assert_eq!(fp.embedding_vector.len(), DEFAULT_EMBEDDING_DIMENSION);
    }
}
