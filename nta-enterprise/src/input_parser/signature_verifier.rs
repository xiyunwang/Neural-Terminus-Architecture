// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! HMAC-SHA256签名验证器
//!
//! 本模块提供HMAC-SHA256签名验证功能，支持密钥派生和自动轮换
//! 目标延迟：<0.2ms P99
//!
//! ## 安全特性
//!
//! - 使用`subtle` crate进行恒定时间比较，防止时序攻击
//! - 支持HKDF-SHA256密钥派生，实现会话密钥轮换
//! - 零拷贝验证，避免不必要的数据复制

use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use super::ParseError;

/// HMAC-SHA256类型别名
type HmacSha256 = Hmac<Sha256>;

/// 会话密钥长度（256位）
pub const SESSION_KEY_LEN: usize = 32;

/// 签名长度（256位）
pub const SIGNATURE_LEN: usize = 32;

/// 签名验证器
///
/// 提供HMAC-SHA256签名验证和会话密钥管理
pub struct SignatureVerifier {
    /// 当前会话密钥
    session_key: [u8; SESSION_KEY_LEN],
    /// 密钥创建时间戳（用于轮换）
    key_created_at: u64,
    /// 密钥有效期（毫秒）- 默认1小时
    key_ttl_ms: u64,
}

impl SignatureVerifier {
    /// 创建新的签名验证器
    ///
    /// # 参数
    ///
    /// - `master_key`: 主密钥，用于派生会话密钥
    /// - `salt`: 盐值，用于密钥派生
    pub fn new(master_key: &[u8], salt: &[u8]) -> Result<Self, ParseError> {
        let mut verifier = Self {
            session_key: [0u8; SESSION_KEY_LEN],
            key_created_at: 0,
            key_ttl_ms: 3_600_000, // 1小时
        };
        verifier.derive_session_key(master_key, salt, 0)?;
        Ok(verifier)
    }

    /// 从会话密钥创建验证器
    ///
    /// 用于已派生会话密钥的场景
    pub fn from_session_key(session_key: [u8; SESSION_KEY_LEN]) -> Self {
        Self {
            session_key,
            key_created_at: current_timestamp(),
            key_ttl_ms: 3_600_000,
        }
    }

    /// 派生会话密钥（支持每小时自动轮换）
    ///
    /// 使用HKDF-SHA256从主密钥派生会话密钥
    ///
    /// # 参数
    ///
    /// - `master_key`: 主密钥
    /// - `salt`: 盐值
    /// - `epoch`: 密钥轮换周期（小时数）
    ///
    /// # 错误
    ///
    /// 如果密钥派生失败，返回`ParseError::KeyExpired`
    pub fn derive_session_key(
        &mut self,
        master_key: &[u8],
        salt: &[u8],
        epoch: u64,
    ) -> Result<(), ParseError> {
        use hkdf::Hkdf;

        let hkdf = Hkdf::<Sha256>::new(Some(salt), master_key);
        let info = format!("nta-validator-session-{}", epoch);

        hkdf.expand(info.as_bytes(), &mut self.session_key)
            .map_err(|_| ParseError::KeyExpired)?;

        self.key_created_at = current_timestamp();
        Ok(())
    }

    /// 检查密钥是否需要轮换
    pub fn needs_key_rotation(&self) -> bool {
        let elapsed = current_timestamp().saturating_sub(self.key_created_at);
        elapsed >= self.key_ttl_ms
    }

    /// 设置密钥有效期
    pub fn with_key_ttl(mut self, ttl_ms: u64) -> Self {
        self.key_ttl_ms = ttl_ms;
        self
    }

    /// 验证HMAC签名（恒定时间比较，防时序攻击）
    ///
    /// 目标延迟：<0.2ms
    ///
    /// # 参数
    ///
    /// - `data`: 待验证的数据
    /// - `signature`: HMAC-SHA256签名（32字节）
    ///
    /// # 错误
    ///
    /// 如果签名不匹配，返回`ParseError::HmacMismatch`
    pub fn verify(&self, data: &[u8], signature: &[u8; SIGNATURE_LEN]) -> Result<(), ParseError> {
        let mut mac =
            HmacSha256::new_from_slice(&self.session_key).map_err(|_| ParseError::KeyExpired)?;

        mac.update(data);
        let result = mac.finalize();
        let computed_signature = result.into_bytes();

        // 恒定时间比较（关键安全要求）
        if computed_signature.as_slice().ct_eq(signature).into() {
            Ok(())
        } else {
            Err(ParseError::HmacMismatch)
        }
    }

    /// 计算HMAC签名
    ///
    /// 用于测试和客户端签名生成
    pub fn sign(&self, data: &[u8]) -> Result<[u8; SIGNATURE_LEN], ParseError> {
        let mut mac =
            HmacSha256::new_from_slice(&self.session_key).map_err(|_| ParseError::KeyExpired)?;

        mac.update(data);
        let result = mac.finalize();
        Ok(result.into_bytes().into())
    }

    /// 获取会话密钥（仅用于测试）
    #[cfg(test)]
    pub fn session_key(&self) -> &[u8; SESSION_KEY_LEN] {
        &self.session_key
    }
}

/// 计算HMAC-SHA256签名（便捷函数）
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; SIGNATURE_LEN], ParseError> {
    let mut mac = HmacSha256::new_from_slice(key).map_err(|_| ParseError::KeyExpired)?;
    mac.update(data);
    let result = mac.finalize();
    Ok(result.into_bytes().into())
}

/// 验证HMAC-SHA256签名（便捷函数）
pub fn verify_hmac_sha256(
    key: &[u8],
    data: &[u8],
    signature: &[u8; SIGNATURE_LEN],
) -> Result<(), ParseError> {
    let computed = hmac_sha256(key, data)?;

    if computed.ct_eq(signature).into() {
        Ok(())
    } else {
        Err(ParseError::HmacMismatch)
    }
}

/// 获取当前时间戳（毫秒）
fn current_timestamp() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_MASTER_KEY: &[u8] = b"test-master-key-32-bytes-long!!";
    const TEST_SALT: &[u8] = b"test-salt-16-byt";

    #[test]
    fn test_signature_verifier_creation() {
        let verifier = SignatureVerifier::new(TEST_MASTER_KEY, TEST_SALT);
        assert!(verifier.is_ok());
    }

    #[test]
    fn test_sign_and_verify() {
        let verifier = SignatureVerifier::new(TEST_MASTER_KEY, TEST_SALT).unwrap();
        let data = b"test data for signing";

        let signature = verifier.sign(data).unwrap();
        let result = verifier.verify(data, &signature);

        assert!(result.is_ok());
    }

    #[test]
    fn test_verify_invalid_signature() {
        let verifier = SignatureVerifier::new(TEST_MASTER_KEY, TEST_SALT).unwrap();
        let data = b"test data for signing";

        let invalid_signature = [0u8; SIGNATURE_LEN];
        let result = verifier.verify(data, &invalid_signature);

        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), ParseError::HmacMismatch));
    }

    #[test]
    fn test_verify_tampered_data() {
        let verifier = SignatureVerifier::new(TEST_MASTER_KEY, TEST_SALT).unwrap();
        let data = b"test data for signing";

        let signature = verifier.sign(data).unwrap();

        let tampered_data = b"tampered data";
        let result = verifier.verify(tampered_data, &signature);

        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), ParseError::HmacMismatch));
    }

    #[test]
    fn test_different_keys_produce_different_signatures() {
        let verifier1 =
            SignatureVerifier::new(b"key-one-32-bytes-long-for-test", TEST_SALT).unwrap();
        let verifier2 =
            SignatureVerifier::new(b"key-two-32-bytes-long-for-test", TEST_SALT).unwrap();

        let data = b"same data";
        let sig1 = verifier1.sign(data).unwrap();
        let sig2 = verifier2.sign(data).unwrap();

        assert_ne!(sig1, sig2);
    }

    #[test]
    fn test_key_derivation_deterministic() {
        let verifier1 = SignatureVerifier::new(TEST_MASTER_KEY, TEST_SALT).unwrap();
        let verifier2 = SignatureVerifier::new(TEST_MASTER_KEY, TEST_SALT).unwrap();

        assert_eq!(verifier1.session_key(), verifier2.session_key());
    }

    #[test]
    fn test_hkdf_key_derivation() {
        let mut verifier = SignatureVerifier::new(TEST_MASTER_KEY, TEST_SALT).unwrap();
        let original_key = *verifier.session_key();

        // 派生不同周期的密钥
        verifier
            .derive_session_key(TEST_MASTER_KEY, TEST_SALT, 1)
            .unwrap();
        let epoch1_key = *verifier.session_key();

        verifier
            .derive_session_key(TEST_MASTER_KEY, TEST_SALT, 2)
            .unwrap();
        let epoch2_key = *verifier.session_key();

        // 不同周期的密钥应该不同
        assert_ne!(original_key, epoch1_key);
        assert_ne!(epoch1_key, epoch2_key);

        // 重新派生同一周期应该得到相同密钥
        verifier
            .derive_session_key(TEST_MASTER_KEY, TEST_SALT, 1)
            .unwrap();
        assert_eq!(epoch1_key, *verifier.session_key());
    }

    #[test]
    fn test_from_session_key() {
        let session_key = [0xABu8; SESSION_KEY_LEN];
        let verifier = SignatureVerifier::from_session_key(session_key);

        let data = b"test data";
        let signature = verifier.sign(data).unwrap();
        assert!(verifier.verify(data, &signature).is_ok());
    }

    #[test]
    fn test_hmac_sha256_helper() {
        let key = b"test-key";
        let data = b"test data";

        let signature = hmac_sha256(key, data).unwrap();
        assert_eq!(signature.len(), SIGNATURE_LEN);

        // 验证结果
        assert!(verify_hmac_sha256(key, data, &signature).is_ok());
    }

    #[test]
    fn test_verify_hmac_sha256_invalid() {
        let key = b"test-key";
        let data = b"test data";
        let wrong_signature = [0u8; SIGNATURE_LEN];

        let result = verify_hmac_sha256(key, data, &wrong_signature);
        assert!(matches!(result.unwrap_err(), ParseError::HmacMismatch));
    }

    #[test]
    fn test_empty_data() {
        let verifier = SignatureVerifier::new(TEST_MASTER_KEY, TEST_SALT).unwrap();
        let empty_data: &[u8] = b"";

        let signature = verifier.sign(empty_data).unwrap();
        assert!(verifier.verify(empty_data, &signature).is_ok());
    }

    #[test]
    fn test_large_data() {
        let verifier = SignatureVerifier::new(TEST_MASTER_KEY, TEST_SALT).unwrap();
        let large_data = vec![0xABu8; 1024 * 1024]; // 1MB

        let signature = verifier.sign(&large_data).unwrap();
        assert!(verifier.verify(&large_data, &signature).is_ok());
    }

    #[test]
    fn test_constant_time_comparison() {
        let verifier = SignatureVerifier::new(TEST_MASTER_KEY, TEST_SALT).unwrap();
        let data = b"test data";
        let signature = verifier.sign(data).unwrap();

        // 测试各种错误签名
        for i in 0..SIGNATURE_LEN {
            let mut wrong_sig = signature;
            wrong_sig[i] ^= 0xFF; // 翻转一位

            let result = verifier.verify(data, &wrong_sig);
            assert!(
                matches!(result.unwrap_err(), ParseError::HmacMismatch),
                "Failed at index {}",
                i
            );
        }
    }
}
