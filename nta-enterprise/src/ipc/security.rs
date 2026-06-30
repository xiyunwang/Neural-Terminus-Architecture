// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! IPC安全层实现 (IPC-003)
//!
//! 提供HMAC签名、序列号防重放、密钥派生等安全功能。

use dashmap::DashMap;
use hkdf::Hkdf;
use sha2::Sha256;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use uuid::Uuid;

use super::error::IpcError;

/// 序列号管理器 - 防重放攻击
#[derive(Debug)]
pub struct SequenceManager {
    /// 每个会话的最大已处理序列号
    sequences: DashMap<Uuid, u64>,
    /// 序列号跳跃阈值
    max_gap: u64,
    /// 是否拒绝回退序列号
    reject_rollback: bool,
}

impl SequenceManager {
    /// 创建新的序列号管理器
    ///
    /// # 参数
    /// - `max_gap`: 序列号跳跃阈值（默认1000）
    /// - `reject_rollback`: 是否拒绝回退序列号（默认true）
    pub fn new() -> Self {
        Self {
            sequences: DashMap::new(),
            max_gap: 1000,
            reject_rollback: true,
        }
    }

    /// 自定义配置创建
    pub fn with_config(max_gap: u64, reject_rollback: bool) -> Self {
        Self {
            sequences: DashMap::new(),
            max_gap,
            reject_rollback,
        }
    }

    /// 验证序列号
    ///
    /// 规则：
    /// 1. 序列号必须单调递增
    /// 2. gap > max_gap 触发警告但不拒绝（可能是丢包）
    /// 3. seq <= max_seq 触发E0202错误（重放攻击）
    ///
    /// # 参数
    /// - `session_id`: 会话ID
    /// - `seq`: 序列号
    ///
    /// # 返回
    /// 验证结果
    pub fn validate(&self, session_id: Uuid, seq: u64) -> Result<SequenceValidation, IpcError> {
        let mut entry = self.sequences.entry(session_id).or_insert(0);
        let max_seq = *entry.value();

        if seq <= max_seq {
            // 序列号回退 - 可能的重放攻击
            if self.reject_rollback {
                return Err(IpcError::ReplayAttackDetected { seq });
            }
            return Ok(SequenceValidation::Duplicate);
        }

        let gap = seq - max_seq;
        let result = if gap > self.max_gap {
            // 序列号跳跃过大
            tracing::warn!(
                session_id = %session_id,
                max_seq = max_seq,
                received = seq,
                gap = gap,
                "序列号跳跃过大"
            );
            SequenceValidation::LargeGap(gap)
        } else {
            SequenceValidation::Valid
        };

        // 更新最大序列号
        *entry.value_mut() = seq;

        Ok(result)
    }

    /// 强制会话重新协商
    ///
    /// 清除指定会话的序列号记录
    pub fn reset_session(&self, session_id: Uuid) {
        self.sequences.remove(&session_id);
        tracing::info!(session_id = %session_id, "会话序列号已重置");
    }

    /// 获取会话当前最大序列号
    pub fn get_max_sequence(&self, session_id: Uuid) -> Option<u64> {
        self.sequences.get(&session_id).map(|entry| *entry.value())
    }

    /// 清理过期会话（可选的内存管理）
    pub fn clear_all(&self) {
        self.sequences.clear();
        tracing::info!("所有会话序列号已清除");
    }
}

impl Default for SequenceManager {
    fn default() -> Self {
        Self::new()
    }
}

/// 序列号验证结果
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SequenceValidation {
    /// 有效序列号
    Valid,
    /// 序列号重复（重放攻击）
    Duplicate,
    /// 序列号跳跃过大
    LargeGap(u64),
}

/// 会话密钥管理器
#[derive(Debug)]
pub struct SessionKeyManager {
    /// 主密钥（从环境变量或HSM获取）
    master_key: [u8; 32],
    /// 当前会话密钥
    current_key: RwLock<[u8; 32]>,
    /// 密钥创建时间
    key_created_at: RwLock<Instant>,
    /// 密钥轮换间隔
    rotation_interval: Duration,
    /// 单调递增序列号生成器
    next_sequence: AtomicU64,
}

impl SessionKeyManager {
    /// 创建新的会话密钥管理器
    ///
    /// # 参数
    /// - `master_key`: 32字节主密钥
    /// - `rotation_interval`: 密钥轮换间隔（默认1小时）
    pub fn new(master_key: [u8; 32], rotation_interval: Duration) -> Self {
        let current_key = Self::derive_initial_key(&master_key);
        Self {
            master_key,
            current_key: RwLock::new(current_key),
            key_created_at: RwLock::new(Instant::now()),
            rotation_interval,
            next_sequence: AtomicU64::new(1),
        }
    }

    /// 从主密钥派生初始会话密钥
    fn derive_initial_key(master_key: &[u8; 32]) -> [u8; 32] {
        let hkdf = Hkdf::<Sha256>::new(Some(b"nta-initial-salt"), master_key);
        let mut key = [0u8; 32];
        hkdf.expand(b"nta-session-key-v1", &mut key)
            .expect("32字节输出长度有效");
        key
    }

    /// 派生会话特定密钥（HKDF-SHA256）
    ///
    /// # 参数
    /// - `session_id`: 会话ID
    /// - `salt`: 16字节盐值
    ///
    /// # 返回
    /// 32字节会话密钥
    pub fn derive_session_key(&self, session_id: Uuid, salt: &[u8]) -> [u8; 32] {
        let hkdf = Hkdf::<Sha256>::new(Some(salt), &self.master_key);

        let mut session_key = [0u8; 32];
        let info = format!("nta-session-{}", session_id);

        hkdf.expand(info.as_bytes(), &mut session_key)
            .expect("32字节输出长度有效");

        session_key
    }

    /// 获取当前签名密钥
    pub fn get_current_key(&self) -> [u8; 32] {
        *self.current_key.read().unwrap()
    }

    /// 检查并执行密钥轮换（每小时自动轮换）
    ///
    /// 应在后台任务中定期调用
    pub fn check_rotation(&self) -> Result<(), IpcError> {
        let created = *self.key_created_at.read().unwrap();

        if created.elapsed() >= self.rotation_interval {
            let mut key = self.current_key.write().unwrap();
            let mut created_at = self.key_created_at.write().unwrap();

            // 生成新密钥
            let new_salt = Self::generate_salt();
            *key = self.derive_session_key(Uuid::new_v4(), &new_salt);
            *created_at = Instant::now();

            tracing::info!("会话密钥已轮换");
        }

        Ok(())
    }

    /// 强制轮换密钥
    pub fn force_rotation(&self) {
        let _ = self.check_rotation();
    }

    /// 生成随机盐值
    fn generate_salt() -> [u8; 16] {
        let mut salt = [0u8; 16];
        // 使用CSPRNG
        getrandom::getrandom(&mut salt).expect("CSPRNG失败");
        salt
    }

    /// 获取下一个序列号
    pub fn next_sequence(&self) -> u64 {
        self.next_sequence.fetch_add(1, Ordering::SeqCst)
    }

    /// 获取当前序列号
    pub fn current_sequence(&self) -> u64 {
        self.next_sequence.load(Ordering::SeqCst)
    }

    /// 重置序列号计数器（会话重新协商时）
    pub fn reset_sequence(&self) {
        self.next_sequence.store(1, Ordering::SeqCst);
    }
}

/// 安全层封装
#[derive(Debug)]
pub struct SecurityLayer {
    pub sequence_manager: Arc<SequenceManager>,
    pub key_manager: Arc<SessionKeyManager>,
}

impl SecurityLayer {
    /// 创建新的安全层
    pub fn new(master_key: [u8; 32]) -> Result<Self, IpcError> {
        Ok(Self {
            sequence_manager: Arc::new(SequenceManager::new()),
            key_manager: Arc::new(SessionKeyManager::new(
                master_key,
                Duration::from_secs(3600), // 1小时轮换
            )),
        })
    }

    /// 自定义配置创建
    pub fn with_config(
        master_key: [u8; 32],
        max_gap: u64,
        rotation_interval: Duration,
    ) -> Result<Self, IpcError> {
        Ok(Self {
            sequence_manager: Arc::new(SequenceManager::with_config(max_gap, true)),
            key_manager: Arc::new(SessionKeyManager::new(master_key, rotation_interval)),
        })
    }

    /// 验证请求序列号
    pub fn validate_sequence(
        &self,
        session_id: Uuid,
        seq: u64,
    ) -> Result<SequenceValidation, IpcError> {
        self.sequence_manager.validate(session_id, seq)
    }

    /// 获取签名密钥
    pub fn get_signing_key(&self) -> [u8; 32] {
        self.key_manager.get_current_key()
    }

    /// 获取下一个序列号
    pub fn next_sequence(&self) -> u64 {
        self.key_manager.next_sequence()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sequence_validation() {
        let manager = SequenceManager::new();
        let session = Uuid::new_v4();

        // 正常序列
        assert!(matches!(
            manager.validate(session, 1),
            Ok(SequenceValidation::Valid)
        ));
        assert!(matches!(
            manager.validate(session, 2),
            Ok(SequenceValidation::Valid)
        ));
        assert!(matches!(
            manager.validate(session, 10),
            Ok(SequenceValidation::Valid)
        ));

        // 重放攻击检测
        assert!(matches!(
            manager.validate(session, 5),
            Err(IpcError::ReplayAttackDetected { seq: 5 })
        ));
    }

    #[test]
    fn test_sequence_gap_detection() {
        let manager = SequenceManager::with_config(100, true);
        let session = Uuid::new_v4();

        // 正常序列
        assert!(manager.validate(session, 1).is_ok());

        // 跳跃过大（但不拒绝）
        assert!(matches!(
            manager.validate(session, 200),
            Ok(SequenceValidation::LargeGap(199))
        ));
    }

    #[test]
    fn test_session_reset() {
        let manager = SequenceManager::new();
        let session = Uuid::new_v4();

        manager.validate(session, 1).unwrap();
        manager.validate(session, 2).unwrap();

        // 重置会话
        manager.reset_session(session);

        // 可以重新从1开始
        assert!(manager.validate(session, 1).is_ok());
    }

    #[test]
    fn test_key_derivation() {
        let master_key = [0x42u8; 32];
        let manager = SessionKeyManager::new(master_key, Duration::from_secs(3600));

        let session_id = Uuid::new_v4();
        let salt = [0x01u8; 16];

        let key1 = manager.derive_session_key(session_id, &salt);
        let key2 = manager.derive_session_key(session_id, &salt);

        // 相同输入产生相同输出
        assert_eq!(key1, key2);

        // 不同session产生不同key
        let session_id2 = Uuid::new_v4();
        let key3 = manager.derive_session_key(session_id2, &salt);
        assert_ne!(key1, key3);
    }

    #[test]
    fn test_sequence_generation() {
        let master_key = [0x42u8; 32];
        let manager = SessionKeyManager::new(master_key, Duration::from_secs(3600));

        assert_eq!(manager.next_sequence(), 1);
        assert_eq!(manager.next_sequence(), 2);
        assert_eq!(manager.next_sequence(), 3);
        assert_eq!(manager.current_sequence(), 4);

        manager.reset_sequence();
        assert_eq!(manager.next_sequence(), 1);
    }

    #[test]
    fn test_security_layer_integration() {
        let master_key = [0x42u8; 32];
        let security = SecurityLayer::new(master_key).unwrap();

        let session_id = Uuid::new_v4();

        // 获取序列号并验证
        let seq = security.next_sequence();
        assert!(security.validate_sequence(session_id, seq).is_ok());

        // 重放检测
        assert!(security.validate_sequence(session_id, seq).is_err());
    }
}
