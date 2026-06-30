// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! 序列号防重放检查器
//!
//! 本模块提供序列号防重放攻击检查功能
//! 目标延迟：<0.1ms P99
//!
//! ## 安全特性
//!
//! - 单调递增序列号检查
//! - 序列号跳跃阈值检测（防止丢包或异常）
//! - 会话级序列号追踪

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

use super::{ParseError, SEQUENCE_GAP_THRESHOLD};

/// 会话序列号状态
#[derive(Debug, Clone, Copy)]
struct SessionState {
    /// 最大已处理序列号
    max_sequence: u64,
    /// 最后更新时间戳
    last_update_ms: u64,
}

/// 防重放检查器
///
/// 追踪每个会话的序列号，检测重放攻击
pub struct ReplayChecker {
    /// 每个会话的最大已处理序列号
    ///
    /// 使用BTreeMap保证确定性遍历顺序
    session_sequences: Arc<Mutex<BTreeMap<Uuid, SessionState>>>,
    /// 序列号跳跃阈值
    max_gap: u64,
    /// 会话过期时间（毫秒）
    session_ttl_ms: u64,
}

impl ReplayChecker {
    /// 创建新的防重放检查器
    pub fn new() -> Self {
        Self {
            session_sequences: Arc::new(Mutex::new(BTreeMap::new())),
            max_gap: SEQUENCE_GAP_THRESHOLD,
            session_ttl_ms: 3_600_000, // 1小时
        }
    }

    /// 设置序列号跳跃阈值
    pub fn with_max_gap(mut self, max_gap: u64) -> Self {
        self.max_gap = max_gap;
        self
    }

    /// 设置会话过期时间
    pub fn with_session_ttl(mut self, ttl_ms: u64) -> Self {
        self.session_ttl_ms = ttl_ms;
        self
    }

    /// 检查序列号（目标：<0.1ms）
    ///
    /// # 检查规则
    ///
    /// 1. 序列号必须单调递增（seq > max_seq）
    /// 2. 跳跃超过max_gap(1000)触发警告
    /// 3. 序列号回退（seq <= max_seq）触发E0202错误（可能的重放攻击）
    ///
    /// # 参数
    ///
    /// - `session_id`: 会话ID
    /// - `seq`: 序列号
    ///
    /// # 错误
    ///
    /// - 序列号回退时返回`ParseError::SequenceNumberAnomaly`
    pub fn check(&self, session_id: Uuid, seq: u64) -> Result<(), ParseError> {
        let mut sequences = self.session_sequences.lock().map_err(|_| {
            // 锁中毒时降级处理
            tracing::error!("ReplayChecker锁中毒");
            ParseError::SequenceNumberAnomaly
        })?;

        let now = current_timestamp_ms();
        let state = sequences.entry(session_id).or_insert(SessionState {
            max_sequence: 0,
            last_update_ms: now,
        });

        // 检查序列号回退（可能的重放攻击）
        if seq <= state.max_sequence {
            tracing::warn!(
                session_id = %session_id,
                max_sequence = state.max_sequence,
                received = seq,
                "检测到可能的序列号回退（重放攻击）"
            );
            return Err(ParseError::SequenceNumberAnomaly);
        }

        // 检查序列号跳跃
        let gap = seq - state.max_sequence;
        if gap > self.max_gap {
            tracing::warn!(
                session_id = %session_id,
                max_sequence = state.max_sequence,
                received = seq,
                gap = gap,
                "序列号跳跃过大"
            );
            // 根据策略，这里可以决定是否拒绝
            // 当前策略：允许但记录警告
        }

        // 更新状态
        state.max_sequence = seq;
        state.last_update_ms = now;

        Ok(())
    }

    /// 批量检查序列号（用于批量处理场景）
    pub fn check_batch(&self, session_id: Uuid, sequences: &[u64]) -> Result<(), ParseError> {
        for seq in sequences {
            self.check(session_id, *seq)?;
        }
        Ok(())
    }

    /// 获取会话的最大序列号
    pub fn get_max_sequence(&self, session_id: Uuid) -> Option<u64> {
        let sequences = self.session_sequences.lock().ok()?;
        sequences.get(&session_id).map(|s| s.max_sequence)
    }

    /// 清理过期会话
    ///
    /// 定期调用以释放内存
    pub fn cleanup_expired_sessions(&self) -> usize {
        let mut sequences = match self.session_sequences.lock() {
            Ok(guard) => guard,
            Err(_) => return 0,
        };

        let now = current_timestamp_ms();
        let expired_keys: Vec<Uuid> = sequences
            .iter()
            .filter(|(_, state)| now - state.last_update_ms > self.session_ttl_ms)
            .map(|(id, _)| *id)
            .collect();

        let count = expired_keys.len();
        for key in expired_keys {
            sequences.remove(&key);
        }

        count
    }

    /// 重置会话状态
    ///
    /// 用于会话重新协商场景
    pub fn reset_session(&self, session_id: Uuid) -> Result<(), ParseError> {
        let mut sequences = self
            .session_sequences
            .lock()
            .map_err(|_| ParseError::SequenceNumberAnomaly)?;
        sequences.remove(&session_id);
        Ok(())
    }

    /// 获取活跃会话数量
    pub fn active_session_count(&self) -> usize {
        self.session_sequences.lock().map(|s| s.len()).unwrap_or(0)
    }
}

impl Default for ReplayChecker {
    fn default() -> Self {
        Self::new()
    }
}

/// 获取当前时间戳（毫秒）
fn current_timestamp_ms() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_replay_checker_creation() {
        let checker = ReplayChecker::new();
        assert_eq!(checker.max_gap, SEQUENCE_GAP_THRESHOLD);
    }

    #[test]
    fn test_normal_sequence_increment() {
        let checker = ReplayChecker::new();
        let session = Uuid::new_v4();

        assert!(checker.check(session, 1).is_ok());
        assert!(checker.check(session, 2).is_ok());
        assert!(checker.check(session, 3).is_ok());
    }

    #[test]
    fn test_sequence_rollback_detection() {
        let checker = ReplayChecker::new();
        let session = Uuid::new_v4();

        // 正常递增
        assert!(checker.check(session, 5).is_ok());

        // 序列号回退 - 应触发错误
        let result = checker.check(session, 3);
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            ParseError::SequenceNumberAnomaly
        ));
    }

    #[test]
    fn test_duplicate_sequence_detection() {
        let checker = ReplayChecker::new();
        let session = Uuid::new_v4();

        assert!(checker.check(session, 1).is_ok());

        // 重复序列号
        let result = checker.check(session, 1);
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            ParseError::SequenceNumberAnomaly
        ));
    }

    #[test]
    fn test_large_gap_warning() {
        let checker = ReplayChecker::new();
        let session = Uuid::new_v4();

        assert!(checker.check(session, 1).is_ok());

        // 序列号跳跃超过阈值（仍然允许，但会记录警告）
        let large_gap = SEQUENCE_GAP_THRESHOLD + 100;
        assert!(checker.check(session, 1 + large_gap).is_ok());
    }

    #[test]
    fn test_multiple_sessions_isolated() {
        let checker = ReplayChecker::new();
        let session1 = Uuid::new_v4();
        let session2 = Uuid::new_v4();

        // 会话1的序列号
        assert!(checker.check(session1, 1).is_ok());
        assert!(checker.check(session1, 2).is_ok());

        // 会话2的序列号（独立）
        assert!(checker.check(session2, 1).is_ok());
        assert!(checker.check(session2, 5).is_ok());

        // 验证会话1的状态未受影响
        assert!(checker.check(session1, 3).is_ok());
    }

    #[test]
    fn test_get_max_sequence() {
        let checker = ReplayChecker::new();
        let session = Uuid::new_v4();

        assert_eq!(checker.get_max_sequence(session), None);

        checker.check(session, 10).unwrap();
        assert_eq!(checker.get_max_sequence(session), Some(10));

        checker.check(session, 20).unwrap();
        assert_eq!(checker.get_max_sequence(session), Some(20));
    }

    #[test]
    fn test_batch_check() {
        let checker = ReplayChecker::new();
        let session = Uuid::new_v4();

        let sequences = vec![1, 2, 3, 4, 5];
        assert!(checker.check_batch(session, &sequences).is_ok());

        // 验证最终状态
        assert_eq!(checker.get_max_sequence(session), Some(5));

        // 批量中包含回退序列号应该失败
        let invalid_sequences = vec![10, 9]; // 9 < 10
        assert!(checker.check_batch(session, &invalid_sequences).is_err());
    }

    #[test]
    fn test_session_reset() {
        let checker = ReplayChecker::new();
        let session = Uuid::new_v4();

        checker.check(session, 100).unwrap();
        assert_eq!(checker.get_max_sequence(session), Some(100));

        // 重置会话
        checker.reset_session(session).unwrap();
        assert_eq!(checker.get_max_sequence(session), None);

        // 可以从低序列号重新开始
        assert!(checker.check(session, 1).is_ok());
    }

    #[test]
    fn test_active_session_count() {
        let checker = ReplayChecker::new();

        assert_eq!(checker.active_session_count(), 0);

        let session1 = Uuid::new_v4();
        let session2 = Uuid::new_v4();

        checker.check(session1, 1).unwrap();
        assert_eq!(checker.active_session_count(), 1);

        checker.check(session2, 1).unwrap();
        assert_eq!(checker.active_session_count(), 2);

        checker.reset_session(session1).unwrap();
        assert_eq!(checker.active_session_count(), 1);
    }

    #[test]
    fn test_custom_max_gap() {
        let checker = ReplayChecker::new().with_max_gap(100);
        assert_eq!(checker.max_gap, 100);
    }

    #[test]
    fn test_cleanup_expired_sessions() {
        // 使用极短的TTL（1毫秒）来测试过期清理
        let checker = ReplayChecker::new().with_session_ttl(1);
        let session = Uuid::new_v4();

        checker.check(session, 1).unwrap();
        assert_eq!(checker.active_session_count(), 1);

        // 等待会话过期
        std::thread::sleep(std::time::Duration::from_millis(10));

        // 清理过期会话
        let cleaned = checker.cleanup_expired_sessions();
        assert_eq!(cleaned, 1);
        assert_eq!(checker.active_session_count(), 0);
    }

    #[test]
    fn test_default_implementation() {
        let checker: ReplayChecker = Default::default();
        assert_eq!(checker.max_gap, SEQUENCE_GAP_THRESHOLD);
    }
}
