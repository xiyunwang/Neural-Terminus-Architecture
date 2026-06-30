// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! 时序算子实现
//!
//! 本模块实现时序条件的存储和查询，使用循环缓冲区管理内存。

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use uuid::Uuid;

use crate::rete_network::Fact;

use super::dsl::TemporalCondition;

/// 时序事件
#[derive(Debug, Clone)]
pub struct TemporalEvent {
    /// 事件ID
    pub id: Uuid,
    /// 时间戳
    pub timestamp: Instant,
    /// 关联的事实
    pub fact: Fact,
    /// 会话ID
    pub session_id: Uuid,
    /// 分组键（用于group_by）
    pub group_key: String,
}

impl TemporalEvent {
    /// 创建新的事件
    pub fn new(fact: Fact, session_id: Uuid, group_key: impl Into<String>) -> Self {
        Self {
            id: Uuid::new_v4(),
            timestamp: Instant::now(),
            fact,
            session_id,
            group_key: group_key.into(),
        }
    }
}

/// 时序存储 - 内存循环缓冲区
///
/// 使用固定大小的循环缓冲区管理时序事件，确保内存有界
pub struct TemporalStore {
    /// 事件缓冲区（固定大小）
    buffer: VecDeque<TemporalEvent>,
    /// 最大容量
    capacity: usize,
    /// 索引：group_key -> 事件列表
    index: std::collections::BTreeMap<String, Vec<Uuid>>,
}

impl TemporalStore {
    /// 默认容量（10000个事件）
    pub const DEFAULT_CAPACITY: usize = 10000;

    /// 创建新的时序存储
    pub fn new() -> Self {
        Self::with_capacity(Self::DEFAULT_CAPACITY)
    }

    /// 创建指定容量的时序存储
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buffer: VecDeque::with_capacity(capacity),
            capacity,
            index: std::collections::BTreeMap::new(),
        }
    }

    /// 添加事件
    pub fn add_event(&mut self, event: TemporalEvent) {
        // 如果缓冲区满，移除最旧事件
        if self.buffer.len() >= self.capacity {
            if let Some(oldest) = self.buffer.pop_front() {
                self.remove_from_index(&oldest);
            }
        }

        // 添加新事件到索引
        self.index
            .entry(event.group_key.clone())
            .or_default()
            .push(event.id);

        // 添加新事件到缓冲区
        self.buffer.push_back(event);
    }

    /// 从索引中移除事件
    fn remove_from_index(&mut self, event: &TemporalEvent) {
        if let Some(event_ids) = self.index.get_mut(&event.group_key) {
            event_ids.retain(|id| *id != event.id);
            if event_ids.is_empty() {
                self.index.remove(&event.group_key);
            }
        }
    }

    /// 查询最近N秒内的事件数
    pub fn count_within(&self, window: Duration, group_key: impl Into<String>) -> usize {
        let cutoff = Instant::now() - window;
        let group_key = group_key.into();

        self.index
            .get(&group_key)
            .map(|event_ids| {
                event_ids
                    .iter()
                    .filter(|id| {
                        self.find_event(**id)
                            .map(|e| e.timestamp >= cutoff)
                            .unwrap_or(false)
                    })
                    .count()
            })
            .unwrap_or(0)
    }

    /// 查询连续满足条件的次数
    pub fn consecutive_count<F>(&self, group_key: impl Into<String>, predicate: F) -> usize
    where
        F: Fn(&Fact) -> bool,
    {
        let group_key = group_key.into();

        let event_ids = match self.index.get(&group_key) {
            Some(ids) => ids,
            None => return 0,
        };

        let mut count = 0;

        // 从最新事件向前遍历，统计连续满足条件的次数
        for id in event_ids.iter().rev() {
            if let Some(event) = self.find_event(*id) {
                if predicate(&event.fact) {
                    count += 1;
                } else {
                    break;
                }
            }
        }

        count
    }

    /// 查找事件
    fn find_event(&self, id: Uuid) -> Option<&TemporalEvent> {
        self.buffer.iter().find(|e| e.id == id)
    }

    /// 检查是否为首次发生（在会话中）
    pub fn is_first_in_session(&self, session_id: Uuid, group_key: impl Into<String>) -> bool {
        let group_key = group_key.into();

        self.index
            .get(&group_key)
            .map(|event_ids| {
                !event_ids.iter().any(|id| {
                    self.find_event(*id)
                        .map(|e| e.session_id == session_id)
                        .unwrap_or(false)
                })
            })
            .unwrap_or(true)
    }

    /// 检查距离上次是否超过指定时间
    pub fn since_last(&self, duration: Duration, group_key: impl Into<String>) -> bool {
        let cutoff = Instant::now() - duration;
        let group_key = group_key.into();

        self.index
            .get(&group_key)
            .and_then(|event_ids| event_ids.last())
            .and_then(|last_id| self.find_event(*last_id))
            .map(|last_event| last_event.timestamp < cutoff)
            .unwrap_or(true)
    }

    /// 清空所有事件
    pub fn clear(&mut self) {
        self.buffer.clear();
        self.index.clear();
    }

    /// 获取事件数量
    pub fn len(&self) -> usize {
        self.buffer.len()
    }

    /// 是否为空
    pub fn is_empty(&self) -> bool {
        self.buffer.is_empty()
    }

    /// 获取容量
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// 评估时序条件
    pub fn evaluate_condition(
        &self,
        condition: &TemporalCondition,
        session_id: Uuid,
        group_key: impl Into<String>,
    ) -> bool {
        let group_key = group_key.into();

        match condition {
            TemporalCondition::CountWithin {
                window_secs,
                threshold,
                group_by: _,
            } => {
                let window = Duration::from_secs(*window_secs);
                self.count_within(window, &group_key) >= *threshold
            }
            TemporalCondition::Consecutive { count, group_by: _ } => {
                self.consecutive_count(&group_key, |_| true) >= *count
            }
            TemporalCondition::FirstInSession => self.is_first_in_session(session_id, &group_key),
            TemporalCondition::LastInSession => {
                // 检查是否为会话中最新的事件
                self.index
                    .get(&group_key)
                    .and_then(|ids| ids.last())
                    .and_then(|id| self.find_event(*id))
                    .map(|e| e.session_id == session_id)
                    .unwrap_or(false)
            }
            TemporalCondition::SinceLast { duration_secs } => {
                let duration = Duration::from_secs(*duration_secs);
                self.since_last(duration, &group_key)
            }
        }
    }
}

impl Default for TemporalStore {
    fn default() -> Self {
        Self::new()
    }
}

/// 时序条件求值器
pub struct TemporalEvaluator {
    store: TemporalStore,
}

impl TemporalEvaluator {
    /// 创建新的求值器
    pub fn new() -> Self {
        Self { store: TemporalStore::new() }
    }

    /// 创建指定容量的求值器
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            store: TemporalStore::with_capacity(capacity),
        }
    }

    /// 添加事件
    pub fn add_event(&mut self, event: TemporalEvent) {
        self.store.add_event(event);
    }

    /// 评估条件
    pub fn evaluate(
        &self,
        condition: &TemporalCondition,
        session_id: Uuid,
        group_key: impl Into<String>,
    ) -> bool {
        self.store
            .evaluate_condition(condition, session_id, group_key)
    }

    /// 获取存储引用
    pub fn store(&self) -> &TemporalStore {
        &self.store
    }

    /// 获取存储可变引用
    pub fn store_mut(&mut self) -> &mut TemporalStore {
        &mut self.store
    }
}

impl Default for TemporalEvaluator {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rete_network::Fact;

    fn create_test_fact(fact_type: impl Into<String>) -> Fact {
        Fact::new(fact_type)
    }

    fn create_test_event(fact: Fact, session_id: Uuid) -> TemporalEvent {
        TemporalEvent::new(fact, session_id, "test_group")
    }

    #[test]
    fn test_temporal_store_add_and_count() {
        let mut store = TemporalStore::new();
        let session_id = Uuid::new_v4();

        // 添加5个事件
        for _ in 0..5 {
            let event = create_test_event(create_test_fact("test"), session_id);
            store.add_event(event);
        }

        assert_eq!(store.len(), 5);

        // 查询最近60秒内的事件数
        let count = store.count_within(Duration::from_secs(60), "test_group");
        assert_eq!(count, 5);
    }

    #[test]
    fn test_temporal_store_consecutive_count() {
        let mut store = TemporalStore::new();
        let session_id = Uuid::new_v4();

        // 添加5个事件
        for _ in 0..5 {
            let event = create_test_event(create_test_fact("test"), session_id);
            store.add_event(event);
        }

        // 查询连续满足条件的次数
        let count = store.consecutive_count("test_group", |_| true);
        assert_eq!(count, 5);
    }

    #[test]
    fn test_temporal_store_first_in_session() {
        let mut store = TemporalStore::new();
        let session_id = Uuid::new_v4();

        // 第一个事件应该是首次
        let event1 = create_test_event(create_test_fact("test"), session_id);
        assert!(store.is_first_in_session(session_id, "test_group"));
        store.add_event(event1);

        // 第二个事件不是首次
        assert!(!store.is_first_in_session(session_id, "test_group"));
    }

    #[test]
    fn test_temporal_store_since_last() {
        let mut store = TemporalStore::new();
        let session_id = Uuid::new_v4();

        // 添加一个事件
        let event = create_test_event(create_test_fact("test"), session_id);
        store.add_event(event);

        // 刚刚添加，距离上次不到1秒
        assert!(!store.since_last(Duration::from_secs(1), "test_group"));

        // 但在测试环境下无法等待，所以测试相反的情况
        // 空存储应该返回true
        let empty_store = TemporalStore::new();
        assert!(empty_store.since_last(Duration::from_secs(1), "test_group"));
    }

    #[test]
    fn test_temporal_store_capacity_limit() {
        let mut store = TemporalStore::with_capacity(3);
        let session_id = Uuid::new_v4();

        // 添加5个事件（超过容量3）
        for i in 0..5 {
            let event = create_test_event(create_test_fact(format!("test{}", i)), session_id);
            store.add_event(event);
        }

        // 应该只保留最新的3个
        assert_eq!(store.len(), 3);
    }

    #[test]
    fn test_temporal_condition_evaluation() {
        let mut store = TemporalStore::new();
        let session_id = Uuid::new_v4();

        // 添加3个事件
        for _ in 0..3 {
            let event = create_test_event(create_test_fact("test"), session_id);
            store.add_event(event);
        }

        // 评估CountWithin条件
        let condition = TemporalCondition::CountWithin {
            window_secs: 60,
            threshold: 3,
            group_by: vec!["user_id".to_string()],
        };
        assert!(store.evaluate_condition(&condition, session_id, "test_group"));

        // 阈值更高的条件应该不满足
        let condition2 = TemporalCondition::CountWithin {
            window_secs: 60,
            threshold: 5,
            group_by: vec!["user_id".to_string()],
        };
        assert!(!store.evaluate_condition(&condition2, session_id, "test_group"));
    }

    #[test]
    fn test_temporal_evaluator() {
        let mut evaluator = TemporalEvaluator::new();
        let session_id = Uuid::new_v4();

        // 添加事件
        for _ in 0..3 {
            let event = create_test_event(create_test_fact("test"), session_id);
            evaluator.add_event(event);
        }

        // 评估条件
        let condition = TemporalCondition::CountWithin {
            window_secs: 60,
            threshold: 3,
            group_by: vec![],
        };
        assert!(evaluator.evaluate(&condition, session_id, "test_group"));
    }
}
