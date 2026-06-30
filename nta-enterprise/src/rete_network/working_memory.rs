// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! Working Memory实现
//!
//! 负责事实对象的统一管理和生命周期管理，使用引用计数自动回收。

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use parking_lot::RwLock;

use super::types::{Fact, FactId};
use super::NetworkError;

/// 事实条目（包含引用计数）
struct FactEntry {
    /// 事实对象
    fact: Arc<Fact>,
    /// 引用计数
    ref_count: AtomicUsize,
}

impl FactEntry {
    fn new(fact: Fact) -> Self {
        Self {
            fact: Arc::new(fact),
            ref_count: AtomicUsize::new(1),
        }
    }

    fn clone_fact(&self) -> Arc<Fact> {
        self.fact.clone()
    }

    fn retain(&self) {
        self.ref_count.fetch_add(1, Ordering::SeqCst);
    }

    fn release(&self) -> usize {
        self.ref_count.fetch_sub(1, Ordering::SeqCst) - 1
    }

    fn ref_count(&self) -> usize {
        self.ref_count.load(Ordering::SeqCst)
    }
}

/// 工作内存 - 统一事实管理
///
/// 使用引用计数生命周期管理，当引用计数归零时自动从所有RETE节点移除
pub struct WorkingMemory {
    /// 事实存储（ID -> 条目）
    facts: RwLock<BTreeMap<FactId, FactEntry>>,
    /// 最大事实数量限制
    max_facts: usize,
}

impl WorkingMemory {
    /// 默认最大事实数量
    pub const DEFAULT_MAX_FACTS: usize = 10000;

    /// 创建新的工作内存
    pub fn new() -> Self {
        Self::with_capacity(Self::DEFAULT_MAX_FACTS)
    }

    /// 创建指定容量限制的工作内存
    pub fn with_capacity(max_facts: usize) -> Self {
        Self {
            facts: RwLock::new(BTreeMap::new()),
            max_facts,
        }
    }

    /// 插入事实
    ///
    /// 返回事实ID，如果超过容量限制则返回错误
    pub fn insert(&self, fact: Fact) -> Result<FactId, NetworkError> {
        let mut facts = self.facts.write();

        // 检查容量限制
        if facts.len() >= self.max_facts {
            return Err(NetworkError::FactLimitExceeded {
                max: self.max_facts,
                actual: facts.len() + 1,
            });
        }

        let id = fact.id;
        let entry = FactEntry::new(fact);
        facts.insert(id, entry);

        Ok(id)
    }

    /// 获取事实
    pub fn get_fact(&self, id: FactId) -> Option<Arc<Fact>> {
        let facts = self.facts.read();
        facts.get(&id).map(|entry| entry.clone_fact())
    }

    /// 获取事实引用（不增加引用计数）
    pub fn peek_fact(&self, id: FactId) -> Option<Arc<Fact>> {
        self.get_fact(id)
    }

    /// 增加引用计数
    pub fn retain(&self, id: FactId) -> Result<(), NetworkError> {
        let facts = self.facts.read();
        if let Some(entry) = facts.get(&id) {
            entry.retain();
            Ok(())
        } else {
            Err(NetworkError::FactNotFound(id.as_u64()))
        }
    }

    /// 释放事实（引用计数减一）
    ///
    /// 当引用计数归零时，自动从工作内存删除
    /// 返回是否已删除（引用计数归零）
    pub fn release(&self, id: FactId) -> Result<bool, NetworkError> {
        let mut facts = self.facts.write();

        // 先检查事实是否存在并释放引用计数
        let should_remove = if let Some(entry) = facts.get(&id) {
            let new_count = entry.release();
            new_count == 0
        } else {
            return Err(NetworkError::FactNotFound(id.as_u64()));
        };

        // 如果需要删除，在写锁保护下删除
        if should_remove {
            facts.remove(&id);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// 强制删除事实（不管引用计数）
    pub fn remove(&self, id: FactId) -> Option<Arc<Fact>> {
        let mut facts = self.facts.write();
        facts.remove(&id).map(|entry| entry.fact)
    }

    /// 获取当前事实数量
    pub fn len(&self) -> usize {
        let facts = self.facts.read();
        facts.len()
    }

    /// 是否为空
    pub fn is_empty(&self) -> bool {
        let facts = self.facts.read();
        facts.is_empty()
    }

    /// 获取指定事实的引用计数
    pub fn ref_count(&self, id: FactId) -> Option<usize> {
        let facts = self.facts.read();
        facts.get(&id).map(|entry| entry.ref_count())
    }

    /// 清空所有事实
    pub fn clear(&self) {
        let mut facts = self.facts.write();
        facts.clear();
    }

    /// 获取所有事实ID
    pub fn fact_ids(&self) -> Vec<FactId> {
        let facts = self.facts.read();
        facts.keys().cloned().collect()
    }

    /// 获取事实数量统计
    pub fn stats(&self) -> MemoryStats {
        let facts = self.facts.read();
        MemoryStats {
            total_facts: facts.len(),
            max_facts: self.max_facts,
            total_refs: facts.values().map(|e| e.ref_count()).sum(),
        }
    }
}

impl Default for WorkingMemory {
    fn default() -> Self {
        Self::new()
    }
}

/// 内存统计信息
#[derive(Debug, Clone, Copy)]
pub struct MemoryStats {
    /// 总事实数量
    pub total_facts: usize,
    /// 最大容量
    pub max_facts: usize,
    /// 总引用数
    pub total_refs: usize,
}

impl MemoryStats {
    /// 获取使用率
    pub fn usage_rate(&self) -> f64 {
        if self.max_facts == 0 {
            return 0.0;
        }
        self.total_facts as f64 / self.max_facts as f64
    }

    /// 获取平均引用数
    pub fn avg_refs_per_fact(&self) -> f64 {
        if self.total_facts == 0 {
            return 0.0;
        }
        self.total_refs as f64 / self.total_facts as f64
    }
}

/// 事实对象池（减少分配开销）
///
/// 使用对象池复用事实对象，减少内存分配
pub struct FactPool {
    /// 预分配的事实对象缓存
    cache: RwLock<Vec<Fact>>,
    /// 缓存大小限制
    capacity: usize,
}

impl FactPool {
    /// 默认缓存大小
    pub const DEFAULT_CAPACITY: usize = 100;

    /// 创建新的事实对象池
    pub fn new() -> Self {
        Self::with_capacity(Self::DEFAULT_CAPACITY)
    }

    /// 创建指定容量的对象池
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            cache: RwLock::new(Vec::with_capacity(capacity)),
            capacity,
        }
    }

    /// 分配事实对象
    ///
    /// 优先从缓存获取，缓存为空则创建新对象
    pub fn allocate(&self, fact_type: impl Into<String>) -> Fact {
        let mut cache = self.cache.write();

        if let Some(mut fact) = cache.pop() {
            // 复用缓存的对象
            fact.id = FactId::new();
            fact.fact_type = fact_type.into();
            fact.attributes.clear();
            fact
        } else {
            // 创建新对象
            Fact::new(fact_type)
        }
    }

    /// 回收事实对象
    ///
    /// 如果缓存未满，将对象放回缓存
    pub fn recycle(&self, fact: Fact) {
        let mut cache = self.cache.write();
        if cache.len() < self.capacity {
            cache.push(fact);
        }
    }

    /// 获取缓存大小
    pub fn cache_size(&self) -> usize {
        let cache = self.cache.read();
        cache.len()
    }

    /// 清空缓存
    pub fn clear(&self) {
        let mut cache = self.cache.write();
        cache.clear();
    }
}

impl Default for FactPool {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_working_memory_insert_and_get() {
        let wm = WorkingMemory::new();
        let fact = Fact::new("test").with_attribute("key", "value");
        let id = fact.id;

        wm.insert(fact.clone()).unwrap();
        assert_eq!(wm.len(), 1);

        let retrieved = wm.get_fact(id);
        assert!(retrieved.is_some());
        assert_eq!(retrieved.unwrap().fact_type, "test");
    }

    #[test]
    fn test_working_memory_ref_counting() {
        let wm = WorkingMemory::new();
        let fact = Fact::new("test");
        let id = fact.id;

        wm.insert(fact).unwrap();
        assert_eq!(wm.ref_count(id), Some(1));

        // 增加引用
        wm.retain(id).unwrap();
        assert_eq!(wm.ref_count(id), Some(2));

        // 释放引用
        let removed = wm.release(id).unwrap();
        assert!(!removed);
        assert_eq!(wm.ref_count(id), Some(1));

        // 释放最后一个引用
        let removed = wm.release(id).unwrap();
        assert!(removed);
        assert_eq!(wm.len(), 0);
    }

    #[test]
    fn test_working_memory_fact_not_found() {
        let wm = WorkingMemory::new();
        let result = wm.retain(FactId::from_u64(999));
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            NetworkError::FactNotFound(999)
        ));
    }

    #[test]
    fn test_working_memory_capacity_limit() {
        let wm = WorkingMemory::with_capacity(2);

        wm.insert(Fact::new("fact1")).unwrap();
        wm.insert(Fact::new("fact2")).unwrap();

        // 超过容量限制
        let result = wm.insert(Fact::new("fact3"));
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            NetworkError::FactLimitExceeded { .. }
        ));
    }

    #[test]
    fn test_working_memory_stats() {
        let wm = WorkingMemory::new();
        let fact1 = Fact::new("type1");
        let fact2 = Fact::new("type2");

        wm.insert(fact1.clone()).unwrap();
        wm.insert(fact2.clone()).unwrap();
        wm.retain(fact1.id).unwrap();

        let stats = wm.stats();
        assert_eq!(stats.total_facts, 2);
        assert_eq!(stats.total_refs, 3); // fact1: 2, fact2: 1
        assert_eq!(stats.avg_refs_per_fact(), 1.5);
    }

    #[test]
    fn test_working_memory_clear() {
        let wm = WorkingMemory::new();
        wm.insert(Fact::new("test1")).unwrap();
        wm.insert(Fact::new("test2")).unwrap();

        assert_eq!(wm.len(), 2);
        wm.clear();
        assert_eq!(wm.len(), 0);
    }

    #[test]
    fn test_fact_pool_allocate() {
        let pool = FactPool::with_capacity(10);

        // 分配新对象
        let fact1 = pool.allocate("type1");
        assert_eq!(fact1.fact_type, "type1");

        // 回收对象
        pool.recycle(fact1);
        assert_eq!(pool.cache_size(), 1);

        // 再次分配（应复用缓存）
        let fact2 = pool.allocate("type2");
        assert_eq!(fact2.fact_type, "type2");
        assert_eq!(pool.cache_size(), 0);
    }

    #[test]
    fn test_fact_pool_capacity() {
        let pool = FactPool::with_capacity(2);

        // 超过容量的回收应被丢弃
        pool.recycle(Fact::new("test1"));
        pool.recycle(Fact::new("test2"));
        pool.recycle(Fact::new("test3")); // 应被丢弃

        assert_eq!(pool.cache_size(), 2);
    }
}
