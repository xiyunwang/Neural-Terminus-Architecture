// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! 批量写入优化模块
//!
//! 本模块提供审计日志的批量写入优化，支持自动刷盘和超时触发。

use std::sync::Arc;
use std::time::{Duration, Instant};

use super::audit_store::AuditStore;
use super::error::PersistenceResult;
use nta_core_sdk::shared_types::NTAAuditLog;

/// 审计日志批量写入器
///
/// 批量写入器将多条日志缓存在内存中，当满足以下条件时自动刷盘：
/// 1. 缓冲区达到最大批次大小
/// 2. 距离上次刷盘超过刷新间隔
/// 3. 显式调用`flush()`方法
/// 4. Drop时自动刷盘
#[derive(Debug)]
pub struct AuditBatchWriter {
    store: Arc<AuditStore>,
    buffer: Vec<NTAAuditLog>,
    flush_interval: Duration,
    max_batch_size: usize,
    last_flush: Instant,
}

impl AuditBatchWriter {
    /// 创建新的批量写入器
    ///
    /// # 参数
    /// - `store`: 审计日志存储
    /// - `max_batch_size`: 最大批次大小（默认100）
    /// - `flush_interval`: 刷新间隔（默认100ms）
    pub fn new(store: Arc<AuditStore>, max_batch_size: usize, flush_interval: Duration) -> Self {
        Self {
            store,
            buffer: Vec::with_capacity(max_batch_size),
            flush_interval,
            max_batch_size,
            last_flush: Instant::now(),
        }
    }

    /// 使用默认配置创建批量写入器
    ///
    /// 默认配置：
    /// - 最大批次大小：100
    /// - 刷新间隔：100ms
    pub fn with_defaults(store: Arc<AuditStore>) -> Self {
        Self::new(store, 100, Duration::from_millis(100))
    }

    /// 添加日志到缓冲区
    ///
    /// 如果缓冲区满或超过刷新间隔，会自动触发刷盘。
    ///
    /// # 参数
    /// - `log`: 审计日志
    pub fn append(&mut self, log: NTAAuditLog) -> PersistenceResult<()> {
        self.buffer.push(log);

        // 触发条件：缓冲区满 或 超时
        if self.buffer.len() >= self.max_batch_size
            || self.last_flush.elapsed() >= self.flush_interval
        {
            self.flush()?;
        }

        Ok(())
    }

    /// 强制刷盘
    ///
    /// 将缓冲区中的所有日志写入数据库。
    pub fn flush(&mut self) -> PersistenceResult<()> {
        if self.buffer.is_empty() {
            return Ok(());
        }

        self.store.write_batch(&self.buffer)?;
        self.buffer.clear();
        self.last_flush = Instant::now();

        Ok(())
    }

    /// 获取缓冲区当前大小
    pub fn buffer_size(&self) -> usize {
        self.buffer.len()
    }

    /// 检查缓冲区是否为空
    pub fn is_empty(&self) -> bool {
        self.buffer.is_empty()
    }

    /// 获取最大批次大小
    pub fn max_batch_size(&self) -> usize {
        self.max_batch_size
    }

    /// 获取刷新间隔
    pub fn flush_interval(&self) -> Duration {
        self.flush_interval
    }

    /// 设置最大批次大小
    pub fn set_max_batch_size(&mut self, size: usize) {
        self.max_batch_size = size;
        self.buffer.reserve(size);
    }

    /// 设置刷新间隔
    pub fn set_flush_interval(&mut self, interval: Duration) {
        self.flush_interval = interval;
    }

    /// 获取距离上次刷盘的时间
    pub fn elapsed_since_flush(&self) -> Duration {
        self.last_flush.elapsed()
    }
}

impl Drop for AuditBatchWriter {
    fn drop(&mut self) {
        // 确保所有日志写入
        if let Err(e) = self.flush() {
            tracing::error!(error = %e, "批量写入器刷盘失败");
        }
    }
}

/// 批量写入配置
#[derive(Debug, Clone, Copy)]
pub struct BatchConfig {
    /// 最大批次大小
    pub max_batch_size: usize,
    /// 刷新间隔（毫秒）
    pub flush_interval_ms: u64,
    /// 是否启用WAL检查点
    pub enable_wal_checkpoint: bool,
    /// WAL检查点触发阈值（每N条日志）
    pub wal_checkpoint_interval: usize,
}

impl Default for BatchConfig {
    fn default() -> Self {
        Self {
            max_batch_size: 100,
            flush_interval_ms: 100,
            enable_wal_checkpoint: true,
            wal_checkpoint_interval: 100,
        }
    }
}

impl BatchConfig {
    /// 高性能模式配置
    ///
    /// 适用于高吞吐场景，会增加一定的数据丢失风险。
    pub fn high_throughput() -> Self {
        Self {
            max_batch_size: 500,
            flush_interval_ms: 50,
            enable_wal_checkpoint: true,
            wal_checkpoint_interval: 500,
        }
    }

    /// 高安全模式配置
    ///
    /// 适用于安全关键场景，确保数据不丢失。
    pub fn high_safety() -> Self {
        Self {
            max_batch_size: 10,
            flush_interval_ms: 10,
            enable_wal_checkpoint: true,
            wal_checkpoint_interval: 10,
        }
    }

    /// 转换为Duration
    pub fn flush_interval(&self) -> Duration {
        Duration::from_millis(self.flush_interval_ms)
    }
}

/// 批量写入统计
#[derive(Debug, Clone, Default)]
pub struct BatchStats {
    /// 总写入日志数
    pub total_logs_written: u64,
    /// 总刷盘次数
    pub total_flushes: u64,
    /// 平均批次大小
    pub avg_batch_size: f64,
    /// 最后刷盘时间
    pub last_flush_time: Option<Instant>,
}

/// 带统计功能的批量写入器
#[derive(Debug)]
pub struct InstrumentedBatchWriter {
    inner: AuditBatchWriter,
    stats: BatchStats,
}

impl InstrumentedBatchWriter {
    /// 创建新的带统计批量写入器
    pub fn new(store: Arc<AuditStore>, max_batch_size: usize, flush_interval: Duration) -> Self {
        Self {
            inner: AuditBatchWriter::new(store, max_batch_size, flush_interval),
            stats: BatchStats::default(),
        }
    }

    /// 添加日志
    pub fn append(&mut self, log: NTAAuditLog) -> PersistenceResult<()> {
        self.inner.append(log)?;
        self.update_stats();
        Ok(())
    }

    /// 强制刷盘
    pub fn flush(&mut self) -> PersistenceResult<()> {
        let batch_size = self.inner.buffer_size();
        self.inner.flush()?;

        self.stats.total_logs_written += batch_size as u64;
        self.stats.total_flushes += 1;
        self.stats.last_flush_time = Some(Instant::now());

        // 更新平均批次大小
        if self.stats.total_flushes > 0 {
            self.stats.avg_batch_size =
                self.stats.total_logs_written as f64 / self.stats.total_flushes as f64;
        }

        Ok(())
    }

    /// 获取统计信息
    pub fn stats(&self) -> &BatchStats {
        &self.stats
    }

    /// 获取缓冲区大小
    pub fn buffer_size(&self) -> usize {
        self.inner.buffer_size()
    }

    fn update_stats(&mut self) {
        // 可以在这里添加更多实时统计
    }
}

impl Drop for InstrumentedBatchWriter {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persistence::db::{DatabaseManager, DbConfig};
    use nta_core_sdk::shared_types::{
        CredentialSubject, DecisionSummary, NTAAuditLog, Proof, RequestSummary,
    };
    use std::env::temp_dir;
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn create_test_db() -> (Arc<AuditStore>, String) {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);

        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let counter = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = temp_dir()
            .join(format!("test_batch_{}_{}.db", timestamp, counter))
            .to_string_lossy()
            .to_string();

        let config = DbConfig {
            path: path.clone(),
            pool_size: 2,
            ..Default::default()
        };

        let db = Arc::new(DatabaseManager::new(config).unwrap());
        db.initialize().unwrap();
        let store = Arc::new(AuditStore::new(db));
        (store, path)
    }

    fn cleanup(path: &str) {
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(format!("{}-wal", path));
        let _ = std::fs::remove_file(format!("{}-shm", path));
    }

    fn create_test_log(id: &str) -> NTAAuditLog {
        let request = RequestSummary::new("action-001", "FileRead", "读取文件", 0.1);
        let decision = DecisionSummary::new("Pass", "正常操作", 0.95);
        let subject = CredentialSubject::new("session-001", request, decision, 15.5);
        let proof = Proof::new(
            "Ed25519Signature2020",
            "2024-01-01T00:00:00Z",
            "did:nta:validator#key-1",
            "base64signature",
        );

        NTAAuditLog::new(
            format!("urn:uuid:{}", id),
            "did:nta:validator:1",
            "2024-01-01T00:00:00Z",
            subject,
            proof,
        )
    }

    #[test]
    fn test_batch_writer_creation() {
        let (store, path) = create_test_db();
        let writer = AuditBatchWriter::with_defaults(store);

        assert_eq!(writer.max_batch_size(), 100);
        assert_eq!(writer.flush_interval(), Duration::from_millis(100));
        assert!(writer.is_empty());

        cleanup(&path);
    }

    #[test]
    fn test_batch_append_and_flush() {
        let (store, path) = create_test_db();
        let mut writer = AuditBatchWriter::new(store, 5, Duration::from_secs(60));

        // 添加4条日志，不应触发刷盘
        for i in 0..4 {
            writer
                .append(create_test_log(&format!("log-{}", i)))
                .unwrap();
        }
        assert_eq!(writer.buffer_size(), 4);

        // 添加第5条，触发刷盘
        writer.append(create_test_log("log-4")).unwrap();
        assert_eq!(writer.buffer_size(), 0);

        cleanup(&path);
    }

    #[test]
    fn test_manual_flush() {
        let (store, path) = create_test_db();
        let mut writer = AuditBatchWriter::with_defaults(store);

        writer.append(create_test_log("log-1")).unwrap();
        writer.append(create_test_log("log-2")).unwrap();
        assert_eq!(writer.buffer_size(), 2);

        writer.flush().unwrap();
        assert_eq!(writer.buffer_size(), 0);

        cleanup(&path);
    }

    #[test]
    fn test_drop_flush() {
        let (store, path) = create_test_db();

        {
            let mut writer = AuditBatchWriter::with_defaults(store.clone());
            writer.append(create_test_log("log-1")).unwrap();
            writer.append(create_test_log("log-2")).unwrap();
            // writer在这里被drop，应该自动刷盘
        }

        // 验证数据已写入
        let criteria = super::super::audit_store::AuditSearchCriteria::new().limit(10);
        let logs = store.search_logs(&criteria).unwrap();
        assert_eq!(logs.len(), 2);

        cleanup(&path);
    }

    #[test]
    fn test_batch_config() {
        let default = BatchConfig::default();
        assert_eq!(default.max_batch_size, 100);
        assert_eq!(default.flush_interval_ms, 100);

        let high_throughput = BatchConfig::high_throughput();
        assert_eq!(high_throughput.max_batch_size, 500);
        assert_eq!(high_throughput.flush_interval_ms, 50);

        let high_safety = BatchConfig::high_safety();
        assert_eq!(high_safety.max_batch_size, 10);
        assert_eq!(high_safety.flush_interval_ms, 10);
    }

    #[test]
    fn test_instrumented_writer() {
        let (store, path) = create_test_db();
        let mut writer = InstrumentedBatchWriter::new(store, 10, Duration::from_secs(60));

        for i in 0..5 {
            writer
                .append(create_test_log(&format!("log-{}", i)))
                .unwrap();
        }

        writer.flush().unwrap();

        let stats = writer.stats();
        assert_eq!(stats.total_logs_written, 5);
        assert_eq!(stats.total_flushes, 1);
        assert_eq!(stats.avg_batch_size, 5.0);

        cleanup(&path);
    }
}
