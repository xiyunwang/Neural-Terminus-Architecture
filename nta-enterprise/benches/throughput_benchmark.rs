// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! 吞吐量基准测试
//!
//! 测试规则引擎在不同负载下的吞吐量表现

use criterion::{criterion_group, criterion_main, Criterion, Throughput};
use nta_enterprise::rule_engine::{Action, EvaluationResult, Rule, RuleEngine};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::runtime::Runtime;
use tokio::task::JoinSet;

use nta_core_sdk::shared_types::{
    ActionComponent, ComponentMetadata, ComponentType, NTAAction, SemanticFingerprint,
};
use std::collections::BTreeMap;
use uuid::Uuid;

/// 验证结果
#[derive(Debug, Clone)]
pub struct ValidationResult {
    pub success: bool,
    pub requests_processed: u64,
    pub duration: Duration,
    pub requests_per_second: f64,
}

/// 测试验证器
pub struct TestValidator {
    engine: Arc<Mutex<RuleEngine>>,
}

impl TestValidator {
    /// 创建新的测试验证器
    pub fn new(engine: RuleEngine) -> Self {
        Self {
            engine: Arc::new(Mutex::new(engine)),
        }
    }

    /// 验证单个动作
    pub fn validate(&self, action: &NTAAction) -> ValidationResult {
        let start = Instant::now();
        let mut engine = self.engine.lock().unwrap();
        let _result = engine.evaluate(action);
        let duration = start.elapsed();

        ValidationResult {
            success: true,
            requests_processed: 1,
            duration,
            requests_per_second: 1.0 / duration.as_secs_f64(),
        }
    }

    /// 批量验证
    pub fn validate_batch(&self, actions: &[NTAAction]) -> ValidationResult {
        let start = Instant::now();
        let mut engine = self.engine.lock().unwrap();
        let count = actions.len() as u64;

        for action in actions {
            let _result = engine.evaluate(action);
        }

        let duration = start.elapsed();
        let rps = count as f64 / duration.as_secs_f64();

        ValidationResult {
            success: true,
            requests_processed: count,
            duration,
            requests_per_second: rps,
        }
    }
}

/// 创建测试动作
fn create_test_action(id: u64) -> NTAAction {
    NTAAction::new(
        Uuid::from_u128(id as u128),
        1234567890,
        Uuid::from_u128(1000 + id as u128),
        vec![ActionComponent {
            component_id: 0,
            component_type: ComponentType::FileDelete {
                path: std::path::PathBuf::from("/etc/passwd"),
                recursive: false,
                permanent: false,
            },
            parameters: BTreeMap::new(),
            metadata: ComponentMetadata::default(),
            risk_indicators: Vec::new(),
        }],
        SemanticFingerprint::new([0u8; 32], vec![0.0; 384], 0.85).unwrap(),
    )
}

/// 创建测试验证器
fn create_test_validator() -> TestValidator {
    let engine = create_test_engine(100);
    TestValidator::new(engine)
}

/// 创建测试规则引擎
fn create_test_engine(rule_count: usize) -> RuleEngine {
    let mut engine = RuleEngine::new();

    let rules: Vec<Rule> = (0..rule_count)
        .map(|i| {
            Rule::builder(format!("BENCH-RULE-{}", i), format!("Benchmark Rule {}", i))
                .priority((i % 100) as u8)
                .action(Action::Pass)
                .build()
        })
        .collect();

    engine.load_rules(rules).unwrap();
    engine
}

/// 单线程吞吐量基准测试
fn bench_single_thread_throughput(c: &mut Criterion) {
    let validator = create_test_validator();
    let action = create_test_action(1);

    let mut group = c.benchmark_group("single_thread_throughput");
    group.throughput(Throughput::Elements(1));
    group.measurement_time(Duration::from_secs(10));

    group.bench_function("requests_per_sec", |b| {
        b.iter(|| {
            let _result = validator.validate(&action);
        });
    });

    group.finish();
}

/// 批量吞吐量基准测试
fn bench_batch_throughput(c: &mut Criterion) {
    let validator = create_test_validator();

    let mut group = c.benchmark_group("batch_throughput");
    group.measurement_time(Duration::from_secs(10));

    for batch_size in [10, 50, 100, 500] {
        let actions: Vec<NTAAction> = (0..batch_size).map(create_test_action).collect();
        group.throughput(Throughput::Elements(batch_size as u64));

        group.bench_function(format!("batch_{}", batch_size), |b| {
            b.iter(|| {
                let _result = validator.validate_batch(&actions);
            });
        });
    }

    group.finish();
}

/// 并发吞吐量基准测试
fn bench_concurrent_throughput(c: &mut Criterion) {
    let mut group = c.benchmark_group("concurrent_throughput");
    group.measurement_time(Duration::from_secs(10));

    for thread_count in [2, 4, 8, 16] {
        group.throughput(Throughput::Elements(thread_count as u64));

        group.bench_function(format!("threads_{}", thread_count), |b| {
            b.iter_custom(|iters| {
                let validator = Arc::new(create_test_validator());
                let start = Instant::now();

                let handles: Vec<_> = (0..thread_count)
                    .map(|thread_id| {
                        let validator = Arc::clone(&validator);
                        std::thread::spawn(move || {
                            let per_thread = iters / thread_count as u64;
                            for i in 0..per_thread {
                                let action = create_test_action(thread_id as u64 * per_thread + i);
                                let _result = validator.validate(&action);
                            }
                        })
                    })
                    .collect();

                for handle in handles {
                    handle.join().unwrap();
                }

                start.elapsed()
            });
        });
    }

    group.finish();
}

/// 规则引擎规模吞吐量基准测试
fn bench_rule_engine_throughput(c: &mut Criterion) {
    let mut group = c.benchmark_group("rule_engine_throughput");
    group.measurement_time(Duration::from_secs(10));

    for rule_count in [10, 100, 1000, 5000] {
        let engine = create_test_engine(rule_count);
        let validator = TestValidator::new(engine);
        let action = create_test_action(1);

        group.throughput(Throughput::Elements(1));
        group.bench_function(format!("rules_{}", rule_count), |b| {
            b.iter(|| {
                let _result = validator.validate(&action);
            });
        });
    }

    group.finish();
}

/// 端到端吞吐量测试（异步）
#[tokio::test]
async fn test_end_to_end_throughput() {
    const CONCURRENT_TASKS: usize = 4;
    const TEST_DURATION_SECS: u64 = 10;
    const MIN_REQ_PER_SEC: f64 = 1000.0;

    let validator = Arc::new(create_test_validator());
    let start = Instant::now();
    let total_requests = Arc::new(std::sync::atomic::AtomicU64::new(0));

    let mut handles = Vec::new();

    for task_id in 0..CONCURRENT_TASKS {
        let validator = Arc::clone(&validator);
        let total_requests = Arc::clone(&total_requests);
        let task_start = start;

        let handle = tokio::spawn(async move {
            let mut local_count = 0u64;
            let mut request_id = task_id as u64;

            while task_start.elapsed() < Duration::from_secs(TEST_DURATION_SECS) {
                let action = create_test_action(request_id);
                let _result = validator.validate(&action);
                local_count += 1;
                request_id += CONCURRENT_TASKS as u64;
            }

            total_requests.fetch_add(local_count, std::sync::atomic::Ordering::Relaxed);
        });

        handles.push(handle);
    }

    for handle in handles {
        handle.await.unwrap();
    }

    let total = total_requests.load(std::sync::atomic::Ordering::Relaxed);
    let duration = start.elapsed();
    let rps = total as f64 / duration.as_secs_f64();

    println!(
        "End-to-end throughput: {} requests in {:?} = {:.2} req/sec",
        total, duration, rps
    );

    assert!(
        rps > MIN_REQ_PER_SEC,
        "Throughput {} req/sec is below minimum {} req/sec",
        rps,
        MIN_REQ_PER_SEC
    );
}

/// 并发QPS测试
#[tokio::test]
async fn test_concurrent_qps() {
    const CONCURRENCY: usize = 100;
    const TEST_DURATION_SECS: u64 = 10;
    const MIN_QPS: f64 = 1000.0;

    let validator = Arc::new(create_test_validator());
    let start = Instant::now();
    let total_requests = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let (tx, _rx) = tokio::sync::broadcast::channel(1);

    let mut join_set = JoinSet::new();

    for worker_id in 0..CONCURRENCY {
        let validator = Arc::clone(&validator);
        let total_requests = Arc::clone(&total_requests);
        let mut rx = tx.subscribe();
        let worker_start = start;

        join_set.spawn(async move {
            let mut local_count = 0u64;
            let mut request_id = worker_id as u64;

            loop {
                tokio::select! {
                    _ = rx.recv() => break,
                    _ = tokio::time::sleep(Duration::from_nanos(1)) => {
                        if worker_start.elapsed() >= Duration::from_secs(TEST_DURATION_SECS) {
                            break;
                        }
                        let action = create_test_action(request_id);
                        let _result = validator.validate(&action);
                        local_count += 1;
                        request_id += CONCURRENCY as u64;
                    }
                }
            }

            total_requests.fetch_add(local_count, std::sync::atomic::Ordering::Relaxed);
        });
    }

    // Wait for test duration
    tokio::time::sleep(Duration::from_secs(TEST_DURATION_SECS)).await;
    let _ = tx.send(());

    while let Some(result) = join_set.join_next().await {
        result.unwrap();
    }

    let total = total_requests.load(std::sync::atomic::Ordering::Relaxed);
    let duration = start.elapsed();
    let qps = total as f64 / duration.as_secs_f64();

    println!(
        "Concurrent QPS: {} requests in {:?} = {:.2} QPS",
        total, duration, qps
    );

    assert!(
        qps > MIN_QPS,
        "QPS {} is below minimum {} QPS",
        qps,
        MIN_QPS
    );
}

/// 突发吞吐量测试
#[tokio::test]
async fn test_burst_throughput() {
    const BURST_SIZE: usize = 10000;
    const MIN_REQ_PER_SEC: f64 = 5000.0;

    let validator = Arc::new(create_test_validator());
    let start = Instant::now();

    let mut join_set = JoinSet::new();

    for batch_id in 0..10 {
        let validator = Arc::clone(&validator);
        let start_idx = batch_id * (BURST_SIZE / 10);
        let end_idx = start_idx + (BURST_SIZE / 10);

        join_set.spawn(async move {
            let actions: Vec<_> = (start_idx..end_idx)
                .map(|i| create_test_action(i as u64))
                .collect();
            validator.validate_batch(&actions);
        });
    }

    while let Some(result) = join_set.join_next().await {
        result.unwrap();
    }

    let duration = start.elapsed();
    let rps = BURST_SIZE as f64 / duration.as_secs_f64();

    println!(
        "Burst throughput: {} requests in {:?} = {:.2} req/sec",
        BURST_SIZE, duration, rps
    );

    assert!(
        rps > MIN_REQ_PER_SEC,
        "Burst throughput {} req/sec is below minimum {} req/sec",
        rps,
        MIN_REQ_PER_SEC
    );
}

/// 持续吞吐量测试（同步）
#[test]
fn test_sustained_throughput() {
    const TEST_DURATION_SECS: u64 = 60;
    const REPORT_INTERVAL_SECS: u64 = 10;

    let validator = create_test_validator();
    let start = Instant::now();
    let mut request_id = 0u64;
    let mut last_report = start;
    let mut requests_since_last_report = 0u64;

    println!(
        "Starting sustained throughput test for {} seconds",
        TEST_DURATION_SECS
    );

    while start.elapsed() < Duration::from_secs(TEST_DURATION_SECS) {
        let action = create_test_action(request_id);
        let _result = validator.validate(&action);
        request_id += 1;
        requests_since_last_report += 1;

        // Report every 10 seconds
        if last_report.elapsed() >= Duration::from_secs(REPORT_INTERVAL_SECS) {
            let interval_rps =
                requests_since_last_report as f64 / last_report.elapsed().as_secs_f64();
            let total_rps = request_id as f64 / start.elapsed().as_secs_f64();

            println!(
                "[{}s] Interval RPS: {:.2}, Total RPS: {:.2}, Total requests: {}",
                start.elapsed().as_secs(),
                interval_rps,
                total_rps,
                request_id
            );

            last_report = Instant::now();
            requests_since_last_report = 0;
        }
    }

    let total_duration = start.elapsed();
    let total_rps = request_id as f64 / total_duration.as_secs_f64();

    println!(
        "Sustained throughput test complete: {} requests in {:?} = {:.2} req/sec average",
        request_id, total_duration, total_rps
    );
}

criterion_group!(
    benches,
    bench_single_thread_throughput,
    bench_batch_throughput,
    bench_concurrent_throughput,
    bench_rule_engine_throughput
);
criterion_main!(benches);
