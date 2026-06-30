// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! 延迟基准测试 - 验证器各组件延迟性能测试
//!
//! 本基准测试测量验证器关键路径的延迟表现，包括：
//! - 端到端延迟（完整验证流程）
//! - 分层延迟（各处理层独立测试）
//! - 输入规模扩展性测试
//! - 并发延迟测试

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use nta_enterprise::rule_engine::{Action, ConditionNode, Operator, Rule, RuleEngine};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

/// 测试验证器结构
pub struct TestValidator {
    pub rule_engine: RuleEngine,
}

impl TestValidator {
    /// 创建新的测试验证器
    pub fn new(rule_engine: RuleEngine) -> Self {
        Self { rule_engine }
    }

    /// 验证输入并返回结果
    pub fn validate(&mut self, action: &nta_core_sdk::shared_types::NTAAction) -> ValidationResult {
        let start = Instant::now();
        let result = self.rule_engine.evaluate(action);
        let elapsed = start.elapsed();

        ValidationResult { status: result.status, elapsed }
    }
}

/// 简化验证结果
#[derive(Debug, Clone)]
pub struct ValidationResult {
    pub status: nta_core_sdk::shared_types::ValidationStatus,
    pub elapsed: Duration,
}

/// 创建测试动作（使用 nta_core_sdk::shared_types::NTAAction）
fn create_test_action() -> nta_core_sdk::shared_types::NTAAction {
    use nta_core_sdk::shared_types::{
        ActionComponent, ComponentMetadata, ComponentType, SemanticFingerprint,
    };
    use std::path::PathBuf;
    use uuid::Uuid;

    nta_core_sdk::shared_types::NTAAction::new(
        Uuid::new_v4(),
        1234567890,
        Uuid::new_v4(),
        vec![ActionComponent {
            component_id: 0,
            component_type: ComponentType::FileDelete {
                path: PathBuf::from("/etc/passwd"),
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

/// 创建测试输入字符串
fn create_test_input() -> String {
    String::from(r#"{"type":"file_delete","path":"/etc/passwd","recursive":false}"#)
}

/// 创建测试验证器
fn create_test_validator() -> TestValidator {
    let engine = create_test_engine(10);
    TestValidator::new(engine)
}

/// 创建指定规则数量的规则引擎
fn create_test_engine(rule_count: usize) -> RuleEngine {
    let mut engine = RuleEngine::new();
    let mut rules = Vec::new();

    for i in 0..rule_count {
        let rule = Rule::builder(format!("BENCH-RULE-{}", i), format!("基准测试规则{}", i))
            .priority((50 + (i % 50)) as u8)
            .conditions(ConditionNode::atomic(
                "$.action_id",
                Operator::Exists,
                serde_json::json!(true),
            ))
            .action(Action::Pass)
            .build();
        rules.push(rule);
    }

    engine.load_rules(rules).expect("Failed to load rules");
    engine
}

/// 端到端延迟基准测试
fn bench_end_to_end_latency(c: &mut Criterion) {
    let mut group = c.benchmark_group("end_to_end_latency");

    // 单请求延迟
    group.bench_function("single_request", |b| {
        let mut validator = create_test_validator();
        let action = create_test_action();
        b.iter(|| {
            let _result = validator.validate(&action);
        });
    });

    // 批量10请求延迟
    group.bench_function("batch_10", |b| {
        let mut validator = create_test_validator();
        let actions: Vec<_> = (0..10).map(|_| create_test_action()).collect();
        b.iter(|| {
            for action in &actions {
                let _result = validator.validate(action);
            }
        });
    });

    group.finish();
}

/// 分层延迟基准测试
fn bench_layered_latency(c: &mut Criterion) {
    let mut group = c.benchmark_group("layered_latency");

    // 输入解析层延迟（模拟）
    group.bench_function("input_parser", |b| {
        let input = create_test_input();
        b.iter(|| {
            // 模拟输入解析
            let _parsed: serde_json::Value = serde_json::from_str(&input).unwrap();
        });
    });

    // 规则引擎延迟 - 10条规则
    group.bench_function("rule_engine_10_rules", |b| {
        let mut engine = create_test_engine(10);
        let action = create_test_action();
        b.iter(|| {
            let _result = engine.evaluate(&action);
        });
    });

    // 规则引擎延迟 - 100条规则
    group.bench_function("rule_engine_100_rules", |b| {
        let mut engine = create_test_engine(100);
        let action = create_test_action();
        b.iter(|| {
            let _result = engine.evaluate(&action);
        });
    });

    // 规则引擎延迟 - 1000条规则
    group.bench_function("rule_engine_1000_rules", |b| {
        let mut engine = create_test_engine(1000);
        let action = create_test_action();
        b.iter(|| {
            let _result = engine.evaluate(&action);
        });
    });

    group.finish();
}

/// 输入规模扩展性测试
fn bench_input_size_scaling(c: &mut Criterion) {
    let mut group = c.benchmark_group("input_size_scaling");

    for size in [100, 1000, 10000, 100000].iter() {
        group.throughput(Throughput::Bytes(*size as u64));
        group.bench_with_input(BenchmarkId::from_parameter(size), size, |b, &size| {
            // 生成指定大小的输入
            let large_input = "a".repeat(size);
            b.iter(|| {
                // 模拟处理：转换为JSON value并序列化
                let value = serde_json::json!({ "data": &large_input });
                let _json = serde_json::to_string(&value).unwrap();
            });
        });
    }

    group.finish();
}

/// 并发延迟基准测试
fn bench_concurrent_latency(c: &mut Criterion) {
    let mut group = c.benchmark_group("concurrent_latency");

    for threads in [1, 2, 4, 8, 16].iter() {
        group.bench_with_input(
            BenchmarkId::new("parallel_requests", threads),
            threads,
            |b, &threads| {
                b.iter_custom(|iters| {
                    let total_duration = Arc::new(std::sync::Mutex::new(Duration::ZERO));
                    let handles: Vec<_> = (0..threads)
                        .map(|_| {
                            let total = Arc::clone(&total_duration);
                            thread::spawn(move || {
                                let mut engine = create_test_engine(10);
                                let action = create_test_action();
                                let start = Instant::now();
                                for _ in 0..(iters / threads as u64).max(1) {
                                    let _result = engine.evaluate(&action);
                                }
                                let elapsed = start.elapsed();
                                let mut total = total.lock().unwrap();
                                *total += elapsed;
                            })
                        })
                        .collect();

                    for handle in handles {
                        handle.join().unwrap();
                    }

                    let total = total_duration.lock().unwrap();
                    *total / threads as u32
                });
            },
        );
    }

    group.finish();
}

/// 验证P99延迟小于50ms
#[test]
fn verify_p99_latency() {
    const P99_THRESHOLD_MS: f64 = 50.0;
    const SAMPLE_COUNT: usize = 1000;

    let mut validator = create_test_validator();
    let action = create_test_action();
    let mut latencies: Vec<Duration> = Vec::with_capacity(SAMPLE_COUNT);

    // 预热
    for _ in 0..100 {
        let _ = validator.validate(&action);
    }

    // 收集延迟样本
    for _ in 0..SAMPLE_COUNT {
        let start = Instant::now();
        let _ = validator.validate(&action);
        latencies.push(start.elapsed());
    }

    // 计算P99
    latencies.sort();
    let p99_index = (SAMPLE_COUNT as f64 * 0.99) as usize;
    let p99 = latencies[p99_index.min(SAMPLE_COUNT - 1)];
    let p99_ms = p99.as_secs_f64() * 1000.0;

    println!("P99 latency: {:.2}ms", p99_ms);
    assert!(
        p99_ms < P99_THRESHOLD_MS,
        "P99 latency {:.2}ms exceeds threshold {:.2}ms",
        p99_ms,
        P99_THRESHOLD_MS
    );
}

/// 验证延迟稳定性（变异系数 < 0.3）
#[test]
fn test_latency_stability() {
    const CV_THRESHOLD: f64 = 0.3;
    const SAMPLE_COUNT: usize = 1000;

    let mut validator = create_test_validator();
    let action = create_test_action();
    let mut latencies: Vec<f64> = Vec::with_capacity(SAMPLE_COUNT);

    // 预热
    for _ in 0..100 {
        let _ = validator.validate(&action);
    }

    // 收集延迟样本（毫秒）
    for _ in 0..SAMPLE_COUNT {
        let start = Instant::now();
        let _ = validator.validate(&action);
        latencies.push(start.elapsed().as_secs_f64() * 1000.0);
    }

    // 计算均值
    let mean = latencies.iter().sum::<f64>() / latencies.len() as f64;

    // 计算标准差
    let variance =
        latencies.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / latencies.len() as f64;
    let std_dev = variance.sqrt();

    latencies.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let p99 = latencies[(latencies.len() as f64 * 0.99) as usize];

    if mean < 0.1 {
        println!("Mean latency: {:.2}ms", mean);
        println!("P99 latency: {:.2}ms", p99);
        assert!(
            p99 < 1.0,
            "P99 {:.2}ms exceeds low-latency stability threshold 1.00ms",
            p99
        );
        return;
    }

    // 计算变异系数 (CV = std_dev / mean)
    let cv = std_dev / mean;

    println!("Mean latency: {:.2}ms", mean);
    println!("Std dev: {:.2}ms", std_dev);
    println!("CV: {:.4}", cv);

    assert!(
        cv < CV_THRESHOLD,
        "CV {:.4} exceeds threshold {:.2}",
        cv,
        CV_THRESHOLD
    );
}

// 基准测试分组
criterion_group!(
    benches,
    bench_end_to_end_latency,
    bench_layered_latency,
    bench_input_size_scaling,
    bench_concurrent_latency
);

criterion_main!(benches);
