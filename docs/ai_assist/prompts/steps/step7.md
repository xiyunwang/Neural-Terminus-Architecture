# Step 7: 验证器服务集成 (Validator Service)

## 1. 步骤概览

| 属性 | 值 |
|:---|:---|
| **步骤ID** | STEP-007 |
| **步骤名称** | 验证器服务集成 |
| **目标** | 整合各模块为完整验证器服务 |
| **PDF章节** | 第2.2节 "状态机转换图"、第2.3节 "错误处理与降级流程" |
| **交付位置** | `nta-enterprise/src/validator_service/` |
| **前置依赖** | Step 2,4,5,6 (输入解析器、规则引擎、持久化、IPC) |
| **预计工时** | 8小时 |

## 2. 任务分解

| 任务ID | 前置依赖 | 输入上下文 | 输出交付物 | 技术约束 | 验证标准 | 预计工时 |
|:---|:---|:---|:---|:---|:---|:---|
| SVC-001 | 全部 | PDF p2.2 | `state_machine.rs` 状态机 | 6状态完整 | 状态转换正确 | 1.5h |
| SVC-002 | 全部 | PDF p2.3.1 | `error_handler.rs` 错误处理 | E01-E09完整 | 降级触发正确 | 1.5h |
| SVC-003 | 全部 | PDF p2.3.2 | `degradation.rs` 降级逻辑 | 自动恢复 | 30s探测 | 1h |
| SVC-004 | 全部 | PDF p2.2 | `lifecycle.rs` 生命周期 | 30s启动限制 | 优雅退出 | 1h |
| SVC-005 | 全部 | PDF p2.2 | `metrics.rs` 指标收集 | Prometheus | SLI/SLO完整 | 1h |
| SVC-006 | 全部 | - | `service.rs` 服务整合 | gRPC服务 | 端到端<50ms | 2h |

## 3. 状态机实现

### 3.1 状态定义

```rust
/// 验证器状态
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[repr(u8)]
pub enum ValidatorState {
    /// 初始化中 - 进程启动
    Initializing = 0x01,
    /// 就绪 - 自检通过，等待请求
    Ready = 0x02,
    /// 验证中 - 正在处理请求
    Validating = 0x03,
    /// 执行中 - 验证通过，委托执行
    Executing = 0x04,
    /// 降级模式 - 检测到故障
    Degraded = 0x05,
    /// 已终止 - 优雅退出
    Terminated = 0xFF,
}

/// 状态转换事件
#[derive(Debug, Clone)]
pub enum StateEvent {
    /// 自检完成
    SelfCheckPassed,
    /// 收到验证请求
    ValidationRequestReceived(NTARequest),
    /// 验证完成
    ValidationCompleted(ValidationResult),
    /// 执行完成
    ExecutionCompleted,
    /// 检测到故障
    FaultDetected(FaultType),
    /// 恢复检测成功
    RecoveryDetected,
    /// 收到终止信号
    ShutdownRequested,
    /// 资源清理完成
    CleanupCompleted,
}

/// 故障类型
#[derive(Debug, Clone)]
pub enum FaultType {
    /// 规则引擎故障
    RuleEngineFailure,
    /// 持久化层故障
    PersistenceFailure,
    /// 依赖服务故障
    DependencyFailure(String),
    /// 资源耗尽
    ResourceExhausted,
}
```

### 3.2 状态机实现

```rust
use state_machine_future::{transition, RentToOwn, StateMachineFuture};

/// 验证器状态机
#[derive(StateMachineFuture)]
pub enum ValidatorLifecycle {
    /// 初始化状态
    #[state_machine_future(start, transitions(Ready, Terminated))]
    Initializing {
        config: ValidatorConfig,
        start_time: Instant,
        timeout: Duration,
    },
    
    /// 就绪状态
    #[state_machine_future(transitions(Validating, Degraded, Terminated))]
    Ready {
        components: Arc<ValidatorComponents>,
        heartbeat_interval: Interval,
    },
    
    /// 验证中状态
    #[state_machine_future(transitions(Ready, Executing, Degraded, Terminated))]
    Validating {
        request: NTARequest,
        context: ValidationContext,
        components: Arc<ValidatorComponents>,
        timeout: Instant,
    },
    
    /// 执行中状态
    #[state_machine_future(transitions(Ready, Degraded, Terminated))]
    Executing {
        result: ValidationResult,
        components: Arc<ValidatorComponents>,
    },
    
    /// 降级状态
    #[state_machine_future(transitions(Ready, Terminated))]
    Degraded {
        fault: FaultType,
        recovery_detector: RecoveryDetector,
        components: Arc<ValidatorComponents>,
    },
    
    /// 终止状态
    #[state_machine_future(ready)]
    Terminated(ExitReason),
    
    /// 错误状态
    #[state_machine_future(error)]
    FatalError(ValidatorError),
}

/// 状态机实现
impl PollValidatorLifecycle for ValidatorLifecycle {
    fn poll_initializing<'a>(
        initializing: &'a mut RentToOwn<'a, Initializing>,
    ) -> Poll<AfterInitializing, ValidatorError> {
        // 检查超时
        if initializing.start_time.elapsed() > initializing.timeout {
            return Err(ValidatorError::InitializationTimeout);
        }
        
        // 执行初始化任务
        let components = Arc::new(ValidatorComponents::new(&initializing.config)?);
        
        // 初始化完成，转换到Ready状态
        transition!(Ready {
            components,
            heartbeat_interval: interval(Duration::from_secs(5)),
        })
    }
    
    fn poll_ready<'a>(
        ready: &'a mut RentToOwn<'a, Ready>,
    ) -> Poll<AfterReady, ValidatorError> {
        // 发送心跳
        ready.heartbeat_interval.tick().await;
        
        // 等待事件...
        match ready.next_event().await {
            StateEvent::ValidationRequestReceived(request) => {
                transition!(Validating {
                    request,
                    context: ValidationContext::new(),
                    components: ready.components.clone(),
                    timeout: Instant::now() + Duration::from_millis(100),
                })
            }
            StateEvent::FaultDetected(fault) => {
                transition!(Degraded {
                    fault,
                    recovery_detector: RecoveryDetector::new(),
                    components: ready.components.clone(),
                })
            }
            StateEvent::ShutdownRequested => {
                transition!(Terminated(ExitReason::GracefulShutdown))
            }
            _ => Ok(NotReady),
        }
    }
    
    fn poll_validating<'a>(
        validating: &'a mut RentToOwn<'a, Validating>,
    ) -> Poll<AfterValidating, ValidatorError> {
        // 检查超时
        if Instant::now() > validating.timeout {
            return Err(ValidatorError::ValidationTimeout);
        }
        
        // 执行验证
        let result = validating.components.rule_engine
            .evaluate(&validating.request)?;
        
        match result.status {
            ValidationStatus::Pass | ValidationStatus::Modify => {
                transition!(Executing {
                    result,
                    components: validating.components.clone(),
                })
            }
            ValidationStatus::Block | ValidationStatus::Escalate => {
                // 直接返回结果，不进入执行状态
                transition!(Ready {
                    components: validating.components.clone(),
                    heartbeat_interval: interval(Duration::from_secs(5)),
                })
            }
        }
    }
}
```

## 4. 错误处理与降级

### 4.1 错误分类体系

```rust
use thiserror::Error;

/// 验证器错误
#[derive(Error, Debug)]
pub enum ValidatorError {
    // E01系列：输入格式错误
    #[error("E010{0}: {1}")]
    InputError(u8, String),
    
    // E02系列：签名验证失败
    #[error("E020{0}: {1}")]
    SignatureError(u8, String),
    
    // E03系列：规则引擎异常
    #[error("E030{0}: {1}")]
    RuleEngineError(u8, #[source] RuleEngineError),
    
    // E04系列：持久化层错误
    #[error("E040{0}: {1}")]
    PersistenceError(u8, #[source] PersistenceError),
    
    // E05系列：通信超时
    #[error("E050{0}: {1}")]
    TimeoutError(u8, String),
    
    // E09系列：未知系统错误
    #[error("E0901: 未预期的系统错误: {0}")]
    UnexpectedError(#[from] anyhow::Error),
    
    // 状态机特定错误
    #[error("初始化超时（限制30秒）")]
    InitializationTimeout,
    #[error("验证超时（限制100毫秒）")]
    ValidationTimeout,
}

/// 错误分类
impl ValidatorError {
    pub fn category(&self) -> ErrorCategory {
        match self {
            Self::InputError(_, _) => ErrorCategory::Input,
            Self::SignatureError(_, _) => ErrorCategory::Security,
            Self::RuleEngineError(_, _) => ErrorCategory::RuleEngine,
            Self::PersistenceError(_, _) => ErrorCategory::Persistence,
            Self::TimeoutError(_, _) => ErrorCategory::Communication,
            _ => ErrorCategory::Unknown,
        }
    }
    
    /// 是否触发降级
    pub fn should_trigger_degradation(&self) -> bool {
        matches!(
            self.category(),
            ErrorCategory::RuleEngine | 
            ErrorCategory::Persistence |
            ErrorCategory::Communication
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCategory {
    Input,
    Security,
    RuleEngine,
    Persistence,
    Communication,
    Unknown,
}
```

### 4.2 降级决策矩阵

```rust
/// 降级策略决策
pub struct DegradationStrategySelector {
    /// 历史成功率
    historical_success_rate: AtomicF64,
    /// 当前负载等级
    current_load: AtomicU8,
}

impl DegradationStrategySelector {
    /// 根据错误和系统状态选择降级策略
    pub fn select_strategy(
        &self,
        error: &ValidatorError,
        load_metrics: LoadMetrics,
    ) -> DegradationStrategy {
        let category = error.category();
        let load_tier = load_metrics.tier();
        let success_rate = self.historical_success_rate.load(Ordering::Relaxed);
        
        match (category, load_tier, success_rate) {
            // 高负载 + 低成功率 + 关键错误 → 激进降级
            (ErrorCategory::RuleEngine, LoadTier::High, s) if s < 0.5 => {
                DegradationStrategy::PassThroughWithAudit
            }
            
            // 中负载 + 规则引擎错误 → 切换备用引擎
            (ErrorCategory::RuleEngine, LoadTier::Medium, _) => {
                DegradationStrategy::FallbackToLocalRules
            }
            
            // 持久化错误 → 内存模式 + 异步恢复
            (ErrorCategory::Persistence, _, _) => {
                DegradationStrategy::InMemoryWithAsyncRetry
            }
            
            // 通信超时 → 分级重试
            (ErrorCategory::Communication, _, _) => {
                DegradationStrategy::GradedRetry {
                    max_attempts: 3,
                    backoff: ExponentialBackoff::default(),
                }
            }
            
            // 默认 → 有限重试
            _ => DegradationStrategy::LimitedRetry { max_attempts: 3 },
        }
    }
}

/// 降级策略
#[derive(Debug, Clone)]
pub enum DegradationStrategy {
    /// 直通模式 + 审计
    PassThroughWithAudit,
    /// 回退到本地规则
    FallbackToLocalRules,
    /// 内存模式 + 异步重试
    InMemoryWithAsyncRetry,
    /// 分级重试
    GradedRetry {
        max_attempts: u32,
        backoff: ExponentialBackoff,
    },
    /// 有限重试
    LimitedRetry { max_attempts: u32 },
}
```

### 4.3 断路器模式

```rust
/// 断路器状态
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitBreakerState {
    /// 闭合 - 正常处理请求
    Closed,
    /// 开启 - 拒绝请求，触发降级
    Open,
    /// 半开 - 允许试探请求
    HalfOpen,
}

/// 断路器
pub struct CircuitBreaker {
    state: RwLock<CircuitBreakerState>,
    failure_count: AtomicU32,
    success_count: AtomicU32,
    last_failure_time: RwLock<Option<Instant>>,
    
    // 配置
    failure_threshold: u32,
    success_threshold: u32,
    timeout_duration: Duration,
}

impl CircuitBreaker {
    /// 执行操作（带断路器保护）
    pub async fn call<F, Fut, T>(&self, operation: F) -> Result<T, CircuitBreakerError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<T, ValidatorError>>,
    {
        match *self.state.read().unwrap() {
            CircuitBreakerState::Open => {
                // 检查是否可以转为半开
                if self.should_attempt_reset() {
                    *self.state.write().unwrap() = CircuitBreakerState::HalfOpen;
                } else {
                    return Err(CircuitBreakerError::CircuitOpen);
                }
            }
            CircuitBreakerState::HalfOpen => {
                // 半开状态下只允许有限请求
                if self.success_count.load(Ordering::Relaxed) >= self.success_threshold {
                    *self.state.write().unwrap() = CircuitBreakerState::Closed;
                    self.failure_count.store(0, Ordering::Relaxed);
                }
            }
            CircuitBreakerState::Closed => {}
        }
        
        // 执行操作
        match operation().await {
            Ok(result) => {
                self.on_success();
                Ok(result)
            }
            Err(err) => {
                self.on_failure();
                Err(CircuitBreakerError::OperationFailed(err))
            }
        }
    }
    
    fn on_failure(&self) {
        let count = self.failure_count.fetch_add(1, Ordering::Relaxed) + 1;
        *self.last_failure_time.write().unwrap() = Some(Instant::now());
        
        if count >= self.failure_threshold {
            *self.state.write().unwrap() = CircuitBreakerState::Open;
            tracing::error!("断路器开启：故障次数达到阈值");
        }
    }
    
    fn on_success(&self) {
        if *self.state.read().unwrap() == CircuitBreakerState::HalfOpen {
            self.success_count.fetch_add(1, Ordering::Relaxed);
        } else {
            self.failure_count.store(0, Ordering::Relaxed);
        }
    }
    
    fn should_attempt_reset(&self) -> bool {
        self.last_failure_time.read().unwrap()
            .map(|t| t.elapsed() >= self.timeout_duration)
            .unwrap_or(false)
    }
}
```

## 5. 指标收集

### 5.1 Prometheus指标

```rust
use prometheus::{Counter, Histogram, Registry, IntGauge};

/// 验证器指标
pub struct ValidatorMetrics {
    /// 请求总数
    pub requests_total: Counter,
    /// 请求延迟分布
    pub request_duration: Histogram,
    /// 当前状态
    pub current_state: IntGauge,
    /// 降级次数
    pub degradation_total: Counter,
    /// 错误分类计数
    pub errors_total: CounterVec,
    /// 规则匹配数
    pub rules_matched: Histogram,
    /// 活跃会话数
    pub active_sessions: IntGauge,
}

impl ValidatorMetrics {
    pub fn new(registry: &Registry) -> Result<Self, prometheus::Error> {
        let requests_total = Counter::new(
            "nta_validator_requests_total",
            "Total number of validation requests"
        )?;
        
        let request_duration = Histogram::with_opts(
            HistogramOpts::new(
                "nta_validator_request_duration_seconds",
                "Request duration distribution"
            )
            .buckets(vec![0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0])
        )?;
        
        let current_state = IntGauge::new(
            "nta_validator_current_state",
            "Current validator state (1=Initializing, 2=Ready, 3=Validating, 4=Executing, 5=Degraded, 255=Terminated)"
        )?;
        
        let degradation_total = Counter::new(
            "nta_validator_degradation_total",
            "Total number of degradation events"
        )?;
        
        let errors_total = CounterVec::new(
            CounterOpts::new(
                "nta_validator_errors_total",
                "Total number of errors by category"
            ),
            &["category", "code"]
        )?;
        
        registry.register(Box::new(requests_total.clone()))?;
        registry.register(Box::new(request_duration.clone()))?;
        registry.register(Box::new(current_state.clone()))?;
        registry.register(Box::new(degradation_total.clone()))?;
        registry.register(Box::new(errors_total.clone()))?;
        
        Ok(Self {
            requests_total,
            request_duration,
            current_state,
            degradation_total,
            errors_total,
            rules_matched: Histogram::with_opts(HistogramOpts::new(
                "nta_validator_rules_matched",
                "Number of rules matched per request"
            ))?,
            active_sessions: IntGauge::new(
                "nta_validator_active_sessions",
                "Number of active sessions"
            )?,
        })
    }
    
    /// 记录请求完成
    pub fn record_request(&self, duration: Duration, state: ValidatorState) {
        self.requests_total.inc();
        self.request_duration.observe(duration.as_secs_f64());
        self.current_state.set(state as i64);
    }
    
    /// 记录错误
    pub fn record_error(&self, error: &ValidatorError) {
        let category = format!("{:?}", error.category());
        let code = error.to_string().split(':').next().unwrap_or("E0000").to_string();
        self.errors_total.with_label_values(&[&category, &code]).inc();
    }
}
```

## 6. 服务整合

### 6.1 gRPC服务实现

```rust
use tonic::{Request, Response, Status};

pub mod proto {
    tonic::include_proto!("nta.validator");
}

use proto::{ValidateRequest, ValidateResponse, validator_server::{Validator, ValidatorServer}};

/// gRPC验证器服务
pub struct ValidatorGrpcService {
    state_machine: Arc<Mutex<ValidatorStateMachine>>,  
    metrics: Arc<ValidatorMetrics>,
    config: ValidatorConfig,
}

#[tonic::async_trait]
impl Validator for ValidatorGrpcService {
    async fn validate(
        &self,
        request: Request<ValidateRequest>,
    ) -> Result<Response<ValidateResponse>, Status> {
        let start = Instant::now();
        
        // 1. 解析请求
        let nta_request = self.parse_request(request)?;
        
        // 2. 提交到状态机
        let result = match self.state_machine.lock().await.process(nta_request).await {
            Ok(result) => result,
            Err(e) => {
                self.metrics.record_error(&e);
                return Err(self.convert_error(e));
            }
        };
        
        // 3. 构建响应
        let response = self.build_response(result);
        
        // 4. 记录指标
        self.metrics.record_request(start.elapsed(), ValidatorState::Ready);
        
        Ok(Response::new(response))
    }
    
    /// 健康检查
    async fn health_check(
        &self,
        _request: Request<()>,
    ) -> Result<Response<HealthStatus>, Status> {
        let state = self.state_machine.lock().await.current_state();
        
        let status = match state {
            ValidatorState::Ready => HealthStatus::Healthy,
            ValidatorState::Degraded => HealthStatus::Degraded,
            _ => HealthStatus::Unhealthy,
        };
        
        Ok(Response::new(HealthStatus { status: status as i32 }))
    }
}

impl ValidatorGrpcService {
    /// 启动服务
    pub async fn serve(self, addr: SocketAddr) -> Result<(), tonic::transport::Error> {
        tracing::info!(%addr, "启动验证器gRPC服务");
        
        Server::builder()
            .add_service(ValidatorServer::new(self))
            .serve(addr)
            .await
    }
}
```

## 7. 审查检查点

- [ ] 6状态状态机完整实现
- [ ] 状态转换超时限制（Initializing<30s, Validating<100ms）
- [ ] 错误码E01-E09完整映射
- [ ] 降级决策矩阵实现
- [ ] 断路器模式（Closed/Open/HalfOpen）
- [ ] 自动恢复机制（30s探测周期）
- [ ] Prometheus指标收集
- [ ] gRPC服务端实现
- [ ] 优雅退出（Terminated状态<10s）
- [ ] 无 `unwrap()`/`expect()` 生产代码

## 8. 输出位置

```
nta-enterprise/src/validator_service/
├── lib.rs              # 模块导出
├── service.rs          # gRPC服务整合 (SVC-006)
├── state_machine.rs    # 状态机实现 (SVC-001)
├── error_handler.rs    # 错误处理 (SVC-002)
├── degradation.rs      # 降级逻辑 (SVC-003)
├── lifecycle.rs        # 生命周期管理 (SVC-004)
├── metrics.rs          # 指标收集 (SVC-005)
├── circuit_breaker.rs  # 断路器
├── types.rs            # 公共类型
└── error.rs            # 错误类型
```

---

*步骤版本: v1.0*
*对应PDF: 执行方案.md 第2.2节、第2.3节*
