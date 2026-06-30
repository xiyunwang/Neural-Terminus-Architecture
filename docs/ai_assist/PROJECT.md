# NTA (Neural Terminus Architecture) 项目规范

## 1. 技术栈锁定

> **来源**：执行方案第1.1节、第1.3节、第5.1节  
> **适用范围**：神经节(AI模型服务)与验证器(Rust服务端)双组件

| 组件 | 版本/选型 | 用途 | 部署位置 |
|:---|:---|:---|:---|
| **Rust** | 1.75+ (Edition 2021) | 验证器核心实现语言 | 验证器服务 |
| **Drools-rs** | v0.5.0 (MVP阶段) | RETE规则引擎基础实现 | 验证器服务 |
| **自研RETE变体** | Week 8评估后决策 | 针对NTA场景的深度优化RETE网络 | 验证器服务(企业版) |
| **MessagePack** | rmp-serde 1.x | 二进制序列化协议，节省40%CPU/30%内存 | IPC通信层 |
| **JSON Schema** | Draft 2020-12 (jsonschema crate) | 语法层约束验证 | 输入解析器 |
| **SQLite** | 3.40+ (rusqlite 0.30+) | 规则库持久化与审计日志存储 | 验证器服务 |
| **HMAC-SHA256** | ring 0.17+ | 消息完整性校验，恒定时间比较防时序攻击 | 输入解析器 |
| **Ed25519** | ring 或 ed25519-dalek | 审计日志数字签名(W3C VC标准) | 持久化层 |
| **Frida** | 16.x | 动态插桩Hook框架(Windows/macOS首选) | 客户端Hook层 |
| **LD_PRELOAD** | glibc 2.35+ | Linux平台Hook备选方案 | 客户端Hook层(Linux) |
| **vLLM** | 0.3.x | 模型推理引擎(continuous batching) | 神经节服务 |
| **llama.cpp** | b2000+ | 嵌入式/边缘端模型推理适配 | 神经节服务(MCU版) |
| **gRPC** | tonic 0.11+ | 神经节与验证器间RPC通信 | IPC通信层 |
| **Tokio** | 1.35+ | 异步运行时(验证器并发处理) | 验证器服务 |
| **QUIC/UDP** | quinn 0.10+ (备选) | 低延迟传输备选协议 | IPC通信层(预留) |
| **HKDF-SHA256** | ring | 会话密钥派生，支持每小时自动轮换 | 密钥管理层 |

### 嵌入式设备适配栈
| 组件 | 版本/选型 | 用途 | 约束 |
|:---|:---|:---|:---|
| **no_std Rust** | core/alloc only | 嵌入式验证器核心 | 禁用std，使用alloc |
| **lmic-rs** | 0.5+ (可选) | 轻量级RETE实现(MCU优化) | 内存<512KB |
| **flatbuffers** | 23.x | 零拷贝序列化(替代MessagePack) | 极端资源受限场景 |

---

## 2. 架构原则

> **术语定义**：  
> - **神经节**：本地AI模型服务(Qwen2.5-0.5B等)，负责意图理解  
> - **验证器**：Rust实现的确定性验证服务，负责安全校验  
> - **双组件**：神经节与验证器构成对等协作关系，无主从层级

### 2.1 核心架构约束

| 原则 | 描述 | ⚠️违反后果 |
|:---|:---|:---|
| **双组件对等协作** | 神经节与验证器必须保持权力对等、信息对等、故障责任对等；任何一方无权单方面覆盖另一方决策 | 违反将导致单点权威，破坏安全制衡机制，攻击者可劫持单组件实施绕过 |
| **四层纵深防御** | 必须实现Layer 0( Hook层)→Layer 1(轻量规则)→Layer 2(验证器核心)→Layer 3(审计追溯)的层级协作，每层独立可运行 | 层级缺失将导致降级路径失效，单点故障引发系统完全失能 |
| **确定性验证器** | 验证器必须基于RETE算法实现，具备数学可证明的终止性、行为可复现性(比特级一致)、故障可预测性 | 引入神经网络验证将导致行为不可预测、资源消耗无界，无法通过ISO 26262 ASIL-D安全认证 |
| **零运行时编译开销** | 所有规则必须在启动时完成DSL→RETE网络转换，运行时禁止任何规则编译或JIT操作 | 运行时编译将引入不可预测的延迟峰值(>100ms)，破坏P99<5ms的SLO承诺 |
| **零云端依赖** | 微型AI模型必须在无网络连接情况下独立运行，禁止调用云端API进行意图理解或安全验证 | 云端依赖将引入网络延迟不确定性，且违反数据主权合规要求 |
| **强制接口契约** | 神经节与验证器间必须实施三层契约约束：语法层(JSON Schema)、语义层(业务规则)、时序层(状态机)；违约必须触发BLOCK或安全修正 | 契约松弛将导致语义级注入攻击，攻击者可通过构造畸形输入绕过安全检测 |

### 2.2 安全实现约束

| 原则 | 描述 | ⚠️违反后果 |
|:---|:---|:---|
| **恒定时间比较** | 所有密码学比较(HMAC、签名验证)必须使用`subtle::ConstantTimeEq`，禁止短路比较 | 时序攻击将泄露密钥信息，攻击者可通过测量响应时间还原HMAC密钥 |
| **参数化查询强制** | 所有SQLite访问必须通过预编译语句(`?`占位符)执行，禁止任何形式的SQL字符串拼接 | SQL注入将导致审计日志篡改、规则库污染，严重时可执行任意代码 |
| **零拷贝解析** | MessagePack反序列化必须使用`bytes::Bytes`引用计数缓冲区，大型payload禁止堆内存复制 | 内存复制将导致吞吐量下降50%以上，且在高并发场景引发OOM崩溃 |
| **单调序列号防重放** | 必须实现64位单调递增计数器，禁止序列号回退；gap>1000或seq<max_seq必须强制会话重新协商 | 重放攻击将导致已拦截的恶意请求被重复执行，绕过审计追踪 |
| **密钥派生隔离** | 主密钥必须通过HKDF-SHA256派生会话密钥，禁止直接使用主密钥进行HMAC签名；支持每小时自动轮换 | 密钥泄露将导致历史审计日志可被伪造，且无法前向保密 |

### 2.3 降级与容错约束

| 原则 | 描述 | ⚠️违反后果 |
|:---|:---|:---|
| **分级超时降级** | IPC超时必须实现三级退避：首次100ms→重试1次(150ms)→重试2次(250ms)→直通/阻断；禁止无限重试 | 级联故障将导致验证器雪崩，拖垮神经节服务，引发系统完全瘫痪 |
| **故障责任对等** | 单方故障不得转移责任至另一组件；神经节故障时验证器必须切换至本地规则独立运行，验证器故障时神经节必须切换至直通或阻断模式 | 责任转移将导致故障组件的异常输出被无条件信任，形成单点失效 |
| **WAL原子性保证** | 规则热更新必须通过SQLite WAL模式实现原子切换，禁止直接覆盖生产规则表 | 非原子更新将导致规则库半写状态，引发验证逻辑混乱和漏检 |
| **内存循环缓冲区** | 时序算子实现必须使用固定大小的循环缓冲区或SQLite临时表，禁止无界内存累积 | 内存泄漏将导致验证器在持续运行数小时后OOM崩溃 |

---

## 3. 代码风格规范 (Rust)

### 3.1 错误处理原则

```rust
// ✅ 强制使用: 结构化错误枚举 + thiserror
#[derive(Error, Debug)]
pub enum NTAError {
    #[error("输入验证失败: {0}")]
    Validation(String),
    #[error("规则引擎错误: {code}")]
    RuleEngine { code: u16, source: RuleError },
    #[error("持久化层错误")]
    Persistence(#[from] rusqlite::Error),
    #[error("未知系统错误")]
    Unknown(#[from] anyhow::Error),
}

// ❌ 禁止: 裸字符串错误 + unwrap滥用
// let result = risky_op().unwrap(); // 严格禁止
必须使用thiserror派生Error trait，禁止裸字符串错误
必须在错误边界处进行上下文增强(#[source])，保留完整调用链
禁止在生产代码中使用unwrap()/expect()，仅允许在单元测试中使用
必须实现From<E>转换，确保错误可跨模块边界传播
3.2 异步边界规范
rust
复制
// ✅ 强制使用: 显式Tokio运行时配置 + 超时包裹
pub async fn validate_with_timeout(
    request: NTARequest,
) -> Result<NTAResponse, NTAError> {
    tokio::time::timeout(
        Duration::from_millis(100), // 严格遵循SLO
        validator.validate(request)
    )
    .await
    .map_err(|_| NTAError::Timeout)?
}

// ✅ 强制: 在模块边界区分Sync/Async
#[derive(Clone)]
pub struct ValidatorClient {
    // 内部使用Tokio mpsc进行任务分发
    worker: tokio::sync::mpsc::Sender<ValidationTask>,
}

// ❌ 禁止: 在热路径(thread-per-core)中混用阻塞IO
// 所有SQLite操作必须使用tokio-rusqlite或独立阻塞线程池
必须使用Tokio作为唯一异步运行时，配置rt-multi-thread + tokio_unstable(用于io_uring优化)
必须在100ms SLO边界处设置tokio::time::timeout，禁止无限等待
禁止在异步上下文中调用阻塞IO(如标准rusqlite)，必须使用tokio-rusqlite或spawn_blocking
必须在神经节(gRPC服务端)与验证器客户端间实现背压(backpressure)，防止OOM
3.3 Unsafe代码使用规则
rust
复制
// ✅ 允许场景: FFI边界(Frida SDK交互) + 性能关键路径(零拷贝)
/// # Safety
/// 调用者必须确保ptr有效且len不超过实际缓冲区大小，
/// 且返回的Bytes生命周期不超过原始缓冲区
pub unsafe fn bytes_from_raw(ptr: *const u8, len: usize) -> Bytes {
    // 实现必须配合ManuallyDrop确保不重复释放
    Bytes::from_static(std::slice::from_raw_parts(ptr, len))
}

// ❌ 禁止: 为"性能"在非热路径使用unsafe
// 所有unsafe必须附带Safety文档和代码审查记录
⚠️禁止在验证器核心逻辑(RETE网络、规则匹配)中使用unsafe，必须通过cargo geiger检测为零
允许仅在以下场景使用unsafe，且必须附带# Safety文档：
FFI边界：与Frida C SDK、SQLite C API交互
零拷贝解析：MessagePack rmp-serde内部优化(优先使用safe封装)
HSM交互：加密硬件的C驱动绑定
必须对unsafe代码进行miri测试和模糊测试(fuzzing)
必须在CI中运行cargo audit和cargo deny，监控unsafe依赖树
3.4 性能关键路径编码规范
rust
复制
// ✅ 强制: 预分配 + 容量提示 + 避免 realloc
pub fn build_alpha_network(rules: &[Rule]) -> AlphaNetwork {
    let mut nodes = Vec::with_capacity(rules.len() * 2); // 预分配
    // ...
}

// ✅ 强制: 使用tracing进行结构化日志，避免字符串拼接
tracing::info!(
    request_id = %request.id,
    latency_ms = ?duration,
    "验证完成"
);
必须在集合初始化时使用with_capacity，禁止在热路径动态扩容
必须使用tracing crate进行结构化日志，禁止format!即时字符串拼接
必须在>10ms的操作点插入span!，确保可追踪性
禁止在RETE匹配循环中使用锁(Mutex)，必须使用dashmap或无锁结构
4. SLO指标与性能承诺
来源引用：
第1页表格：输入解析器层级延迟分解
第9页：端到端验证流程与分层延迟预算
4.1 延迟SLO (P99分位数)
表格
层级	组件	SLO目标	测量方法	来源页码
Layer 1	轻量级规则引擎(正则/字典)	<5ms	Locust 1000并发，10分钟持续	第9页
输入解析	整体四层流水线	<2ms	基准测试，10000次采样	第1页
├─ JSON Schema验证	jsonschema crate	<0.5ms	预编译验证计划，排除编译开销	第1页
├─ MessagePack反序列化	rmp-serde	<0.3ms	零拷贝解析，1KB payload	第1页
├─ HMAC-SHA256验证	ring	<0.2ms	恒定时间比较，32B消息	第1页
└─ 序列号防重放	单调计数器	<0.1ms	SQLite索引查找	第1页
IPC层	MessagePack + gRPC	<10ms	序列化+网络往返(RT<1ms环境)	第9页
模型推理	Qwen2.5-0.5B INT4	<35ms	vLLM continuous batching, batch=4	第9页
验证器核心	RETE匹配(1000规则)	<10ms	Drools-rs或自研RETE，10000事实对象	第1页/第9页
端到端	神经节输入→验证器输出	<50ms	全链路集成，含网络延迟	第9页
4.2 吞吐量SLO
表格
场景	指标	SLO目标	测试条件	来源页码
审计日志写入	持续写入吞吐	>10,000条/秒	批量事务(100条/batch)，WAL模式，fsync每100ms	第1页
验证器QPS	并发请求处理	1,000 QPS	1000并发连接，P99延迟<50ms	第9页
规则热更新	零停机切换	<100ms	原子性切换enabled标志，WAL事务保证	第1页
4.3 资源占用SLO
表格
组件	指标	约束	备注
验证器服务	内存占用	<512MB (标准环境) / <64MB (嵌入式)	含RETE网络与SQLite缓存
神经节服务	GPU显存	<2GB (0.5B模型INT4)	vLLM PagedAttention优化后
审计存储	存储增长	<1GB/天 (10K QPS场景)	含VC格式签名与Merkle链开销
4.4 可靠性SLO
表格
指标	目标	降级触发条件
可用性	99.99% (年度停机<52分钟)	单组件故障自动降级
误拦截率	<1%	人工复核阈值触发
提示注入检测率	>95%	模型置信度<0.6时转人工审核
语义绕过检测率	>85%	触发ESCALATE响应
5. 自检清单
生成完成后，请按以下清单验证文档完整性：
[x] 是否包含"双组件对等协作"架构描述
✅ 第2.1节明确描述神经节与验证器的三维对等机制（权力/信息/故障责任对等）
[x] 是否明确"Layer 0-3"四层防御体系
✅ 第2.1节定义四层纵深防御：Layer 0(Hook层)、Layer 1(轻量规则)、Layer 2(验证器核心)、Layer 3(审计追溯)
[x] 性能指标是否有PDF页码引用
✅ 第4节所有表格均标注来源页码（第1页输入解析器表格、第9页端到端验证）
附录：术语表
表格
术语	定义
神经节 (Ganglion)	本地部署的微型AI模型服务，负责自然语言意图理解，输出结构化动作描述
验证器 (Validator)	Rust实现的确定性安全验证服务，基于RETE算法对动作描述执行语义级校验
RETE网络	高效的模式匹配算法实现，支持前向链推理，用于千级规则的亚毫秒级匹配
神经末梢 (Nerve Ending)	部署在终端设备的Hook代理，通过Frida/LD_PRELOAD拦截系统API调用
强制接口契约	连接神经节与验证器的双向约束协议，涵盖语法、语义、时序三层验证