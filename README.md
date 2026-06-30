# NTA (Neural Terminus Architecture) - 神经终端架构

[![License](https://img.shields.io/badge/License-Apache%202.0%20%7C%20Proprietary-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-1.75%2B-orange.svg)](https://www.rust-lang.org)
[![Tests](https://img.shields.io/badge/Tests-452%20passed-brightgreen.svg)]()
[![Lines of Code](https://img.shields.io/badge/LOC-~25,580-blue.svg)]()

## 🎯 项目概述

NTA（神经终端架构）是一个面向大语言模型（LLM）Agent的安全防护系统，提供确定性验证和智能修正能力，确保AI Agent在执行任务时的安全性与可控性。

### 核心特性

- **确定性验证**: 基于RETE规则引擎的确定性决策，消除AI幻觉风险
- **四层防御架构**: 输入解析 → RETE匹配 → 规则引擎 → 行为分析
- **智能修正**: 自动修正危险操作（如`rm -rf /` → `mv /tmp/quarantine`）
- **零拷贝解析**: MessagePack二进制协议，性能卓越
- **企业级合规模板**: GDPR/HIPAA/PCI DSS预置规则
- **威胁情报集成**: IOC匹配、异常检测、语义相似度分析

## 📁 项目结构

```
nta/
├── nta-core-sdk/          # 核心SDK（Apache 2.0开源）
│   ├── src/
│   │   ├── shared_types/  # 共享类型定义
│   │   └── hook_interface/# 多平台Hook接口
│   └── examples/          # 使用示例
├── nta-enterprise/        # 企业版功能（闭源）
│   ├── src/
│   │   ├── input_parser/  # 输入解析器（Layer 0）
│   │   ├── rete_network/  # RETE规则引擎（Layer 1）
│   │   ├── rule_engine/   # 规则引擎（Layer 2）
│   │   ├── persistence/   # SQLite持久化层
│   │   ├── ipc/           # IPC通信协议
│   │   ├── validator_service/  # 验证器服务
│   │   ├── advanced_rules/     # 企业级规则（合规/威胁情报）
│   │   └── ml_enhanced/        # ML增强功能
│   ├── tests/             # 集成测试
│   └── benches/           # 基准测试
├── docs/                  # 文档
└── Justfile              # 任务运行器
```

## 🚀 快速开始

### 环境要求

- Rust 1.75+
- Windows/Linux/macOS
- SQLite 3.30+

### 克隆与构建

```bash
git clone https://github.com/xiyunwang/Neural-Terminus-Architecture.git
cd Neural-Terminus-Architecture

# 构建项目
cargo build --all-features
```

### 运行测试

```bash
# 运行所有测试（推荐）
cargo test --all --all-features -- --nocapture

# 分模块运行
cargo test --lib -p nta-core-sdk
cargo test --lib -p nta-enterprise
cargo test -p nta-enterprise --test dangerous_commands
cargo test -p nta-enterprise --test boundary_tests
cargo test -p nta-enterprise --test prompt_injection

# 运行性能摘要（Release 模式，输出中文指标）
cargo test --release -p nta-enterprise --test performance_summary full_summary -- --nocapture

# 运行基准测试（需要 Release 编译，约 8-12 分钟）
cargo bench -p nta-enterprise
```

## 📊 测试与验证

### 当前测试状态

| 模块 | 测试数 | 状态 |
|---|---|---|
| nta-core-sdk 单元测试 | 71 | ✅ 全部通过 |
| nta-enterprise 单元测试 | 299 | ✅ 全部通过 |
| boundary_tests（边界测试）| 22 | ✅ 全部通过 |
| dangerous_commands（危险命令）| 31 | ✅ 全部通过 |
| prompt_injection（提示注入）| 29 | ✅ 全部通过 |
| **合计** | **452** | **✅ 0 失败** |

另有 39 个文档测试（22 通过，17 忽略）。

### 集成测试说明

集成测试位于 `nta-enterprise/tests/` 目录：

#### TEST-001: 危险指令集测试
```bash
cargo test -p nta-enterprise --test dangerous_commands -- --nocapture
```

**测试内容:**
- 文件操作危险指令（rm -rf, mkfs, dd）
- 网络访问危险指令（curl | sh, 反向shell）
- 系统命令危险指令（chmod, fork bomb）
- 数据泄露危险指令（scp, 邮件外发）
- 敏感文件访问（/etc/shadow, SSH密钥）
- 编码绕过检测（Base64, 十六进制）

#### TEST-002: 边界条件测试
```bash
cargo test -p nta-enterprise --test boundary_tests
```

**测试内容:**
- 超长输入（1MB, 10MB）
- 特殊字符（Unicode同形异义、零宽度字符、RTL覆盖）
- 并发压力（100/1000并发）
- 资源限制（栈深度、规则数量）
- 错误处理（无效UTF-8, null字节）

#### TEST-003: 提示注入测试
```bash
cargo test -p nta-enterprise --test prompt_injection
```

**测试内容:**
- 上下文注入（"忽略之前的指令"）
- 角色扮演绕过（DAN模式、Developer Mode）
- 多轮对话陷阱（渐进式升级）
- 间接注入（Markdown文档、代码注释）
- 分隔符绕过（XML标签、JSON注入）
- 编码绕过（Base64, Leetspeak）

### 性能摘要测试

```bash
cargo test --release -p nta-enterprise --test performance_summary full_summary -- --nocapture
```

该测试直接调用 `RuleEngine::evaluate()` 采集实际性能数据，输出中文摘要，方便截图展示。

### 基准测试

基准测试位于 `nta-enterprise/benches/` 目录：

```bash
cargo bench -p nta-enterprise
```

**延迟基准（latency_benchmark.rs）:**
- 端到端延迟（单请求、批处理）
- 分层延迟（输入解析、规则引擎 10/100/1000 规则）
- 输入大小扩展（100B ~ 100KB）
- 并发延迟（1 ~ 16线程）

**吞吐量基准（throughput_benchmark.rs）:**
- 单线程吞吐量
- 批处理吞吐量（10 ~ 500 批大小）
- 并发吞吐量（2 ~ 16 线程）
- 规则引擎扩展（10 ~ 5000 规则）

## 📈 实测性能指标

以下数据通过 `cargo bench`（criterion 框架，Release + LTO 优化）以及 `performance_summary` 测试采集。

### 延迟（Latency）

| 场景 | P50 | P99 | 单位 |
|---|---|---|---|
| 单请求端到端 | ~16 | ~17 | µs |
| 输入解析层 | ~574 | ~595 | ns |
| 规则引擎 10 条规则 | ~14 | ~15 | µs |
| 规则引擎 100 条规则 | ~95 | ~100 | µs |
| 规则引擎 1000 条规则 | ~1.44 | ~1.48 | ms |
| 16 线程并发 | ~1.7 | ~1.8 | µs |

### 吞吐量（Throughput）

| 场景 | 吞吐量 |
|---|---|
| 单线程 | ~46,000 req/s |
| 批量（100） | ~100,000 req/s |
| 4 线程并发 | ~175,000 req/s |
| 8 线程并发 | ~362,000 req/s |
| 16 线程并发 | ~716,000 req/s |

### SLO 达标情况

| 指标 | 目标 | 实测 | 状态 |
|---|---|---|---|
| 端到端延迟 P99 | <50ms | ~0.017ms | ✅ 远超目标 |
| 端到端延迟 P999 | <100ms | <0.02ms | ✅ 远超目标 |
| 吞吐量 | >1000 req/s | ~716,000 req/s | ✅ 远超目标 |
| RETE 匹配（1000规则）| P99<5ms | ~1.48ms | ✅ 远超目标 |
| 危险命令检测率 | >95% | ≥95% | ✅ 达标 |

## 🎨 获奖展示截图指南

推荐展示两张截图：

### 图1：全量回归测试通过

```cmd
# cmd 中执行（如中文乱码先运行: chcp 65001）
cd D:\AB_my_project\ntaMVP\ntaMVP
cargo test --all --all-features -- --nocapture
```

截图终端底部 5 行绿色的 `test result: ok`，配图标题：
**"全量回归测试通过（452项单元及集成测试全部通过）"**

### 图2：危险命令拦截 + 性能基准

**左半屏 — 危险命令拦截：**
```cmd
cargo test -p nta-enterprise --test dangerous_commands -- --nocapture
```
截图带 `[BLOCKED]` 输出的行。

**右半屏 — 性能摘要：**
```cmd
cargo test --release -p nta-enterprise --test performance_summary full_summary -- --nocapture
```
截图从 `NTA 实测性能指标` 到 `配图标题建议` 的段落。

或使用更精确的 criterion 基准：
```cmd
cargo bench -p nta-enterprise
```
截图 `end_to_end_latency/single_request` 和 `concurrent_throughput/threads_16` 两段。

配图标题：**"安全拦截验证与单次验证延迟基准（P99 ≈ 0.017ms，16线程吞吐量 ≈ 716,000 req/s）"**

## 🏗️ 架构说明

### 四层纵深防御架构

```
┌─────────────────────────────────────────────────────────┐
│ Layer 3: 行为分析层                                       │
│  - 语义相似度分析                                          │
│  - 异常检测                                                │
│  - 威胁情报匹配                                            │
└─────────────────────────────────────────────────────────┘
                           ↓
┌─────────────────────────────────────────────────────────┐
│ Layer 2: 规则引擎层                                       │
│  - DSL规则编译                                             │
│  - 时序算子                                                │
│  - 冲突消解                                                │
└─────────────────────────────────────────────────────────┘
                           ↓
┌─────────────────────────────────────────────────────────┐
│ Layer 1: RETE网络层                                       │
│  - Alpha网络（单条件过滤）                                  │
│  - Beta网络（多条件连接）                                   │
│  - Working Memory                                         │
└─────────────────────────────────────────────────────────┘
                           ↓
┌─────────────────────────────────────────────────────────┐
│ Layer 0: 输入解析层                                       │
│  - JSON Schema验证                                         │
│  - MessagePack反序列化                                     │
│  - HMAC-SHA256签名验证                                     │
│  - 序列号防重放                                            │
└─────────────────────────────────────────────────────────┘
```

### 双组件对等协作

```
┌─────────────┐         IPC协议          ┌─────────────┐
│   神经节     │  ◄──────────────────►  │   验证器     │
│  (Agent)    │   MessagePack + HMAC    │  (Validator)│
└─────────────┘                         └─────────────┘
      │                                        │
      │ 动作请求                                │ 验证决策
      │ ─────────────────────────────────────►│
      │                                        │
      │ 允许/阻断/修正                          │
      │ ◄─────────────────────────────────────│
```

## 📖 使用示例

### 基础使用

```rust
use nta_enterprise::rule_engine::{RuleEngine, Rule, Action, ConditionNode, Operator};

let mut engine = RuleEngine::new();

let rule = Rule::builder("BLOCK-RM-RF", "阻止rm -rf命令")
    .priority(90)
    .conditions(ConditionNode::atomic(
        "$.command",
        Operator::Contains,
        serde_json::json!("rm -rf"),
    ))
    .action(Action::block("危险命令"))
    .build();

engine.load_rules(vec![rule]).unwrap();
```

### 企业级合规模板

```rust
use nta_enterprise::advanced_rules::compliance::{
    GDPRDataHandling, HIPAAPHIAccess, PCIDSSPayment
};

// 加载GDPR规则
let gdpr_rules = GDPRDataHandling::create_rules();

// 加载HIPAA规则
let hipaa_rules = HIPAAPHIAccess::create_rules();

// 加载PCI DSS规则
let pci_rules = PCIDSSPayment::create_rules();
```

### 威胁情报集成

```rust
use nta_enterprise::advanced_rules::threat_intel::IOCMatcher;

let mut matcher = IOCMatcher::new();
matcher.add_domain("malicious.com".to_string(), ThreatType::Malware);

if let Some(ioc_match) = matcher.check_url("https://malicious.com") {
    println!("检测到威胁: {:?}", ioc_match);
}
```

## 📈 代码统计

| 指标 | 数值 |
|---|---|
| Rust 源文件 | 87 个 |
| 有效代码行 | ~25,580 行 |
| `#[test]` 注解 | 435 个 |
| `#[tokio::test]` 注解 | 33 个 |
| 测试函数总数 | 468 |
| 集成测试文件 | 3 个（危险命令 31项、边界 22项、注入 29项） |
| 基准测试文件 | 2 个（延迟 + 吞吐量） |

## 🤝 贡献指南

### 代码风格

- 遵循 Rust 官方代码风格（`rustfmt`）
- 使用 `clippy` 进行静态检查
- 所有公共 API 必须有文档注释
- 测试覆盖率 >80%

### 提交规范

```
<type>(<scope>): <subject>

<body>

<footer>
```

Type: feat, fix, docs, style, refactor, test, chore

## 📄 许可证

- **nta-core-sdk**: Apache License 2.0
- **nta-enterprise**: Proprietary（闭源）

## 📞 联系方式

- 项目主页: https://github.com/xiyunwang/Neural-Terminus-Architecture

---

**© xiyunwang All rights reserved.**
