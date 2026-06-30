# NTA 项目开发工作流 (Development Workflow)

## 1. 流程概览

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                              开发迭代循环                                    │
└─────────────────────────────────────────────────────────────────────────────┘

   ┌──────────┐     ┌──────────┐     ┌──────────┐     ┌──────────┐
   │  Step 0  │────→│  Step N  │────→│  Review  │────→│   Done   │
   │ 任务分解  │     │ 代码实现  │     │ 代码审查  │     │ 步骤完成  │
   └──────────┘     └──────────┘     └────┬─────┘     └──────────┘
         ↑                                  │
         └──────────────────────────────────┘
                        发现问题时循环
```

## 2. 步骤清单

| 步骤 | 模块 | 交付物 | 依赖 | PDF章节 | 预计工时 |
|:---|:---|:---|:---|:---|:---|
| [Step 0](prompts/steps/step0.md) | 任务分解 | 任务分解表格 | - | 全局 | 0.5h |
| [Step 1](prompts/steps/step1.md) | 核心类型定义 | `shared_types/` | - | 2.1节 | 4h |
| [Step 2](prompts/steps/step2.md) | 输入解析器 | `input_parser/` | Step 1 | 1.1.1节 | 6h |
| [Step 3](prompts/steps/step3.md) | RETE网络核心 | `rete_network/` | Step 1 | 1.1.3节 | 8h |
| [Step 4](prompts/steps/step4.md) | 规则引擎 | `rule_engine/` | Step 3 | 1.1.2节 | 6h |
| [Step 5](prompts/steps/step5.md) | SQLite持久化层 | `persistence/` | Step 1 | 1.1.4节 | 6h |
| [Step 6](prompts/steps/step6.md) | IPC通信协议 | `ipc_protocol/` | Step 1,2 | 1.3节 | 6h |
| [Step 7](prompts/steps/step7.md) | 验证器服务集成 | `validator_service/` | Step 2,4,5,6 | 2.2节 | 8h |
| [Step 8](prompts/steps/step8.md) | Hook接口(noa-core-sdk) | `hook_interface/` | Step 6 | 1.2节 | 6h |
| [Step 9](prompts/steps/step9.md) | 企业版高级功能(noa-enterprise) | `advanced_rules/`, `ml_enhanced/` | Step 7 | 5.1.2节 | 8h |
| [Step 10](prompts/steps/step10.md) | 集成测试与基准测试 | `tests/`, `benches/` | 全部 | 5.2节, 6节 | 6h |

## 3. 开发分支策略

```
main (保护分支)
  │
  ├── develop (集成分支)
  │      │
  │      ├── feature/step1-shared-types
  │      ├── feature/step2-input-parser
  │      ├── feature/step3-rete-network
  │      │       ...
  │      └── feature/step10-testing
  │
  └── hotfix/* (紧急修复)
```

## 4. 代码审查流程

### 4.1 触发条件

| 场景 | 审查类型 | 审查者 |
|:---|:---|:---|
| 单步骤完成后 | 步骤审查 | AI Agent (code_review.md) |
| 关键模块完成后 | 深度审查 | 架构师 + 安全审计 |
| 集成测试前 | 集成审查 | 全量规范检查 |
| PR合并前 | 最终审查 | CI流水线 + 人工 |

### 4.2 审查判定规则

```rust
enum ReviewResult {
    /// 全部通过，可进入下一步
    Pass,
    /// 存在警告但无严重问题，可进入下一步但需记录技术债
    PassWithWarnings(Vec<Warning>),
    /// 存在严重问题，必须修复后方可进入下一步
    Blocked(Vec<CriticalIssue>),
    /// 架构设计问题，需回退到任务分解重新设计
    RequireRedesign(String),
}
```

### 4.3 审查反馈循环

```
代码实现 → 自动检查(Clippy/Format/Test) → AI审查(code_review.md)
                                              │
                    ┌─────────────────────────┘
                    │
            ┌───────┴───────┐
            ▼               ▼
       [通过]            [不通过]
            │               │
            ▼               ▼
      进入下一步      生成修复任务
                         │
                         ▼
                    返回开发者修复
                         │
                         └────────→ 重新审查
```

## 5. 质量门禁 (Quality Gates)

### 5.1 每步骤必须通过

| 检查项 | 工具/方法 | 阈值 |
|:---|:---|:---|
| 代码格式化 | `cargo fmt` | 无差异 |
| Clippy静态检查 | `cargo clippy` | 0警告 |
| 单元测试 | `cargo test` | 100%通过 |
| 文档覆盖 | `cargo doc` | 所有pub项有文档 |
| 禁止模式检查 | `just check-panic` | 0 unwrap/expect/panic |

### 5.2 关键步骤额外检查

| 步骤 | 额外检查 | 阈值 |
|:---|:---|:---|
| Step 2 (输入解析器) | 延迟基准测试 | P99 < 2ms |
| Step 3 (RETE网络) | 内存分配检测 | 热路径0分配 |
| Step 4 (规则引擎) | 规则匹配性能 | 1000规则P99 < 5ms |
| Step 6 (IPC协议) | 协议一致性测试 | 100%符合MessagePack+HMAC规范 |
| Step 10 (集成测试) | 端到端延迟 | P99 < 50ms |

## 6. 工作流使用指南

### 6.1 启动新步骤

1. **阅读前置依赖**：确认前置步骤已完成并通过审查
2. **加载步骤定义**：阅读对应的 `step{N}.md` 文件
3. **执行任务分解**（如需要）：使用 `step0.md` 模板细化当前步骤
4. **执行代码实现**：遵循步骤定义中的技术约束
5. **提交审查**：使用 `code_review.md` 进行全面审查

### 6.2 命令快捷方式

```bash
# 完整检查（提交前必须执行）
just check

# 仅当前包检查
just build-sdk      # nta-core-sdk
just build-enterprise # nta-enterprise

# 性能验证
just bench

# 安全审计
just audit
```

## 7. 目录映射

| 步骤 | nta-core-sdk | nta-enterprise | 说明 |
|:---|:---|:---|:---|
| Step 1 | `src/shared_types/` | - | 共享类型定义 |
| Step 2 | `src/validator_client/`部分 | `src/input_parser/` | 输入解析器客户端部分 |
| Step 3 | - | `src/rete_network/` | RETE核心（闭源） |
| Step 4 | - | `src/rule_engine/` | 规则引擎（闭源） |
| Step 5 | - | `src/persistence/` | SQLite持久化（闭源） |
| Step 6 | `src/validator_client/` | `src/ipc/` | IPC协议实现 |
| Step 7 | - | `src/validator_service/` | 验证器服务集成 |
| Step 8 | `src/hook_interface/` | - | Hook接口（开源） |
| Step 9 | - | `src/advanced_rules/`, `src/ml_enhanced/` | 企业版高级功能 |
| Step 10 | `tests/`, `benches/` | `tests/`, `benches/` | 集成测试 |

## 8. 风险与缓解

| 风险 | 影响步骤 | 缓解措施 |
|:---|:---|:---|
| RETE性能不达标 | Step 3,4 | 保留Drools-rs回退方案 |
| Frida稳定性问题 | Step 8 | LD_PRELOAD备选路径已设计 |
| IPC延迟超标 | Step 6 | QUIC/UDP备选协议预留 |
| 模型微调失败 | Step 9 | Prompt工程增强回退 |

## 9. 附录

### 9.1 参考文档映射

| 文档 | 用途 |
|:---|:---|
| `执行方案.md` | 技术实现细节、专利要求、测试方案 |
| `PROJECT.md` | 架构原则、编码规范、SLO指标 |
| `code_review.md` | 审查维度、检查清单、输出格式 |
| `workflow.md` | 本文件：流程定义、步骤协调 |

### 9.2 版本历史

| 版本 | 日期 | 变更 |
|:---|:---|:---|
| v1.0 | 2024-03-13 | 初始版本，定义10个开发步骤 |

---

*工作流版本: v1.0*
*适用项目: NTA (Neural Terminus Architecture)*
*基准文档: 执行方案.md + PROJECT.md*
