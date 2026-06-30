#!/bin/bash
# =============================================================================
# NTA 软著代码包准备脚�?(双轨申请�?
# 用�? 生成符合软件著作权申请要求的源代码包
# 版本: 2.0.0
# =============================================================================

set -e

# 颜色定义
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# 配置
PROJECT_NAME="NTA"
PROJECT_FULL_NAME="NTA神经终点架构系统"
VERSION="1.0.0"
OUTPUT_DIR="./patent_materials/软著代码�?
SOURCE_DIR="./softcopy_clean"
DATE=$(date +%Y%m%d)
DATETIME=$(date '+%Y-%m-%d %H:%M:%S')

echo -e "${BLUE}"
echo "╔══════════════════════════════════════════════════════════════╗"
echo "�?         NTA 软著代码包准备脚�?(双轨申请�?                �?
echo "╚══════════════════════════════════════════════════════════════╝"
echo -e "${NC}"

# 检查源目录
if [ ! -d "$SOURCE_DIR" ]; then
    echo -e "${RED}错误: 源目�?$SOURCE_DIR 不存�?{NC}"
    echo "请先运行项目清理流程生成 softcopy_clean 目录"
    exit 1
fi

# 创建输出目录
mkdir -p "$OUTPUT_DIR"

# =============================================================================
# [1/6] 统计源代码信�?
# =============================================================================
echo ""
echo -e "${YELLOW}[1/6] 统计源代码信�?..${NC}"

FILE_COUNT=$(find "$SOURCE_DIR" -name "*.rs" | wc -l)
LINE_COUNT=$(find "$SOURCE_DIR" -name "*.rs" -exec cat {} \; | wc -l)
CORE_FILE_COUNT=$(find "$SOURCE_DIR/nta-core-sdk" -name "*.rs" 2>/dev/null | wc -l)
ENTERPRISE_FILE_COUNT=$(find "$SOURCE_DIR/nta-enterprise" -name "*.rs" 2>/dev/null | wc -l)
SIZE=$(du -sh "$SOURCE_DIR" | cut -f1)

echo -e "  ${GREEN}�?{NC} Rust 源文件总数: ${BLUE}$FILE_COUNT${NC} �?
echo -e "  ${GREEN}�?{NC}  - nta-core-sdk: ${BLUE}$CORE_FILE_COUNT${NC} �?
echo -e "  ${GREEN}�?{NC}  - nta-enterprise: ${BLUE}$ENTERPRISE_FILE_COUNT${NC} �?
echo -e "  ${GREEN}�?{NC} 代码总行�? ${BLUE}$LINE_COUNT${NC} �?
echo -e "  ${GREEN}�?{NC} 总大�? ${BLUE}$SIZE${NC}"

# =============================================================================
# [2/6] 生成源代码清�?
# =============================================================================
echo ""
echo -e "${YELLOW}[2/6] 生成源代码清�?..${NC}"

cat > "$OUTPUT_DIR/源代码清�?txt" << EOF
================================================================================
                    软件著作权登记源代码清单
================================================================================

软件名称: ${PROJECT_FULL_NAME}
版本�? V${VERSION}
开发完成日�? 2026�?
编程语言: Rust

--------------------------------------------------------------------------------
                            代码统计信息
--------------------------------------------------------------------------------
源文件总数: ${FILE_COUNT} �?
  - nta-core-sdk模块: ${CORE_FILE_COUNT} �?
  - nta-enterprise模块: ${ENTERPRISE_FILE_COUNT} �?
代码总行�? ${LINE_COUNT} �?
总大�? ${SIZE}

--------------------------------------------------------------------------------
                            源代码文件列�?
--------------------------------------------------------------------------------
EOF

# 添加文件列表（带行号�?
find "$SOURCE_DIR" -name "*.rs" | sort | nl -w4 -s'. ' >> "$OUTPUT_DIR/源代码清�?txt"

# 添加模块说明
cat >> "$OUTPUT_DIR/源代码清�?txt" << EOF

--------------------------------------------------------------------------------
                            主要功能模块说明
--------------------------------------------------------------------------------
【nta-core-sdk 模块】开源SDK部分
  - hook_interface/: 系统调用Hook接口实现
      * 支持Windows/Linux/macOS三平�?
      * 提供文件操作拦截功能
  - shared_types/: 共享类型定义
      * 动作Schema定义
      * 验证结果类型
      * 审计日志格式

【nta-enterprise 模块】企业级服务
  - rete_network/: RETE规则引擎核心
      * Alpha网络：条件节点索�?
      * Beta网络：连接节点匹�?
      * 工作内存：事实存�?
  - rule_engine/: 规则引擎
      * DSL规则定义
      * 规则编译�?
      * 时序规则支持
  - validator_service/: 验证服务
      * gRPC服务接口
      * 熔断器机�?
      * 降级策略
  - input_parser/: 输入解析
      * MessagePack反序列化
      * HMAC签名验证
      * 重放攻击防护
  - persistence/: 数据持久�?
      * SQLite数据库操�?
      * 审计日志存储
      * Merkle树完整�?
  - ipc/: 进程间通信
      * gRPC客户�?
      * 编解码器
      * 安全传输�?
  - advanced_rules/: 高级规则
      * GDPR合规检�?
      * HIPAA合规检�?
      * PCI-DSS合规检�?
      * 威胁情报匹配
  - ml_enhanced/: ML增强
      * 异常检�?
      * 语义相似度分�?

--------------------------------------------------------------------------------
清单生成日期: ${DATETIME}
================================================================================
EOF

echo -e "  ${GREEN}�?{NC} 源代码清单已生成: ${BLUE}源代码清�?txt${NC}"

# =============================================================================
# [3/6] 复制源代�?
# =============================================================================
echo ""
echo -e "${YELLOW}[3/6] 复制源代码到输出目录...${NC}"

mkdir -p "$OUTPUT_DIR/source"

# 使用rsync或cp复制
cp -r "$SOURCE_DIR"/* "$OUTPUT_DIR/source/" 2>/dev/null || {
    echo -e "${YELLOW}警告: cp命令失败，尝试使用rsync...${NC}"
    if command -v rsync &> /dev/null; then
        rsync -av "$SOURCE_DIR/" "$OUTPUT_DIR/source/"
    else
        echo -e "${RED}错误: 无法复制源代�?{NC}"
        exit 1
    fi
}

echo -e "  ${GREEN}�?{NC} 源代码已复制�? ${BLUE}$OUTPUT_DIR/source/${NC}"

# =============================================================================
# [4/6] 生成软著申请说明文档
# =============================================================================
echo ""
echo -e "${YELLOW}[4/6] 生成软著申请说明文档...${NC}"

cat > "$OUTPUT_DIR/软件著作权说明文�?md" << 'EOF'
# NTA神经终点架构系统 软件著作权申请说�?

## 一、软件基本信�?

| 项目 | 内容 |
|------|------|
| **软件全称** | NTA神经终点架构系统 |
| **软件简�?* | NTA |
| **版本�?* | V1.0 |
| **开发完成日�?* | 2026�?�?|
| **首次发表日期** | 未发�?|
| **软件开发环�?* | Rust 1.75+, Docker, Linux |
| **软件运行环境** | Linux/Windows/macOS + Docker |
| **编程语言** | Rust |
| **软件用�?* | AI Agent行为安全验证与控制系�?|

## 二、软件技术特�?

### 2.1 核心技术创�?

1. **RETE规则引擎优化算法**
   - 采用改进的RETE网络结构
   - 支持<10ms的规则匹配延�?
   - 实现P99<50ms的验证响�?

2. **系统调用Hook技�?*
   - 跨平台Hook接口（Windows/Linux/macOS�?
   - 支持文件操作、网络操作拦�?
   - 零拷贝数据传�?

3. **语义验证架构**
   - 神经�?验证�?代理三层架构
   - gRPC高性能IPC通信
   - MessagePack二进制序列化

4. **安全加固机制**
   - HMAC-SHA256签名验证
   - 防重放攻击保�?
   - Merkle树审计日志完整�?

### 2.2 主要功能模块

```
┌─────────────────────────────────────────────────────────────�?
�?                    NTA神经终点架构系统                      �?
├─────────────────────────────────────────────────────────────�?
�? ┌──────────────�? ┌──────────────�? ┌──────────────�?     �?
�? �?nta-core-sdk �? │nta-enterprise�? �?  配置文件    �?     �?
�? �?  (开�?     �? �?  (企业�?   �? �?             �?     �?
�? ├──────────────�? ├──────────────�? ├──────────────�?     �?
�? │�?Hook接口    �? │�?RETE引擎    �? │�?验证规则    �?     �?
�? │�?共享类型    �? │�?规则引擎    �? │�?服务配置    �?     �?
�? │�?SDK客户�?  �? │�?验证服务    �? │�?安全策略    �?     �?
�? │�?错误处理    �? │�?持久化层    �? �?             �?     �?
�? �?             �? │�?IPC通信     �? �?             �?     �?
�? �?             �? │�?合规检�?   �? �?             �?     �?
�? └──────────────�? └──────────────�? └──────────────�?     �?
└─────────────────────────────────────────────────────────────�?
```

## 三、代码组织结�?

### 3.1 nta-core-sdk 模块结构

```
nta-core-sdk/src/
├── lib.rs                      # SDK入口，模块导�?
├── hook_interface/             # Hook接口实现 (12个文�?
�?  ├── mod.rs                  # 模块定义
�?  ├── types.rs                # 核心类型定义
�?  ├── manager.rs              # Hook管理�?
�?  ├── encoder.rs              # 数据编码�?
�?  ├── backend.rs              # 后端抽象
�?  ├── linux.rs                # Linux平台实现
�?  ├── macos.rs                # macOS平台实现
�?  ├── windows.rs              # Windows平台接口
�?  ├── windows_impl.rs         # Windows平台实现
�?  ├── compatibility.rs        # 兼容性处�?
�?  └── error.rs                # 错误类型
└── shared_types/               # 共享类型定义 (7个文�?
    ├── mod.rs                  # 模块定义
    ├── action_schema.rs        # 动作Schema
    ├── validation_result.rs    # 验证结果
    ├── audit_log.rs            # 审计日志
    ├── semantic.rs             # 语义类型
    ├── modification.rs         # 修改操作
    └── error.rs                # 共享错误
```

### 3.2 nta-enterprise 模块结构

```
nta-enterprise/src/
├── lib.rs                      # 企业版入�?
├── rete_network/               # RETE规则引擎核心 (8个文�?
�?  ├── alpha_network.rs        # Alpha网络实现
�?  ├── beta_network.rs         # Beta网络实现
�?  ├── rule_engine.rs          # 规则引擎主逻辑
�?  ├── working_memory.rs       # 工作内存管理
�?  ├── conflict_resolver.rs    # 冲突解决�?
�?  └── ...
├── rule_engine/                # 规则引擎 (8个文�?
�?  ├── engine.rs               # 引擎主逻辑
�?  ├── dsl.rs                  # 领域特定语言
�?  ├── compiler.rs             # 规则编译�?
�?  ├── temporal.rs             # 时序规则
�?  └── ...
├── validator_service/          # 验证服务 (8个文�?
�?  ├── service.rs              # gRPC服务实现
�?  ├── circuit_breaker.rs      # 熔断�?
�?  ├── degradation.rs          # 降级策略
�?  └── ...
├── input_parser/               # 输入解析 (8个文�?
�?  ├── deserializer.rs         # MessagePack反序列化
�?  ├── signature_verifier.rs   # HMAC签名验证
�?  ├── replay_checker.rs       # 重放检�?
�?  └── ...
├── persistence/                # 数据持久�?(9个文�?
�?  ├── db.rs                   # 数据库连�?
�?  ├── audit_store.rs          # 审计存储
�?  ├── merkle.rs               # Merkle树实�?
�?  └── ...
├── ipc/                        # 进程通信 (8个文�?
�?  ├── client.rs               # gRPC客户�?
�?  ├── codec.rs                # 编解码器
�?  ├── security.rs             # 安全�?
�?  └── ...
├── advanced_rules/             # 高级规则 (9个文�?
�?  ├── compliance/             # 合规检�?
�?  └── threat_intel/           # 威胁情报
└── ml_enhanced/                # ML增强 (3个文�?
    ├── anomaly_detection.rs    # 异常检�?
    └── semantic_similarity.rs  # 语义相似�?
```

## 四、编译运行说�?

### 4.1 环境要求

- **操作系统**: Linux (Ubuntu 22.04+), Windows 10+, macOS 12+
- **Rust版本**: 1.75.0 或更�?
- **依赖工具**: Docker 24.0+, Docker Compose 2.0+
- **可选依�?*: PostgreSQL 14+ (高级部署)

### 4.2 编译步骤

```bash
# 1. 克隆代码仓库
git clone [repository-url]
cd nta

# 2. 编译核心SDK
cd nta-core-sdk
cargo build --release

# 3. 编译企业版服�?
cd ../nta-enterprise
cargo build --release

# 4. 运行测试
cargo test --workspace
```

### 4.3 Docker部署

```bash
# 启动所有服�?
docker-compose up -d

# 查看服务状�?
docker ps

# 查看日志
docker-compose logs -f
```

## 五、独创性声�?

本软件在以下方面具有独创性：

1. **架构设计独创�?*: 首创神经�?验证�?代理三层架构，实现AI Agent行为的细粒度控制
2. **算法优化独创�?*: 针对安全验证场景优化的RETE算法实现，达�?10ms延迟
3. **跨平台Hook独创�?*: 统一的跨平台系统调用Hook接口，支持Windows/Linux/macOS
4. **安全机制独创�?*: 结合HMAC签名、重放防护、Merkle审计的多层安全机�?

## 六、版权声�?

本软件著作权�?[著作权人名称] 所有�?
未经许可，不得复制、修改、传播本软件及其文档�?

---

**文档版本**: V1.0  
**生成日期**: 2026�?�?5�? 
**软件版本**: NTA 0.1.0-alpha
EOF

echo -e "  ${GREEN}�?{NC} 软件著作权说明文档已生成: ${BLUE}软件著作权说明文�?md${NC}"

# =============================================================================
# [5/6] 生成代码提取说明（用于提交前30页和�?0页）
# =============================================================================
echo ""
echo -e "${YELLOW}[5/6] 生成代码提取说明...${NC}"

cat > "$OUTPUT_DIR/代码提取说明.txt" << EOF
================================================================================
                    软件著作权源代码提取说明
================================================================================

根据《计算机软件著作权登记办法》要求，需提交源代码的�?0页和�?0页�?

--------------------------------------------------------------------------------
提取方法
--------------------------------------------------------------------------------

方法1: 按模块提取（推荐�?
--------------------------
由于本软件采用模块化设计，建议按模块分别提取�?

【前30页代码】从以下文件按顺序提取：
1. nta-core-sdk/src/lib.rs
2. nta-core-sdk/src/hook_interface/mod.rs
3. nta-core-sdk/src/hook_interface/types.rs
4. nta-core-sdk/src/hook_interface/manager.rs
5. nta-core-sdk/src/shared_types/mod.rs
6. nta-core-sdk/src/shared_types/action_schema.rs
7. nta-enterprise/src/lib.rs
8. nta-enterprise/src/rete_network/mod.rs
9. nta-enterprise/src/rete_network/types.rs
10. nta-enterprise/src/rete_network/alpha_network.rs
...
（提取至�?0页为止）

【后30页代码】从以下文件按顺序提取：
1. nta-enterprise/src/persistence/merkle.rs
2. nta-enterprise/src/persistence/migration.rs
3. nta-enterprise/src/advanced_rules/compliance/gdpr.rs
4. nta-enterprise/src/advanced_rules/compliance/hipaa.rs
5. nta-enterprise/src/advanced_rules/compliance/pci_dss.rs
6. nta-enterprise/src/advanced_rules/threat_intel/ioc_matcher.rs
7. nta-enterprise/src/advanced_rules/threat_intel/feed_processor.rs
8. nta-enterprise/src/ml_enhanced/anomaly_detection.rs
9. nta-enterprise/src/ml_enhanced/semantic_similarity.rs
...
（提取至�?0页为止）

方法2: 使用脚本自动提取
-----------------------
可以使用以下命令生成连续代码文件�?

# 合并所�?rs文件（保持目录结构顺序）
find source -name "*.rs" | sort > file_list.txt

# 生成连续代码文件
cat \$(cat file_list.txt) > continuous_source.txt

# 提取�?0页（�?800行）
head -n 1800 continuous_source.txt > source_front_30pages.txt

# 提取�?0页（�?800行）
tail -n 1800 continuous_source.txt > source_back_30pages.txt

--------------------------------------------------------------------------------
格式要求
--------------------------------------------------------------------------------
1. 每页50行（含空行）
2. 字体: 宋体/Consolas，字�? 小五/9pt
3. 行号: �?行显示行�?
4. 页眉: 显示软件名称和版�?
5. 页脚: 显示页码

--------------------------------------------------------------------------------
打印设置
--------------------------------------------------------------------------------
纸张: A4
页边�? 上下2.54cm，左�?.17cm
行距: 单倍行�?
代码高亮: 不需要（黑白打印�?

================================================================================
说明生成日期: ${DATETIME}
================================================================================
EOF

echo -e "  ${GREEN}�?{NC} 代码提取说明已生�? ${BLUE}代码提取说明.txt${NC}"

# =============================================================================
# [6/6] 打包输出
# =============================================================================
echo ""
echo -e "${YELLOW}[6/6] 打包源代�?..${NC}"

cd "$OUTPUT_DIR"

# 创建ZIP�?
ZIP_NAME="../NTA_软著源代码_${DATE}.zip"
if command -v zip &> /dev/null; then
    zip -r "$ZIP_NAME" . -x "*.DS_Store" -x "*/\.*"
else
    echo -e "${YELLOW}警告: zip命令不可用，请手动打�?{NC}"
fi

cd - > /dev/null

# =============================================================================
# 完成总结
# =============================================================================
echo ""
echo -e "${GREEN}"
echo "╔══════════════════════════════════════════════════════════════╗"
echo "�?                   软著代码包准备完�?                       �?
echo "╚══════════════════════════════════════════════════════════════╝"
echo -e "${NC}"
echo ""
echo -e "${BLUE}输出位置:${NC}"
echo -e "  📦 完整�? ${GREEN}patent_materials/NTA_软著源代码_${DATE}.zip${NC}"
echo -e "  📁 源代�? ${GREEN}$OUTPUT_DIR/source/${NC}"
echo -e "  📄 清单文件: ${GREEN}$OUTPUT_DIR/源代码清�?txt${NC}"
echo -e "  📄 说明文档: ${GREEN}$OUTPUT_DIR/软件著作权说明文�?md${NC}"
echo -e "  📄 提取说明: ${GREEN}$OUTPUT_DIR/代码提取说明.txt${NC}"
echo ""
echo -e "${BLUE}申请检查清�?${NC}"
echo -e "  ${YELLOW}�?{NC} 源代码清�?(源代码清�?txt)"
echo -e "  ${YELLOW}�?{NC} 源程序代码前30页和�?0�?(需手动提取)"
echo -e "  ${YELLOW}�?{NC} 软件说明�?操作手册 (软件著作权说明文�?md可作为参�?"
echo -e "  ${YELLOW}�?{NC} 身份证明文件"
echo -e "  ${YELLOW}�?{NC} 权利保证�?
echo ""
echo -e "${BLUE}提示:${NC} 提交软著申请时，请将压缩包作为源代码附件提交�?
echo ""
