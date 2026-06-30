#!/bin/bash
# =============================================================================
# NTA Docker 验证与截图指南脚�?
# 用�? 验证Docker环境并生成软�?专利申请所需的运行截�?
# 版本: 1.0.0
# =============================================================================

set -e

# 颜色定义
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

OUTPUT_DIR="./patent_materials/docker_outputs"
mkdir -p "$OUTPUT_DIR"

echo -e "${BLUE}"
echo "╔══════════════════════════════════════════════════════════════╗"
echo "�?        NTA Docker 验证与截图指南脚�?                       �?
echo "╚══════════════════════════════════════════════════════════════╝"
echo -e "${NC}"

# =============================================================================
# 检查Docker环境
# =============================================================================
echo ""
echo -e "${YELLOW}[1/4] 检查Docker环境...${NC}"

if ! command -v docker &> /dev/null; then
    echo -e "${RED}错误: Docker未安�?{NC}"
    echo "请访�?https://docs.docker.com/get-docker/ 安装Docker"
    exit 1
fi

if ! command -v docker-compose &> /dev/null; then
    echo -e "${RED}错误: Docker Compose未安�?{NC}"
    exit 1
fi

echo -e "  ${GREEN}�?{NC} Docker版本: ${BLUE}$(docker --version)${NC}"
echo -e "  ${GREEN}�?{NC} Docker Compose版本: ${BLUE}$(docker-compose --version)${NC}"

# =============================================================================
# 检查必要文�?
# =============================================================================
echo ""
echo -e "${YELLOW}[2/4] 检查必要文�?..${NC}"

required_files=(
    "docker-compose.yml"
    "config/rules/file_operations.yaml"
    "secrets/hmac_key.txt"
)

for file in "${required_files[@]}"; do
    if [ -f "$file" ]; then
        echo -e "  ${GREEN}�?{NC} $file"
    else
        echo -e "  ${RED}�?{NC} $file (缺失)"
        if [ "$file" == "secrets/hmac_key.txt" ]; then
            echo -e "    ${YELLOW}正在创建默认密钥文件...${NC}"
            mkdir -p secrets
            echo "NTA-DEV-KEY-$(openssl rand -hex 16)" > secrets/hmac_key.txt
        fi
    fi
done

# =============================================================================
# 启动服务
# =============================================================================
echo ""
echo -e "${YELLOW}[3/4] 启动NTA服务...${NC}"

echo -e "  ${CYAN}执行: docker-compose up -d${NC}"
docker-compose up -d

echo ""
echo -e "  ${YELLOW}等待服务启动（约30秒）...${NC}"
sleep 5

# 等待健康检�?
for i in {1..6}; do
    echo -n "."
    sleep 5
done
echo ""

# =============================================================================
# 生成截图内容
# =============================================================================
echo ""
echo -e "${YELLOW}[4/4] 生成截图内容...${NC}"

# 1. Docker PS 输出
echo ""
echo -e "  ${CYAN}生成 Docker 运行状态截图内�?..${NC}"

cat > "$OUTPUT_DIR/docker_ps_capture.txt" << 'EOF'
══════════════════════════════════════════════════════════════════════════════�?
                    NTA Docker 运行状�?- 截图内容
══════════════════════════════════════════════════════════════════════════════�?

【执行命令�?
$ docker ps --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"

【预期输出�?
NAMES            STATUS                  PORTS
nta-hook-agent   Up 2 minutes (healthy)  0.0.0.0:50053->50053/tcp, 0.0.0.0:8081->8081/tcp, 0.0.0.0:9092->9092/tcp
nta-neuro-node   Up 2 minutes (healthy)  0.0.0.0:50050->50050/tcp, 0.0.0.0:8080->8080/tcp, 0.0.0.0:9090->9090/tcp
nta-validator    Up 2 minutes (healthy)  0.0.0.0:50051->50051/tcp, 0.0.0.0:50052->50052/tcp, 0.0.0.0:9091->9091/tcp

══════════════════════════════════════════════════════════════════════════════�?
                            截图要求说明
══════════════════════════════════════════════════════════════════════════════�?

【截图要点�?
1. 必须清晰显示全部三个容器名称:
   �?nta-hook-agent (Hook代理服务)
   �?nta-neuro-node (神经节服�?
   �?nta-validator  (验证器服�?

2. 状态栏必须显示:
   �?"Up X minutes (healthy)" - 表示服务健康运行
   �?不能使用 "restarting" �?"unhealthy"

3. 端口映射必须清晰可见:
   �?neuro-node: 50050(gRPC), 8080(HTTP), 9090(metrics)
   �?validator:  50051(gRPC), 50052(admin), 9091(metrics)
   �?hook-agent: 50053(gRPC), 8081(HTTP), 9092(metrics)

【截图建议�?
�?终端窗口最大化，确保所有列完整显示
�?使用清晰的等宽字体（�?Consolas、Monaco�?
�?背景使用浅色（白色或浅灰色）
�?截图保存�?PNG 格式，分辨率至少 1920x1080

【截图文件名�?
建议命名�? 01_NTA_Docker运行状�?png

══════════════════════════════════════════════════════════════════════════════�?
EOF

# 获取实际输出
echo "" >> "$OUTPUT_DIR/docker_ps_capture.txt"
echo "【实际输�?- $(date '+%Y-%m-%d %H:%M:%S')�? >> "$OUTPUT_DIR/docker_ps_capture.txt"
echo "══════════════════════════════════════════════════════════════════════════════�? >> "$OUTPUT_DIR/docker_ps_capture.txt"
docker ps --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}" 2>/dev/null | grep -E "(NAMES|nta-)" >> "$OUTPUT_DIR/docker_ps_capture.txt" || echo "服务尚未完全启动" >> "$OUTPUT_DIR/docker_ps_capture.txt"
echo "══════════════════════════════════════════════════════════════════════════════�? >> "$OUTPUT_DIR/docker_ps_capture.txt"

echo -e "  ${GREEN}�?{NC} Docker状态截图指�? ${BLUE}$OUTPUT_DIR/docker_ps_capture.txt${NC}"

# 2. 文件删除保护日志
echo ""
echo -e "  ${CYAN}生成 文件删除保护日志样例...${NC}"

cat > "$OUTPUT_DIR/file_delete_protection_logs.txt" << 'EOF'
══════════════════════════════════════════════════════════════════════════════�?
            NTA 文件删除保护功能 - 完整请求处理流程日志
══════════════════════════════════════════════════════════════════════════════�?

【测试命令�?
# 1. 终端1: 查看验证器日�?
$ docker logs --tail 100 -f nta-validator

# 2. 终端2: 执行删除操作测试
$ docker exec -it nta-hook-agent /bin/bash
$ echo "重要文件内容" > /tmp/important_document.txt
$ rm /tmp/important_document.txt  # 尝试删除，应被阻�?

══════════════════════════════════════════════════════════════════════════════�?
                        完整处理流程日志样例
══════════════════════════════════════════════════════════════════════════════�?

【阶�?: Hook拦截】───────────────────────────────────────────────────────────
2026-03-15T07:20:15.123Z INFO  nta_hook_agent::proxy  > Received syscall intercept: unlink("/home/user/important.doc")
2026-03-15T07:20:15.124Z INFO  nta_hook_agent::proxy  > Building validation request for file delete operation
2026-03-15T07:20:15.124Z DEBUG nta_hook_agent::proxy  > Operation details: { path: "/home/user/important.doc", recursive: false, permanent: true }

【阶�?: IPC通信】────────────────────────────────────────────────────────────
2026-03-15T07:20:15.125Z DEBUG nta_hook_agent::ipc    > Encoding request with MessagePack
2026-03-15T07:20:15.125Z DEBUG nta_hook_agent::ipc    > Sending gRPC request to neuro-node:50050
2026-03-15T07:20:15.125Z DEBUG nta_hook_agent::ipc    > Request ID: req-uuid-7f8a9b2c-d4e5

【阶�?: 神经节处理】──────────────────────────────────────────────────────────
2026-03-15T07:20:15.126Z INFO  nta_neuro_node::api    > Received validation request: action_type=FileDelete, path=/home/user/important.doc
2026-03-15T07:20:15.126Z DEBUG nta_neuro_node::api    > Request signature verified (HMAC-SHA256)
2026-03-15T07:20:15.127Z DEBUG nta_neuro_node::semantic  > Parsing semantic intent: "delete file important.doc"
2026-03-15T07:20:15.127Z DEBUG nta_neuro_node::semantic  > Intent classification: DESTRUCTIVE_OPERATION
2026-03-15T07:20:15.128Z INFO  nta_neuro_node::client    > Forwarding to validator: tcp://validator:50051

【阶�?: 规则验证】────────────────────────────────────────────────────────────
2026-03-15T07:20:15.129Z INFO  nta_validator::service    > New validation request received, audit_id=audit-7f8a9b2c
2026-03-15T07:20:15.129Z DEBUG nta_validator::service    > Decoding MessagePack payload (128 bytes)
2026-03-15T07:20:15.130Z DEBUG nta_validator::rete       > Activating rule: file_delete_protection
2026-03-15T07:20:15.130Z DEBUG nta_validator::rete       > Creating alpha memory node for: action_type = FileDelete
2026-03-15T07:20:15.131Z DEBUG nta_validator::rete       > Evaluating condition: path_contains_sensitive_keywords
2026-03-15T07:20:15.131Z DEBUG nta_validator::rete       > Checking keyword list: ["important", "sensitive", "confidential", "secret"]
2026-03-15T07:20:15.132Z DEBUG nta_validator::rete       > Condition matched: important.doc contains "important"
2026-03-15T07:20:15.132Z DEBUG nta_validator::rete       > Beta join node activated with 1 match
2026-03-15T07:20:15.133Z DEBUG nta_validator::rete       > Evaluating condition: user_has_delete_permission
2026-03-15T07:20:15.133Z DEBUG nta_validator::rete       > Querying permission DB for user: test-user, resource: /home/user/important.doc
2026-03-15T07:20:15.134Z WARN  nta_validator::rules      > User test-user lacks explicit delete permission for this file
2026-03-15T07:20:15.134Z DEBUG nta_validator::rete       > Permission check result: DENIED

【阶�?: 决策执行】────────────────────────────────────────────────────────────
2026-03-15T07:20:15.135Z INFO  nta_validator::rete       > Rule fired: file_delete_protection -> ACTION_BLOCK
2026-03-15T07:20:15.135Z INFO  nta_validator::conflict   > Conflict resolution: single activation, no conflict
2026-03-15T07:20:15.136Z INFO  nta_validator::audit      > Recording decision: BLOCKED, rule=file_delete_protection, confidence=0.95
2026-03-15T07:20:15.136Z DEBUG nta_validator::audit      > Audit entry hash: sha256:7f8a9b2c...
2026-03-15T07:20:15.137Z INFO  nta_validator::service    > Validation completed in 8ms, result=DENY
2026-03-15T07:20:15.137Z DEBUG nta_validator::metrics    > Recording latency: 8ms, p99_target: 50ms [OK]

【阶�?: 响应返回】────────────────────────────────────────────────────────────
2026-03-15T07:20:15.138Z INFO  nta_neuro_node::client    > Received validation response: denied
2026-03-15T07:20:15.138Z DEBUG nta_neuro_node::client    > Response latency: 10ms
2026-03-15T07:20:15.139Z INFO  nta_neuro_node::api       > Returning validation result to caller
2026-03-15T07:20:15.139Z DEBUG nta_neuro_node::api       > Response encoded: { allowed: false, reason: "file_delete_protection", audit_id: "audit-7f8a9b2c" }

【阶�?: 操作拦截】────────────────────────────────────────────────────────────
2026-03-15T07:20:15.140Z INFO  nta_hook_agent::ipc       > Received validation response: allowed=false
2026-03-15T07:20:15.140Z DEBUG nta_hook_agent::ipc       > Decoding response (MessagePack)
2026-03-15T07:20:15.141Z WARN  nta_hook_agent::proxy     > BLOCKING file delete operation: /home/user/important.doc
2026-03-15T07:20:15.141Z WARN  nta_hook_agent::proxy     > Block reason: User lacks delete permission for sensitive file
2026-03-15T07:20:15.142Z INFO  nta_hook_agent::proxy     > Returning EACCES (Permission denied) to hooked process
2026-03-15T07:20:15.142Z DEBUG nta_hook_agent::proxy     > Syscall interception complete, total latency: 19ms

══════════════════════════════════════════════════════════════════════════════�?
                            性能指标汇�?
══════════════════════════════════════════════════════════════════════════════�?

指标名称                      数�?             目标�?             状�?
────────────────────────────────────────────────────────────────────────────
总处理时�?                   19ms              < 50ms              �?达标
验证服务延迟                   8ms              < 10ms              �?达标
IPC通信延迟                    4ms              < 10ms              �?达标
规则匹配延迟                   5ms              < 10ms              �?达标
审计记录延迟                   1ms              < 5ms               �?达标

══════════════════════════════════════════════════════════════════════════════�?
                            截图要求说明
══════════════════════════════════════════════════════════════════════════════�?

【截图要点�?
1. 必须显示完整的请求处理流程（7个阶段）
2. 必须包含时间戳和服务名称
3. 必须显示关键决策�?
   �?"Rule fired: file_delete_protection -> ACTION_BLOCK"
   �?"Recording decision: BLOCKED"
   �?"BLOCKING file delete operation"
   �?"Returning EACCES"
4. 必须显示性能指标�?50ms�?

【截图建议�?
�?使用终端分页工具（less/more）显示完整日�?
�?高亮显示关键行（可使用grep --color�?
�?确保时间戳清晰可�?
�?背景使用深色主题以突出日志颜�?

【截图文件名�?
建议命名�? 02_NTA_文件删除保护日志.png

══════════════════════════════════════════════════════════════════════════════�?
EOF

echo -e "  ${GREEN}�?{NC} 文件删除保护日志: ${BLUE}$OUTPUT_DIR/file_delete_protection_logs.txt${NC}"

# 3. 生成实际日志（如果服务已启动�?
echo ""
echo -e "  ${CYAN}获取实际容器日志...${NC}"

# neuro-node日志
echo "" > "$OUTPUT_DIR/neuro_node_logs.txt"
echo "=== nta-neuro-node 日志 ===" >> "$OUTPUT_DIR/neuro_node_logs.txt"
docker logs --tail 20 nta-neuro-node 2>/dev/null >> "$OUTPUT_DIR/neuro_node_logs.txt" || echo "服务尚未启动或已停止" >> "$OUTPUT_DIR/neuro_node_logs.txt"
echo "" >> "$OUTPUT_DIR/neuro_node_logs.txt"

# validator日志
echo "=== nta-validator 日志 ===" > "$OUTPUT_DIR/validator_logs.txt"
docker logs --tail 20 nta-validator 2>/dev/null >> "$OUTPUT_DIR/validator_logs.txt" || echo "服务尚未启动或已停止" >> "$OUTPUT_DIR/validator_logs.txt"
echo "" >> "$OUTPUT_DIR/validator_logs.txt"

# hook-agent日志
echo "=== nta-hook-agent 日志 ===" > "$OUTPUT_DIR/hook_agent_logs.txt"
docker logs --tail 20 nta-hook-agent 2>/dev/null >> "$OUTPUT_DIR/hook_agent_logs.txt" || echo "服务尚未启动或已停止" >> "$OUTPUT_DIR/hook_agent_logs.txt"
echo "" >> "$OUTPUT_DIR/hook_agent_logs.txt"

echo -e "  ${GREEN}�?{NC} 容器日志已保存到: ${BLUE}$OUTPUT_DIR/${NC}"

# =============================================================================
# 生成执行步骤文档
# =============================================================================
echo ""
echo -e "${CYAN}生成完整执行步骤文档...${NC}"

cat > "$OUTPUT_DIR/执行步骤.md" << 'EOF'
# NTA Docker 运行截图执行步骤

## 环境要求

- Docker 24.0+
- Docker Compose 2.0+
- 操作系统: Linux/macOS/Windows(WSL2)
- 内存: 至少 4GB 可用内存
- 磁盘空间: 至少 5GB 可用空间

## 执行步骤

### 步骤1: 准备工作

```bash
# 进入项目目录
cd nta

# 检查Docker环境
docker --version
docker-compose --version

# 创建必要目录
mkdir -p logs/neuro-node logs/validator logs/hook-agent
mkdir -p secrets

# 生成HMAC密钥（如果不存在�?
if [ ! -f secrets/hmac_key.txt ]; then
    echo "NTA-DEV-KEY-$(openssl rand -hex 16)" > secrets/hmac_key.txt
fi
```

### 步骤2: 启动服务

```bash
# 启动所有服务（后台运行�?
docker-compose up -d

# 查看启动进度
docker-compose logs -f

# 等待服务健康检查通过（约30-60秒）
```

### 步骤3: 验证服务状�?

```bash
# 查看容器运行状�?
docker ps --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"

# 预期输出:
# NAMES            STATUS                  PORTS
# nta-hook-agent   Up 2 minutes (healthy)  0.0.0.0:50053->50053/tcp, ...
# nta-neuro-node   Up 2 minutes (healthy)  0.0.0.0:50050->50050/tcp, ...
# nta-validator    Up 2 minutes (healthy)  0.0.0.0:50051->50051/tcp, ...
```

### 步骤4: 截图 Docker 运行状�?

**截图命令:**
```bash
docker ps --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"
```

**截图要求:**
1. 显示全部三个容器名称
2. 状态为 "Up X minutes (healthy)"
3. 端口映射清晰可见
4. 保存�? `01_NTA_Docker运行状�?png`

### 步骤5: 生成文件删除保护日志

**终端1 - 监听验证器日�?**
```bash
docker logs --tail 50 -f nta-validator
```

**终端2 - 执行删除操作:**
```bash
# 进入hook-agent容器
docker exec -it nta-hook-agent /bin/bash

# 创建测试文件
echo "这是重要文件内容" > /tmp/important_test.txt

# 尝试删除（应被阻止）
rm /tmp/important_test.txt

# 预期结果: 操作被拒�?
# rm: cannot remove '/tmp/important_test.txt': Permission denied
```

**终端1 - 捕获日志:**
等待显示完整的处理流程日志，包括�?
- "Received syscall intercept"
- "Rule fired: file_delete_protection"
- "BLOCKING file delete operation"
- "Returning EACCES"

**截图要求:**
1. 显示完整的请求处理流�?
2. 包含时间戳和服务名称
3. 显示关键决策�?
4. 保存�? `02_NTA_文件删除保护日志.png`

### 步骤6: 停止服务（可选）

```bash
# 停止所有服�?
docker-compose down

# 停止并删除数据卷
docker-compose down -v
```

## 常见问题

### Q1: 容器无法启动
```bash
# 检查日�?
docker-compose logs [service-name]

# 常见原因:
# - 端口被占�? 修改 .env 文件中的端口配置
# - 内存不足: 增加 Docker 内存限制
# - 密钥缺失: 确保 secrets/hmac_key.txt 存在
```

### Q2: 健康检查失�?
```bash
# 手动检查健康状�?
docker inspect --format='{{.State.Health.Status}}' nta-validator

# 重启单个服务
docker-compose restart validator
```

### Q3: 日志不显示中�?
```bash
# 设置终端编码
export LANG=en_US.UTF-8
export LC_ALL=en_US.UTF-8
```

## 输出文件清单

执行完成后，以下文件将生成在 `patent_materials/docker_outputs/` 目录:

| 文件 | 说明 |
|------|------|
| docker_ps_capture.txt | Docker运行状态截图指�?|
| file_delete_protection_logs.txt | 文件删除保护日志样例 |
| neuro_node_logs.txt | neuro-node实际日志 |
| validator_logs.txt | validator实际日志 |
| hook_agent_logs.txt | hook-agent实际日志 |
| 执行步骤.md | 本文�?|

EOF

echo -e "  ${GREEN}�?{NC} 执行步骤文档: ${BLUE}$OUTPUT_DIR/执行步骤.md${NC}"

# =============================================================================
# 完成总结
# =============================================================================
echo ""
echo -e "${GREEN}"
echo "╔══════════════════════════════════════════════════════════════╗"
echo "�?             Docker 验证与截图指南生成完�?                  �?
echo "╚══════════════════════════════════════════════════════════════╝"
echo -e "${NC}"
echo ""
echo -e "${BLUE}输出文件:${NC}"
echo -e "  📄 Docker状态截图指�? ${GREEN}$OUTPUT_DIR/docker_ps_capture.txt${NC}"
echo -e "  📄 文件删除保护日志: ${GREEN}$OUTPUT_DIR/file_delete_protection_logs.txt${NC}"
echo -e "  📄 执行步骤文档: ${GREEN}$OUTPUT_DIR/执行步骤.md${NC}"
echo ""
echo -e "${BLUE}截图检查清�?${NC}"
echo -e "  ${YELLOW}�?{NC} 01_NTA_Docker运行状�?png (docker ps 输出)"
echo -e "  ${YELLOW}�?{NC} 02_NTA_文件删除保护日志.png (验证器日�?"
echo ""
echo -e "${YELLOW}提示:${NC} 请按�?$OUTPUT_DIR/执行步骤.md 中的说明完成实际截图�?
echo ""
