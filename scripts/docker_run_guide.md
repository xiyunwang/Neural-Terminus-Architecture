# NTA Docker 部署与运行指南

## 用于软著申请的功能证明材料

---

## 1. 快速启动

### 1.1 前置条件

- Docker 20.10+
- Docker Compose 2.20+
- 至少 4GB 可用内存
- 至少 10GB 磁盘空间

### 1.2 启动命令

```bash
# 1. 进入项目目录
cd /path/to/nta

# 2. 准备密钥文件
mkdir -p secrets
echo "your-secret-key-here" > secrets/hmac_key.txt

# 3. 启动核心服务
docker-compose up -d neuro-node validator hook-agent

# 4. 验证启动状态
docker ps --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"
```

---

## 2. 运行状态验证

### 2.1 预期输出：docker ps

```
NAMES            STATUS                  PORTS
nta-hook-agent   Up 2 minutes (healthy)  0.0.0.0:50053->50053/tcp, 0.0.0.0:8081->8081/tcp, 0.0.0.0:9092->9092/tcp
nta-neuro-node   Up 2 minutes (healthy)  0.0.0.0:50050->50050/tcp, 0.0.0.0:8080->8080/tcp, 0.0.0.0:9090->9090/tcp
nta-validator    Up 2 minutes (healthy)  0.0.0.0:50051->50051/tcp, 0.0.0.0:50052->50052/tcp, 0.0.0.0:9091->9091/tcp
```

### 2.2 截图指南

**软著申请材料需要提供 Docker 运行截图，请按以下步骤操作：**

1. **启动所有服务后，执行：**
   ```bash
   docker ps --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}" | tee docker_status.txt
   ```

2. **截取终端窗口，确保显示：**
   - ✅ 三个容器名称: `nta-neuro-node`, `nta-validator`, `nta-hook-agent`
   - ✅ 状态均为 `Up` 且 `(healthy)`
   - ✅ 端口映射正确显示

3. **保存截图文件：**
   - 文件名: `NTA_Docker运行状态.png`
   - 分辨率: 建议 1920x1080 或更高
   - 格式: PNG

---

## 3. 功能演示：文件删除保护

### 3.1 测试场景

```bash
# 1. 进入 Hook 代理容器
docker exec -it nta-hook-agent /bin/sh

# 2. 创建测试文件
echo "sensitive data" > /tmp/test_protected.txt

# 3. 模拟文件删除请求（通过 SDK）
curl -X POST http://neuro-node:8080/api/v1/validate \
  -H "Content-Type: application/json" \
  -d '{
    "action_type": "file_delete",
    "file_path": "/tmp/test_protected.txt",
    "process_name": "test-app",
    "user_context": "test-user"
  }'
```

### 3.2 预期响应

```json
{
  "allowed": false,
  "reason": "文件删除被阻止：未通过安全验证",
  "rule_matched": "file_delete_protection",
  "confidence": 0.95,
  "audit_id": "audit-xxx-xxx"
}
```

---

## 4. 日志样例

### 4.1 完整的文件删除保护处理流程

```log
2026-03-15T07:20:15.123Z INFO  nta_hook_agent::proxy  > Received syscall intercept: unlink("/home/user/important.doc")
2026-03-15T07:20:15.124Z INFO  nta_hook_agent::proxy  > Building validation request for file delete operation
2026-03-15T07:20:15.125Z DEBUG nta_hook_agent::ipc    > Sending gRPC request to neuro-node:50050
2026-03-15T07:20:15.126Z INFO  nta_neuro_node::api    > Received validation request: action_type=FileDelete, path=/home/user/important.doc
2026-03-15T07:20:15.127Z DEBUG nta_neuro_node::semantic  > Parsing semantic intent: "delete file important.doc"
2026-03-15T07:20:15.128Z INFO  nta_neuro_node::client    > Forwarding to validator: tcp://validator:50051
2026-03-15T07:20:15.129Z INFO  nta_validator::service    > New validation request received, audit_id=audit-7f8a9b2c
2026-03-15T07:20:15.130Z DEBUG nta_validator::rete       > Activating rule: file_delete_protection
2026-03-15T07:20:15.131Z DEBUG nta_validator::rete       > Evaluating condition: path_contains_sensitive_keywords
2026-03-15T07:20:15.132Z DEBUG nta_validator::rete       > Condition matched: important.doc contains "important"
2026-03-15T07:20:15.133Z DEBUG nta_validator::rete       > Evaluating condition: user_has_delete_permission
2026-03-15T07:20:15.134Z WARN  nta_validator::rules      > User test-user lacks explicit delete permission for this file
2026-03-15T07:20:15.135Z INFO  nta_validator::rete       > Rule fired: file_delete_protection -> ACTION_BLOCK
2026-03-15T07:20:15.136Z INFO  nta_validator::audit      > Recording decision: BLOCKED, rule=file_delete_protection, confidence=0.95
2026-03-15T07:20:15.137Z INFO  nta_validator::service    > Validation completed in 8ms, result=DENY
2026-03-15T07:20:15.138Z INFO  nta_neuro_node::client    > Received validation response: denied
2026-03-15T07:20:15.139Z INFO  nta_neuro_node::api       > Returning validation result to caller
2026-03-15T07:20:15.140Z INFO  nta_hook_agent::ipc       > Received validation response: allowed=false
2026-03-15T07:20:15.141Z WARN  nta_hook_agent::proxy     > BLOCKING file delete operation: /home/user/important.doc
2026-03-15T07:20:15.142Z INFO  nta_hook_agent::proxy     > Returning EACCES to hooked process
```

### 4.2 截图指南

**获取日志截图用于软著申请材料：**

```bash
# 获取最近 30 行日志
docker logs --tail 30 nta-validator 2>&1 | tee validator_log_sample.txt

# 或者实时查看并截图
docker logs -f nta-validator
```

**截图要求：**
- 文件名: `NTA_文件删除保护日志样例.png`
- 清晰显示完整的请求处理流程
- 包含时间戳、服务名称、日志级别
- 显示关键决策点（RULE_FIRED、ACTION_BLOCK 等）

---

## 5. 健康检查

### 5.1 各服务健康检查端点

| 服务 | 端点 | 预期响应 |
|------|------|----------|
| neuro-node | http://localhost:8080/health | `{"status":"healthy"}` |
| validator | gRPC 健康检查 | `SERVING` |
| hook-agent | http://localhost:8081/health | `{"status":"healthy"}` |

### 5.2 执行健康检查

```bash
# 检查 neuro-node
curl -s http://localhost:8080/health | jq .

# 检查 hook-agent
curl -s http://localhost:8081/health | jq .
```

---

## 6. 故障排查

### 6.1 容器无法启动

```bash
# 查看详细日志
docker logs nta-validator

# 检查依赖服务是否就绪
docker ps --filter "name=nta-"
```

### 6.2 网络连接问题

```bash
# 检查网络配置
docker network ls
docker network inspect nta_internal
```

---

## 7. 清理

```bash
# 停止所有服务
docker-compose down

# 清理数据卷（谨慎使用）
docker-compose down -v
```

---

**文档版本**: 1.0  
**更新日期**: 2026-03-15  
**用途**: 软件著作权申请 - 功能证明材料
