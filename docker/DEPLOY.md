# NTA Docker 部署指南

## 概述

本文档介绍如何使用 Docker Compose 一键部署 NTA (Neural Terminus Architecture) 系统。

## 系统架构

```
┌─────────────────────────────────────────────────────────────┐
│                     Docker Network                          │
│  ┌─────────────────────────────────────────────────────┐   │
│  │              nta-internal (172.20.0.0/24)           │   │
│  │                                                     │   │
│  │  ┌─────────────┐      ┌─────────────┐              │   │
│  │  │ neuro-node  │◄────►│  validator  │              │   │
│  │  │  :50050     │      │  :50051     │              │   │
│  │  └──────┬──────┘      └──────┬──────┘              │   │
│  │         │                    │                      │   │
│  │         └────────────────────┘                      │   │
│  │                    │                                │   │
│  │              ┌─────┴─────┐                          │   │
│  │              │ hook-agent│                          │   │
│  │              │  :50053   │                          │   │
│  │              └───────────┘                          │   │
│  │                                                     │   │
│  └─────────────────────────────────────────────────────┘   │
│                                                             │
│  ┌─────────────────────────────────────────────────────┐   │
│  │            nta-monitoring (172.20.1.0/24)           │   │
│  │                                                     │   │
│  │  ┌─────────────┐      ┌─────────────┐              │   │
│  │  │ prometheus  │      │   grafana   │              │   │
│  │  │  :9093      │      │  :3000      │              │   │
│  │  └─────────────┘      └─────────────┘              │   │
│  │                                                     │   │
│  └─────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────┘
```

## 容器说明

| 容器 | 功能 | 端口 | 资源限制 |
|:---|:---|:---|:---|
| neuro-node | 神经节/AI模型代理层 | 50050(gRPC), 8080(HTTP), 9090(metrics) | 2 CPU, 2GB RAM |
| validator | RETE规则引擎验证器 | 50051(gRPC), 50052(Admin), 9091(metrics) | 4 CPU, 4GB RAM |
| hook-agent | 终端API拦截代理 | 50053(gRPC), 8081(HTTP), 9092(metrics) | 1 CPU, 1GB RAM |
| prometheus | 指标收集 | 9093 | 动态 |
| grafana | 监控可视化 | 3000 | 动态 |

## 快速开始

### 1. 环境要求

- Docker Engine 20.10+
- Docker Compose 2.0+
- 4GB+ 可用内存
- 2核+ CPU

### 2. 一键启动

```bash
# Linux/macOS
./scripts/start.sh start

# Windows PowerShell
.\scripts\start.ps1 start
```

### 3. 带监控启动

```bash
# Linux/macOS
./scripts/start.sh start -p monitoring

# Windows PowerShell
.\scripts\start.ps1 start -Profile monitoring
```

## 常用命令

### 启动服务

```bash
# 启动核心服务
./scripts/start.sh start

# 启动核心服务+监控
./scripts/start.sh start -p monitoring

# 启动所有服务
./scripts/start.sh start -p full
```

### 查看状态

```bash
./scripts/start.sh status
```

### 查看日志

```bash
# 查看所有服务日志
./scripts/start.sh logs

# 查看特定服务日志
./scripts/start.sh logs validator
./scripts/start.sh logs neuro-node
./scripts/start.sh logs hook-agent
```

### 停止服务

```bash
./scripts/start.sh stop
```

### 重启服务

```bash
./scripts/start.sh restart
```

### 清理环境

```bash
./scripts/start.sh clean
```

## 配置文件

### 环境变量 (.env)

```bash
# 核心服务端口
NEURO_NODE_GRPC_PORT=50050
VALIDATOR_GRPC_PORT=50051
HOOK_AGENT_GRPC_PORT=50053

# 降级模式
DEGRADATION_MODE=fail_safe  # fail_safe | pass_through

# Hook模式
HOOK_MODE=proxy  # proxy | ptrace | ebpf
```

### 服务配置

- `config/neuro-node/config.yaml` - 神经节配置
- `config/validator/config.yaml` - 验证器配置
- `config/hook-agent/config.yaml` - Hook代理配置
- `config/rules/*.yaml` - 安全规则配置

## 安全规则

规则文件位于 `config/rules/` 目录：

| 文件 | 说明 |
|:---|:---|
| file_operations.yaml | 文件操作规则 |
| network_access.yaml | 网络访问规则 |
| system_commands.yaml | 系统命令规则 |

### 热更新规则

```bash
# 修改规则文件后，验证器会自动重新加载
# 或手动触发重载
docker-compose exec validator /app/bin/reload-rules
```

## 监控与告警

### Prometheus 指标

- neuro-node: http://localhost:9090/metrics
- validator: http://localhost:9091/metrics
- hook-agent: http://localhost:9092/metrics

### Grafana 仪表盘

访问 http://localhost:3000 (默认账号: admin/admin123)

### 健康检查

```bash
# Neuro-Node
curl http://localhost:8080/health

# Validator
curl http://localhost:50052/health

# Hook-Agent
curl http://localhost:8081/health
```

## 生产部署建议

### 1. 密钥管理

生产环境应使用 Docker Secrets 或外部密钥管理系统：

```yaml
secrets:
  hmac_key:
    external: true
    name: nta_hmac_key_production
```

### 2. TLS 配置

使用有效的 TLS 证书：

```bash
# 将证书放入 secrets 目录
cp /path/to/cert.pem secrets/tls.crt
cp /path/to/key.pem secrets/tls.key
```

### 3. 资源限制

根据负载调整资源限制：

```yaml
deploy:
  resources:
    limits:
      cpus: '8.0'
      memory: 8G
```

### 4. 持久化存储

使用命名卷或绑定挂载：

```yaml
volumes:
  validator-data:
    driver: local
    driver_opts:
      type: none
      o: bind
      device: /mnt/nta-data/validator
```

### 5. 备份策略

```bash
# 备份SQLite数据库
docker-compose exec validator sqlite3 /data/validator.db ".backup '/backup/validator-$(date +%Y%m%d).db'"

# 备份规则文件
tar czf rules-backup-$(date +%Y%m%d).tar.gz config/rules/
```

## 故障排查

### 服务无法启动

```bash
# 检查日志
./scripts/start.sh logs [service]

# 检查端口冲突
netstat -tlnp | grep 5005

# 检查磁盘空间
df -h
```

### 健康检查失败

```bash
# 进入容器检查
docker-compose exec validator sh
/app/bin/healthcheck

# 检查数据库
sqlite3 /data/validator.db "SELECT 1;"
```

### 性能问题

```bash
# 查看资源使用
docker stats

# 查看Prometheus指标
curl http://localhost:9091/metrics | grep nta_validator_latency_ms
```

## 升级指南

### 滚动升级

```bash
# 1. 拉取最新镜像
docker-compose pull

# 2. 逐个升级服务
docker-compose up -d --no-deps --build validator
docker-compose up -d --no-deps --build neuro-node
docker-compose up -d --no-deps --build hook-agent
```

### 数据迁移

```bash
# 导出旧数据
docker-compose exec validator sqlite3 /data/validator.db ".dump" > backup.sql

# 升级后导入
docker-compose exec -T validator sqlite3 /data/validator.db < backup.sql
```

## API 接口

### Neuro-Node gRPC

```protobuf
service GanglionService {
  rpc SubmitAction(NTAAction) returns (ValidationResult);
  rpc StreamActions(stream NTAAction) returns (stream ValidationResult);
}
```

### Validator gRPC

```protobuf
service ValidatorService {
  rpc Validate(ValidationRequest) returns (ValidationResponse);
  rpc HealthCheck(HealthRequest) returns (HealthResponse);
}
```

## 更多信息

- [项目 README](../README.md)
- [架构文档](../docs/ARCHITECTURE.md)
- [测试文档](../docs/TESTING.md)
