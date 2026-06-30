# NTA Docker 快速入门

## 1分钟快速启动

### 步骤1: 启动服务

```bash
# 一键启动所有核心服务
./scripts/start.sh start
```

### 步骤2: 验证运行状态

```bash
# 查看服务状态
./scripts/start.sh status
```

预期输出:
```
✓ neuro-node: 健康
✓ validator: 健康
✓ hook-agent: 健康
```

### 步骤3: 测试API

```bash
# 测试神经节健康检查
curl http://localhost:8080/health

# 测试验证器健康检查
curl http://localhost:50052/health

# 查看Prometheus指标
curl http://localhost:9091/metrics
```

## 常用操作

### 启动带监控的完整环境

```bash
./scripts/start.sh start -p full
```

访问:
- Grafana: http://localhost:3000 (admin/admin123)
- Prometheus: http://localhost:9093

### 查看日志

```bash
# 所有服务
./scripts/start.sh logs

# 仅验证器
./scripts/start.sh logs validator
```

### 停止服务

```bash
./scripts/start.sh stop
```

### 修改规则

编辑 `config/rules/` 下的 YAML 文件，验证器会自动热加载。

## 下一步

- 阅读 [DEPLOY.md](DEPLOY.md) 了解生产部署
- 阅读 [README.md](README.md) 了解完整文档
- 查看 `config/` 目录自定义配置
