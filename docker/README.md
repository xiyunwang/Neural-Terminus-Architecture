# NTA Docker 部署包

## 目录结构

```
docker/
├── README.md                    # 本文件
├── DEPLOY.md                    # 部署指南
├── docker-compose.yml           # Docker Compose 编排文件
│
├── neuro-node/                  # 神经节服务
│   └── Dockerfile
│
├── validator/                   # 验证器服务
│   └── Dockerfile
│
├── hook-agent/                  # 终端Hook代理
│   └── Dockerfile
│
├── scripts/                     # 启动脚本
│   ├── start.sh                 # Linux/macOS 启动脚本
│   └── start.ps1                # Windows PowerShell 启动脚本
│
├── config/                      # 配置文件
│   ├── neuro-node/
│   │   └── config.yaml
│   ├── validator/
│   │   └── config.yaml
│   ├── hook-agent/
│   │   └── config.yaml
│   ├── rules/                   # 安全规则
│   │   ├── file_operations.yaml
│   │   ├── network_access.yaml
│   │   └── system_commands.yaml
│   ├── prometheus/
│   │   └── prometheus.yml
│   └── grafana/
│       └── provisioning/
│           ├── dashboards/
│           └── datasources/
│
├── secrets/                     # 密钥文件 (Git忽略)
│   ├── hmac_key.txt
│   ├── tls.crt
│   ├── tls.key
│   └── grafana_password.txt
│
├── logs/                        # 日志目录 (Git忽略)
│   ├── neuro-node/
│   ├── validator/
│   └── hook-agent/
│
└── .env                         # 环境变量配置
```

## 快速开始

### 1. 启动核心服务

```bash
# Linux/macOS
chmod +x scripts/start.sh
./scripts/start.sh start

# Windows
.\scripts\start.ps1 start
```

### 2. 启动带监控的服务

```bash
./scripts/start.sh start -p monitoring
```

### 3. 查看服务状态

```bash
./scripts/start.sh status
```

## 服务端口

| 服务 | gRPC | HTTP | Metrics |
|:---|:---|:---|:---|
| neuro-node | 50050 | 8080 | 9090 |
| validator | 50051 | 50052 | 9091 |
| hook-agent | 50053 | 8081 | 9092 |
| grafana | - | 3000 | - |
| prometheus | - | 9093 | - |

## 环境变量

编辑 `.env` 文件自定义配置：

```bash
# 日志级别
LOG_LEVEL=info

# 降级模式
DEGRADATION_MODE=fail_safe

# Hook工作模式
HOOK_MODE=proxy
```

## 生产部署

参考 [DEPLOY.md](DEPLOY.md) 获取详细的生产部署指南。

## 故障排查

```bash
# 查看日志
./scripts/start.sh logs [service]

# 进入容器
docker-compose exec [service] sh

# 检查健康状态
curl http://localhost:8080/health
```
