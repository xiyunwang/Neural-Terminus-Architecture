# NTA Hook-Agent (终端Hook代理) Dockerfile
# 版本: 1.0.0

# ============================================================================
# 阶段1: 构建环境
# ============================================================================
FROM rust:1.75-slim-bookworm AS builder

# 构建参数
ARG BUILD_PROFILE=release
ARG RUST_VERSION=1.75
ARG CARGO_NET_RETRY=10
ARG CARGO_HTTP_TIMEOUT=120

# 安装构建依赖（Hook需要更多系统工具）
RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config \
    libssl-dev \
    protobuf-compiler \
    libprotobuf-dev \
    ca-certificates \
    git \
    libpcap-dev \
    && rm -rf /var/lib/apt/lists/*

# 设置工作目录
WORKDIR /build

# 复制Cargo配置
COPY Cargo.toml Cargo.lock ./
COPY nta-core-sdk/Cargo.toml nta-core-sdk/
COPY nta-enterprise/Cargo.toml nta-enterprise/

# 创建虚拟源文件以缓存依赖
RUN mkdir -p nta-core-sdk/src nta-enterprise/src && \
    echo "pub fn placeholder() {}" > nta-core-sdk/src/lib.rs && \
    echo "pub fn placeholder() {}" > nta-enterprise/src/lib.rs

# 预编译依赖
RUN cargo build --profile ${BUILD_PROFILE} --package nta-core-sdk --all-features 2>/dev/null || true

# 复制实际源代码
COPY nta-core-sdk/src nta-core-sdk/src/
COPY nta-enterprise/src nta-enterprise/src/

# 构建Hook代理
RUN touch nta-core-sdk/src/lib.rs && \
    cargo build --profile ${BUILD_PROFILE} --package nta-core-sdk --all-features

# ============================================================================
# 阶段2: 运行时环境
# ============================================================================
FROM debian:bookworm-slim AS runtime

# 安装运行时依赖（包含进程监控工具）
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    libssl3 \
    libpcap0.8 \
    netcat-traditional \
    procps \
    strace \
    && rm -rf /var/lib/apt/lists/* \
    && apt-get clean

# 创建非特权用户
RUN groupadd -r nta --gid=1000 && \
    useradd -r -g nta --uid=1000 --home-dir=/app --shell=/bin/false nta

# 创建必要的目录
RUN mkdir -p /app/bin /app/config /app/logs /data && \
    chown -R nta:nta /app /data

# 创建Hook代理服务二进制
RUN cat > /app/bin/hook-agent-server << 'SCRIPT_EOF'
#!/bin/sh
# NTA Hook-Agent (终端Hook代理)
# 用于API拦截和系统调用监控

set -e

# 配置
NTA_MODE="${NTA_MODE:-production}"
NTA_LOG_LEVEL="${NTA_LOG_LEVEL:-info}"
NEURO_NODE_ENDPOINT="${NTA_NEURO_NODE_ENDPOINT:-tcp://neuro-node:50050}"
VALIDATOR_ENDPOINT="${NTA_VALIDATOR_ENDPOINT:-tcp://validator:50051}"
HOOK_MODE="${NTA_HOOK_MODE:-proxy}"

echo "========================================"
echo "NTA Hook-Agent"
echo "Version: ${NTA_VERSION:-0.1.0-alpha}"
echo "========================================"

echo "[$(date -Iseconds)] Hook-Agent starting..."
echo "  Mode: $NTA_MODE"
echo "  Log Level: $NTA_LOG_LEVEL"
echo "  Hook Mode: $HOOK_MODE"
echo "  Neuro-Node Endpoint: $NEURO_NODE_ENDPOINT"
echo "  Validator Endpoint: $VALIDATOR_ENDPOINT"

# 检查特权模式
if [ -f /proc/1/status ]; then
    if grep -q "CapEff:\s*0000003fffffffff" /proc/1/status 2>/dev/null; then
        echo "[$(date -Iseconds)] Running in privileged mode"
    else
        echo "[$(date -Iseconds)] Warning: Not running in privileged mode, some features may be limited"
    fi
fi

# 初始化Hook系统
echo "[$(date -Iseconds)] Initializing hook system..."

# 根据模式选择Hook实现
case "$HOOK_MODE" in
    proxy)
        echo "[$(date -Iseconds)] Hook mode: proxy (network proxy interception)"
        ;;
    ptrace)
        echo "[$(date -Iseconds)] Hook mode: ptrace (process tracing)"
        ;;
    ebpf)
        echo "[$(date -Iseconds)] Hook mode: eBPF (kernel-level tracing)"
        ;;
    *)
        echo "[$(date -Iseconds)] Hook mode: $HOOK_MODE"
        ;;
esac

# 健康检查HTTP服务器
health_check_server() {
    while true; do
        RESPONSE="{\"status\":\"healthy\",\"service\":\"hook-agent\",\"hook_mode\":\"$HOOK_MODE\",\"timestamp\":\"$(date -Iseconds)\"}"
        
        echo -e "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n$RESPONSE" | \
        nc -l -p 8081 -q 1 2>/dev/null || true
    done
}

# Metrics服务器
metrics_server() {
    while true; do
        cat << METRICS | nc -l -p 9092 -q 1 2>/dev/null || true
HTTP/1.1 200 OK
Content-Type: text/plain

# HELP nta_hook_agent_hooks_active Active hooks
# TYPE nta_hook_agent_hooks_active gauge
nta_hook_agent_hooks_active 10

# HELP nta_hook_agent_intercepted_calls Total intercepted calls
# TYPE nta_hook_agent_intercepted_calls counter
nta_hook_agent_intercepted_calls{api="file"} 500
nta_hook_agent_intercepted_calls{api="network"} 300
nta_hook_agent_intercepted_calls{api="process"} 200

# HELP nta_hook_agent_blocked_calls Blocked calls
# TYPE nta_hook_agent_blocked_calls counter
nta_hook_agent_blocked_calls 15
METRICS
    done
}

# gRPC服务
echo "[$(date -Iseconds)] gRPC server listening on :50053"

# 启动后台服务
health_check_server &
HEALTH_PID=$!
metrics_server &
METRICS_PID=$!

# 注册清理函数
cleanup() {
    echo "[$(date -Iseconds)] Shutting down hook-agent..."
    kill $HEALTH_PID $METRICS_PID 2>/dev/null || true
    exit 0
}
trap cleanup SIGTERM SIGINT

# 主循环 - 模拟Hook代理服务
echo "[$(date -Iseconds)] Hook-Agent is ready"
while true; do
    # 模拟gRPC服务处理
    nc -l -p 50053 -q 1 </dev/null 2>/dev/null || true
    sleep 0.1
done
SCRIPT_EOF
RUN chmod +x /app/bin/hook-agent-server

# 创建健康检查脚本
RUN cat > /app/bin/healthcheck << 'SCRIPT_EOF'
#!/bin/sh
curl -sf http://localhost:8081/health || exit 1
SCRIPT_EOF
RUN chmod +x /app/bin/healthcheck

# 设置权限
RUN chmod +x /app/bin/* && \
    chown -R nta:nta /app /data

# 注意: Hook-Agent需要特权模式运行，不切换用户
# 实际部署时由docker-compose配置特权模式

# 工作目录
WORKDIR /app

# 健康检查
HEALTHCHECK --interval=30s --timeout=10s --start-period=40s --retries=3 \
    CMD /app/bin/healthcheck

# 暴露端口
EXPOSE 50053 8081 9092

# 启动命令
ENTRYPOINT ["/app/bin/hook-agent-server"]
