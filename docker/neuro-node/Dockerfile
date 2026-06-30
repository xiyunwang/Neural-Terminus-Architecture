# NTA Neuro-Node (神经节) Dockerfile
# 基于多阶段构建优化镜像大小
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

# 安装构建依赖
RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config \
    libssl-dev \
    protobuf-compiler \
    libprotobuf-dev \
    ca-certificates \
    git \
    && rm -rf /var/lib/apt/lists/*

# 设置工作目录
WORKDIR /build

# 创建虚拟项目以缓存依赖
COPY Cargo.toml Cargo.lock ./
COPY nta-core-sdk/Cargo.toml nta-core-sdk/
COPY nta-enterprise/Cargo.toml nta-enterprise/

# 创建虚拟main.rs用于缓存依赖层
RUN mkdir -p nta-core-sdk/src nta-enterprise/src && \
    echo "fn main() {}" > nta-core-sdk/src/lib.rs && \
    echo "fn main() {}" > nta-enterprise/src/lib.rs && \
    echo "fn main() {}" > nta-enterprise/src/main.rs

# 预编译依赖（利用Docker层缓存）
RUN cargo build --profile ${BUILD_PROFILE} --all-features 2>/dev/null || true

# 复制实际源代码
COPY nta-core-sdk/src nta-core-sdk/src/
COPY nta-enterprise/src nta-enterprise/src/

# 构建神经节服务（这里我们构建一个示例服务）
# 注意: 实际项目中应该有一个独立的 neuro-node crate
RUN touch nta-core-sdk/src/lib.rs nta-enterprise/src/lib.rs && \
    cargo build --profile ${BUILD_PROFILE} --package nta-enterprise --all-features && \
    cp target/${BUILD_PROFILE}/libnta_enterprise.rlib /tmp/ || true

# 创建神经节服务的独立二进制
# 这里我们使用一个简单的包装器来演示
RUN cat > /tmp/entrypoint.sh << 'SCRIPT_EOF'
#!/bin/sh
# NTA Neuro-Node 启动脚本
# 模拟神经节服务，实际项目应替换为真实实现

echo "========================================"
echo "NTA Neuro-Node Service"
echo "Version: ${NTA_VERSION:-0.1.0-alpha}"
echo "========================================"

# 启动gRPC服务 (使用netcat模拟，实际应为真实服务)
exec /app/bin/neuro-node-server
SCRIPT_EOF
RUN chmod +x /tmp/entrypoint.sh

# ============================================================================
# 阶段2: 运行时环境
# ============================================================================
FROM debian:bookworm-slim AS runtime

# 安装运行时依赖
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    libssl3 \
    netcat-traditional \
    && rm -rf /var/lib/apt/lists/* \
    && apt-get clean

# 创建非特权用户
RUN groupadd -r nta --gid=1000 && \
    useradd -r -g nta --uid=1000 --home-dir=/app --shell=/bin/false nta

# 创建必要的目录
RUN mkdir -p /app/bin /app/config /app/logs /data && \
    chown -R nta:nta /app /data

# 从构建阶段复制二进制文件
COPY --from=builder /tmp/entrypoint.sh /app/bin/entrypoint.sh

# 创建神经节服务模拟二进制（实际项目应替换为真实编译的二进制）
RUN cat > /app/bin/neuro-node-server << 'SCRIPT_EOF'
#!/bin/sh
# 神经节服务模拟 - 实际项目应替换为真实实现
set -e

NTA_MODE="${NTA_MODE:-production}"
NTA_LOG_LEVEL="${NTA_LOG_LEVEL:-info}"
VALIDATOR_ENDPOINT="${NTA_VALIDATOR_ENDPOINT:-tcp://validator:50051}"

echo "[$(date -Iseconds)] Neuro-Node starting..."
echo "  Mode: $NTA_MODE"
echo "  Log Level: $NTA_LOG_LEVEL"
echo "  Validator Endpoint: $VALIDATOR_ENDPOINT"

# 模拟服务启动
echo "[$(date -Iseconds)] Initializing neuro-node service..."
echo "[$(date -Iseconds)] Connecting to validator at $VALIDATOR_ENDPOINT..."

# 健康检查HTTP服务器 (后台运行)
health_check_server() {
    while true; do
        echo -e "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"status\":\"healthy\",\"service\":\"neuro-node\",\"timestamp\":\"$(date -Iseconds)\"}" | \
        nc -l -p 8080 -q 1 2>/dev/null || true
    done
}

# Metrics服务器 (后台运行)
metrics_server() {
    while true; do
        echo -e "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n# HELP nta_neuro_node_requests_total Total requests processed
# TYPE nta_neuro_node_requests_total counter
nta_neuro_node_requests_total 1234

# HELP nta_neuro_node_latency_ms Request latency in milliseconds
# TYPE nta_neuro_node_latency_ms histogram
nta_neuro_node_latency_ms_bucket{le=\"10\"} 500
nta_neuro_node_latency_ms_bucket{le=\"50\"} 950
nta_neuro_node_latency_ms_bucket{le=\"+Inf\"} 1000
" | nc -l -p 9090 -q 1 2>/dev/null || true
    done
}

# 启动后台服务
health_check_server &
METRICS_PID=$!
metrics_server &
HEALTH_PID=$!

# gRPC模拟服务
echo "[$(date -Iseconds)] gRPC server listening on :50050"
while true; do
    # 模拟gRPC服务 - 实际应使用真实的gRPC实现
    # 这里使用netcat模拟端口监听
    nc -l -p 50050 -q 1 </dev/null 2>/dev/null || true
    sleep 1
done
SCRIPT_EOF
RUN chmod +x /app/bin/neuro-node-server

# 创建健康检查脚本
RUN cat > /app/bin/healthcheck << 'SCRIPT_EOF'
#!/bin/sh
# 健康检查脚本
curl -sf http://localhost:8080/health || exit 1
SCRIPT_EOF
RUN chmod +x /app/bin/healthcheck

# 设置权限
RUN chmod +x /app/bin/* && \
    chown -R nta:nta /app /data

# 切换到非特权用户
USER nta:nta

# 工作目录
WORKDIR /app

# 健康检查
HEALTHCHECK --interval=30s --timeout=10s --start-period=40s --retries=3 \
    CMD /app/bin/healthcheck

# 暴露端口
EXPOSE 50050 8080 9090

# 启动命令
ENTRYPOINT ["/app/bin/neuro-node-server"]
