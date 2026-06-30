#!/bin/bash
# NTA 构建验证脚本
# 用途：验证修复后的 Docker 构建是否能正常完成
# 版本: 1.0.0

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

echo "=========================================="
echo "NTA Docker 构建验证脚本"
echo "=========================================="
echo ""

# 步骤计数器
STEP=0

# ============================================================================
# 步骤1: 验证工作区结构
# ============================================================================
STEP=$((STEP + 1))
echo "[步骤 $STEP] 验证工作区结构..."

# 检查 cargo.toml 是否存在
if [ ! -f "cargo.toml" ]; then
    echo -e "${RED}❌ cargo.toml 不存在${NC}"
    exit 1
fi

# 检查 [workspace] 定义
if ! grep -q '\[workspace\]' cargo.toml; then
    echo -e "${RED}❌ [workspace] 定义缺失${NC}"
    exit 1
fi
echo -e "${GREEN}✅ [workspace] 定义存在${NC}"

# 检查 members
if ! grep -q '"nta-core-sdk"' cargo.toml; then
    echo -e "${RED}❌ nta-core-sdk 不在 workspace members 中${NC}"
    exit 1
fi
echo -e "${GREEN}✅ nta-core-sdk 在 workspace members 中${NC}"

if ! grep -q '"nta-enterprise"' cargo.toml; then
    echo -e "${RED}❌ nta-enterprise 不在 workspace members 中${NC}"
    exit 1
fi
echo -e "${GREEN}✅ nta-enterprise 在 workspace members 中${NC}"

# ============================================================================
# 步骤2: 验证 lib.rs 文件存在
# ============================================================================
STEP=$((STEP + 1))
echo ""
echo "[步骤 $STEP] 验证 lib.rs 文件存在..."

if [ ! -f "nta-core-sdk/src/lib.rs" ]; then
    echo -e "${RED}❌ nta-core-sdk/src/lib.rs 不存在${NC}"
    exit 1
fi
echo -e "${GREEN}✅ nta-core-sdk/src/lib.rs 存在${NC}"

if [ ! -f "nta-enterprise/src/lib.rs" ]; then
    echo -e "${RED}❌ nta-enterprise/src/lib.rs 不存在${NC}"
    exit 1
fi
echo -e "${GREEN}✅ nta-enterprise/src/lib.rs 存在${NC}"

# ============================================================================
# 步骤3: 验证 Cargo.toml 配置
# ============================================================================
STEP=$((STEP + 1))
echo ""
echo "[步骤 $STEP] 验证 Cargo.toml 配置..."

# 检查 nta-core-sdk/Cargo.toml
if [ ! -f "nta-core-sdk/Cargo.toml" ]; then
    echo -e "${RED}❌ nta-core-sdk/Cargo.toml 不存在${NC}"
    exit 1
fi

if ! grep -q 'name = "nta-core-sdk"' nta-core-sdk/Cargo.toml; then
    echo -e "${RED}❌ nta-core-sdk package.name 配置错误${NC}"
    exit 1
fi
echo -e "${GREEN}✅ nta-core-sdk/Cargo.toml 配置正确${NC}"

# 检查 nta-enterprise/Cargo.toml
if [ ! -f "nta-enterprise/Cargo.toml" ]; then
    echo -e "${RED}❌ nta-enterprise/Cargo.toml 不存在${NC}"
    exit 1
fi

if ! grep -q 'name = "nta-enterprise"' nta-enterprise/Cargo.toml; then
    echo -e "${RED}❌ nta-enterprise package.name 配置错误${NC}"
    exit 1
fi
echo -e "${GREEN}✅ nta-enterprise/Cargo.toml 配置正确${NC}"

# 检查 features 段（关键修复点）
if ! grep -q '\[features\]' nta-enterprise/Cargo.toml; then
    echo -e "${YELLOW}⚠️  nta-enterprise 缺少 [features] 段（可能导致 --all-features 失败）${NC}"
else
    echo -e "${GREEN}✅ nta-enterprise [features] 段存在${NC}"
fi

# 检查依赖路径
if ! grep -q 'path = "../nta-core-sdk"' nta-enterprise/Cargo.toml; then
    echo -e "${RED}❌ nta-enterprise 依赖路径配置错误${NC}"
    exit 1
fi
echo -e "${GREEN}✅ nta-enterprise 依赖路径配置正确${NC}"

# ============================================================================
# 步骤4: 验证 Dockerfile 存在
# ============================================================================
STEP=$((STEP + 1))
echo ""
echo "[步骤 $STEP] 验证 Dockerfile 配置..."

if [ ! -f "docker/validator/Dockerfile" ]; then
    echo -e "${RED}❌ docker/validator/Dockerfile 不存在${NC}"
    exit 1
fi
echo -e "${GREEN}✅ docker/validator/Dockerfile 存在${NC}"

# 检查 Dockerfile 是否使用 Alpine
if grep -q 'alpine' docker/validator/Dockerfile; then
    echo -e "${GREEN}✅ Dockerfile 使用 Alpine（musl 静态链接）${NC}"
else
    echo -e "${YELLOW}⚠️  Dockerfile 未使用 Alpine${NC}"
fi

# 检查是否有多阶段构建
if grep -q 'AS planner' docker/validator/Dockerfile && \
   grep -q 'AS builder' docker/validator/Dockerfile && \
   grep -q 'AS runtime' docker/validator/Dockerfile; then
    echo -e "${GREEN}✅ Dockerfile 使用正确的三阶段构建${NC}"
else
    echo -e "${YELLOW}⚠️  Dockerfile 阶段构建可能不完整${NC}"
fi

# ============================================================================
# 步骤5: 本地 Cargo 构建测试（可选，需要 Rust 环境）
# ============================================================================
STEP=$((STEP + 1))
echo ""
echo "[步骤 $STEP] 本地 Cargo 构建测试（如果可用）..."

if command -v cargo &> /dev/null; then
    echo "检测到 Rust/Cargo，执行本地构建测试..."
    
    # 检查依赖
    echo "  执行 cargo check..."
    if cargo check --package nta-enterprise --all-features 2>&1 | tee /tmp/cargo_check.log; then
        echo -e "${GREEN}✅ cargo check 通过${NC}"
    else
        echo -e "${RED}❌ cargo check 失败${NC}"
        echo "错误日志:"
        tail -50 /tmp/cargo_check.log
        exit 1
    fi
else
    echo -e "${YELLOW}⚠️  未检测到 Cargo，跳过本地构建测试${NC}"
fi

# ============================================================================
# 步骤6: Docker 构建测试
# ============================================================================
STEP=$((STEP + 1))
echo ""
echo "[步骤 $STEP] Docker 构建测试..."

if command -v docker &> /dev/null; then
    echo "检测到 Docker，执行构建测试..."
    
    # 清理旧缓存（可选）
    read -p "是否清理 Docker 构建缓存？(y/N): " clean_cache
    if [[ $clean_cache =~ ^[Yy]$ ]]; then
        echo "  清理构建缓存..."
        docker builder prune -f || true
    fi
    
    # 执行构建
    echo "  开始构建 validator 镜像..."
    if docker build --build-arg BUILD_PROFILE=release -f docker/validator/Dockerfile -t nta-validator:test . 2>&1 | tee /tmp/docker_build.log; then
        echo -e "${GREEN}✅ Docker 构建成功${NC}"
    else
        echo -e "${RED}❌ Docker 构建失败${NC}"
        echo "错误日志:"
        tail -100 /tmp/docker_build.log
        exit 1
    fi
else
    echo -e "${YELLOW}⚠️  未检测到 Docker，跳过 Docker 构建测试${NC}"
fi

# ============================================================================
# 完成
# ============================================================================
echo ""
echo "=========================================="
echo -e "${GREEN}全部验证通过！${NC}"
echo "=========================================="
echo ""
echo "构建产物:"
if command -v docker &> /dev/null; then
    docker images nta-validator:test --format "  {{.Repository}}:{{.Tag}} ({{.Size}})"
fi
echo ""
echo "下一步操作:"
echo "  1. 运行容器测试: docker run --rm -it nta-validator:test"
echo "  2. 使用 docker-compose: docker-compose up -d validator"
