# NTA Project - Justfile (替代Makefile)
# 现代化构建任务，适用于安全关键Rust项目
# 安装: cargo install just

# 默认配置
set shell := ["bash", "-euo", "pipefail", "-c"]
export RUST_BACKTRACE := "1"
export RUST_LOG := "info"

# 颜色定义（CI友好）
bold := '\033[1m'
green := '\033[0;32m'
red := '\033[0;31m'
yellow := '\033[1;33m'
reset := '\033[0m'

# 默认任务
default:
    @just --list

# === 开发循环任务 ===

# 完整检查流程（提交前必须执行）
check: fmt lint test audit
    @echo "{{green}}✓ 所有检查通过{{reset}}"

# 格式化代码
fmt:
    @echo "{{bold}}→ 格式化代码...{{reset}}"
    cargo fmt --all -- --check || cargo fmt --all

# 严格静态检查（安全关键）
lint:
    @echo "{{bold}}→ 执行Clippy严格检查...{{reset}}"
    cargo clippy --all-targets --all-features -- -D warnings \
        -D clippy::unwrap_used \
        -D clippy::expect_used \
        -D clippy::panic \
        -D clippy::exit \
        -D clippy::unimplemented \
        -D clippy::todo \
        -W clippy::large_enum_variant \
        -W clippy::redundant_clone \
        -W clippy::await_holding_lock

# 运行测试（包含集成测试）
test:
    @echo "{{bold}}→ 运行测试套件...{{reset}}"
    cargo test --all --all-features --locked
    @echo "{{bold}}→ 运行文档测试...{{reset}}"
    cargo test --doc --all

# 安全审计（许可证与漏洞）
audit:
    @echo "{{bold}}→ 检查安全漏洞...{{reset}}"
    cargo audit
    @echo "{{bold}}→ 检查许可证合规性...{{reset}}"
    cargo deny check

# 生成文档（无依赖，可离线查看）
doc:
    @echo "{{bold}}→ 生成开发者文档...{{reset}}"
    cargo doc --no-deps --all-features --document-private-items
    @echo "{{green}}📚 文档已生成: target/doc/index.html{{reset}}"

# 基准测试（<50ms P99验证）
bench:
    @echo "{{bold}}→ 执行性能基准测试...{{reset}}"
    cargo bench --all-features
    @echo "{{yellow}}⚠ 请检查 target/criterion/ 报告确认P99 < 50ms{{reset}}"

# === 构建任务 ===

# 开发构建（快速）
build-dev:
    cargo build --all-features

# 发布构建（优化，安全关键）
build-release:
    @echo "{{bold}}→ 执行发布构建（panic=abort, LTO=Fat）...{{reset}}"
    cargo build --release --all-features
    @echo "{{green}}✓ 构建完成: target/release/{{reset}}"

# 审计构建（保留符号）
build-audit:
    cargo build --profile audit --all-features

# 跨平台构建（需要配置交叉编译工具链）
build-macos:
    @echo "{{yellow}}⚠ 需要配置aarch64-apple-darwin工具链{{reset}}"
    cargo build --target aarch64-apple-darwin --release

build-windows:
    @echo "{{yellow}}⚠ 需要配置x86_64-pc-windows-msvc工具链{{reset}}"
    cargo build --target x86_64-pc-windows-msvc --release

# === 安全与合规任务 ===

# 检查禁止的panic路径（安全关键）
check-panic:
    @echo "{{bold}}→ 扫描禁止的panic/unwrap/expect...{{reset}}"
    # 使用ripgrep扫描（需要安装ripgrep）
    @if command -v rg &> /dev/null; then \
        (! rg -A2 -B2 "panic!" --type rust src/ --context 2 || \
         (echo "{{red}}✗ 发现panic!调用{{reset}}" && exit 1)) && \
        (! rg "unwrap\\(\\)" --type rust src/ || \
         (echo "{{red}}✗ 发现unwrap()调用{{reset}}" && exit 1)) && \
        (! rg "expect\\(" --type rust src/ || \
         (echo "{{red}}✗ 发现expect()调用{{reset}}" && exit 1)); \
        echo "{{green}}✓ 未发现禁止的panic路径{{reset}}"; \
    else \
        echo "{{yellow}}⚠ 安装ripgrep以启用此检查: cargo install ripgrep{{reset}}"; \
    fi

# 检查大枚举变体（内存优化，对应PDF第1页）
check-enum-sizes:
    @echo "{{bold}}→ 检查枚举变体大小...{{reset}}"
    cargo build --release 2>&1 | grep -i "large enum" || echo "{{green}}✓ 无大枚举警告{{reset}}"

# 生成SBOM（软件物料清单）
sbom:
    @echo "{{bold}}→ 生成SBOM...{{reset}}"
    cargo tree --all-features --prefix none > sbom.txt
    cargo tree --duplicate --all-features > sbom-duplicates.txt
    @echo "{{green}}✓ SBOM已生成: sbom.txt{{reset}}"

# === 特定组件任务 ===

# 仅构建核心SDK（开源部分）
build-sdk:
    cargo build -p nta-core-sdk --all-features

# 仅构建企业版（闭源部分，需要权限）
build-enterprise:
    cargo build -p nta-enterprise --all-features

# 运行验证器集成测试（需要SQLite）
test-validator:
    cargo test -p nta-enterprise --features sqlite-tests -- --test-threads=1

# 运行Hook集成测试（需要Frida或LD_PRELOAD环境）
test-hook:
    @echo "{{yellow}}⚠ 需要Frida服务端环境或LD_PRELOAD配置{{reset}}"
    cargo test -p nta-core-sdk --features hook-tests

# === 维护任务 ===

# 更新依赖（谨慎使用，安全关键项目需审查）
update-deps:
    cargo update --dry-run
    @echo "{{yellow}}⚠ 检查以上变更后执行: cargo update{{reset}}"

# 清理构建产物
clean:
    cargo clean
    rm -rf target/

# 安装开发依赖
install-dev-tools:
    cargo install cargo-audit cargo-deny cargo-outdated ripgrep just sccache
    @echo "{{green}}✓ 开发工具安装完成{{reset}}"