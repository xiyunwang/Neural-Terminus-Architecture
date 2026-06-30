#!/bin/bash
# NTA Docker Compose 一键启动脚本
# 版本: 1.0.0

set -euo pipefail

# 颜色定义
readonly RED='\033[0;31m'
readonly GREEN='\033[0;32m'
readonly YELLOW='\033[1;33m'
readonly BLUE='\033[0;34m'
readonly NC='\033[0m' # No Color

# 脚本目录
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"

# 默认配置
COMPOSE_FILE="$PROJECT_ROOT/docker-compose.yml"
ENV_FILE="$PROJECT_ROOT/.env"
PROFILE=""

# 打印帮助信息
print_help() {
    cat << EOF
NTA Docker Compose 一键启动脚本

用法: $0 [选项] [命令]

命令:
    start       启动所有服务 (默认)
    stop        停止所有服务
    restart     重启所有服务
    status      查看服务状态
    logs        查看服务日志
    clean       清理所有数据和卷
    build       重新构建镜像
    init        初始化环境

选项:
    -p, --profile PROFILE    使用指定profile (monitoring|full)
    -f, --file FILE          指定compose文件 (默认: docker-compose.yml)
    -e, --env FILE           指定环境文件 (默认: .env)
    -h, --help               显示帮助信息

示例:
    $0 start                 # 启动核心服务
    $0 start -p monitoring   # 启动核心服务+监控
    $0 start -p full         # 启动所有服务
    $0 logs validator        # 查看验证器日志
    $0 status                # 查看服务状态

EOF
}

# 打印带颜色的消息
log_info() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

log_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

log_warn() {
    echo -e "${YELLOW}[WARN]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# 检查依赖
check_dependencies() {
    local deps=("docker" "docker-compose")
    for dep in "${deps[@]}"; do
        if ! command -v "$dep" &> /dev/null; then
            log_error "缺少依赖: $dep"
            exit 1
        fi
    done
    log_success "依赖检查通过"
}

# 初始化环境
init_environment() {
    log_info "初始化NTA环境..."
    
    # 创建必要的目录
    mkdir -p "$PROJECT_ROOT/logs/neuro-node"
    mkdir -p "$PROJECT_ROOT/logs/validator"
    mkdir -p "$PROJECT_ROOT/logs/hook-agent"
    mkdir -p "$PROJECT_ROOT/secrets"
    
    # 检查并创建.env文件
    if [[ ! -f "$ENV_FILE" ]]; then
        log_warn "环境文件不存在，从模板创建..."
        cp "$PROJECT_ROOT/.env" "$ENV_FILE" 2>/dev/null || true
    fi
    
    # 检查密钥文件
    if [[ ! -f "$PROJECT_ROOT/secrets/hmac_key.txt" ]]; then
        log_warn "HMAC密钥不存在，创建默认密钥..."
        echo "$(openssl rand -hex 32)" > "$PROJECT_ROOT/secrets/hmac_key.txt"
    fi
    
    # 生成自签名证书 (如果不存在)
    if [[ ! -f "$PROJECT_ROOT/secrets/tls.crt" ]] || [[ ! -s "$PROJECT_ROOT/secrets/tls.crt" ]]; then
        log_info "生成自签名TLS证书..."
        openssl req -x509 -newkey rsa:4096 \
            -keyout "$PROJECT_ROOT/secrets/tls.key" \
            -out "$PROJECT_ROOT/secrets/tls.crt" \
            -days 365 -nodes \
            -subj "/C=CN/ST=Beijing/L=Beijing/O=NTA/OU=Security/CN=nta.local" \
            2>/dev/null || log_warn "证书生成失败，将使用HTTP模式"
    fi
    
    # 设置正确的权限
    chmod 600 "$PROJECT_ROOT/secrets/"*.txt "$PROJECT_ROOT/secrets/"*.key 2>/dev/null || true
    chmod 644 "$PROJECT_ROOT/secrets/"*.crt 2>/dev/null || true
    
    log_success "环境初始化完成"
}

# 构建Docker镜像
build_images() {
    log_info "构建NTA Docker镜像..."
    
    if [[ -n "$PROFILE" ]]; then
        docker-compose -f "$COMPOSE_FILE" --env-file "$ENV_FILE" --profile "$PROFILE" build
    else
        docker-compose -f "$COMPOSE_FILE" --env-file "$ENV_FILE" build
    fi
    
    log_success "镜像构建完成"
}

# 启动服务
start_services() {
    log_info "启动NTA服务..."
    
    local compose_args="-f $COMPOSE_FILE --env-file $ENV_FILE"
    
    if [[ -n "$PROFILE" ]]; then
        compose_args="$compose_args --profile $PROFILE"
        log_info "使用profile: $PROFILE"
    fi
    
    # 拉取最新镜像
    log_info "拉取基础镜像..."
    docker-compose $compose_args pull || true
    
    # 启动服务
    log_info "启动容器..."
    docker-compose $compose_args up -d --build
    
    log_success "服务启动完成"
    
    # 显示服务状态
    show_status
    
    # 显示访问信息
    show_access_info
}

# 停止服务
stop_services() {
    log_info "停止NTA服务..."
    
    local compose_args="-f $COMPOSE_FILE --env-file $ENV_FILE"
    
    if [[ -n "$PROFILE" ]]; then
        compose_args="$compose_args --profile $PROFILE"
    fi
    
    docker-compose $compose_args down --remove-orphans
    log_success "服务已停止"
}

# 重启服务
restart_services() {
    log_info "重启NTA服务..."
    stop_services
    sleep 2
    start_services
}

# 显示服务状态
show_status() {
    log_info "服务状态:"
    echo ""
    
    local compose_args="-f $COMPOSE_FILE --env-file $ENV_FILE"
    
    if [[ -n "$PROFILE" ]]; then
        compose_args="$compose_args --profile $PROFILE"
    fi
    
    docker-compose $compose_args ps
    
    echo ""
    log_info "健康检查:"
    
    # 检查各服务健康状态
    services=("neuro-node" "validator" "hook-agent")
    for service in "${services[@]}"; do
        if docker-compose $compose_args ps "$service" | grep -q "healthy"; then
            log_success "$service: 健康"
        elif docker-compose $compose_args ps "$service" | grep -q "running"; then
            log_warn "$service: 运行中 (健康检查未完成)"
        else
            log_error "$service: 未运行"
        fi
    done
}

# 查看日志
show_logs() {
    local service="${1:-}"
    local compose_args="-f $COMPOSE_FILE --env-file $ENV_FILE"
    
    if [[ -n "$PROFILE" ]]; then
        compose_args="$compose_args --profile $PROFILE"
    fi
    
    if [[ -n "$service" ]]; then
        log_info "显示 $service 日志..."
        docker-compose $compose_args logs -f "$service"
    else
        log_info "显示所有服务日志..."
        docker-compose $compose_args logs -f
    fi
}

# 清理环境
clean_environment() {
    log_warn "即将清理所有数据，包括:"
    echo "  - Docker容器"
    echo "  - Docker卷"
    echo "  - SQLite数据库"
    echo "  - 日志文件"
    echo ""
    
    read -p "确认要继续吗? (yes/no): " confirm
    
    if [[ "$confirm" != "yes" ]]; then
        log_info "操作已取消"
        return
    fi
    
    local compose_args="-f $COMPOSE_FILE --env-file $ENV_FILE"
    
    if [[ -n "$PROFILE" ]]; then
        compose_args="$compose_args --profile $PROFILE"
    fi
    
    log_info "停止并删除容器..."
    docker-compose $compose_args down -v --remove-orphans
    
    log_info "删除构建的镜像..."
    docker-compose $compose_args rm -f
    docker rmi nta/neuro-node nta/validator nta/hook-agent 2>/dev/null || true
    
    log_info "清理日志文件..."
    rm -rf "$PROJECT_ROOT/logs/"*/*
    
    log_success "环境清理完成"
}

# 显示访问信息
show_access_info() {
    echo ""
    echo "=========================================="
    echo "        NTA 服务访问信息"
    echo "=========================================="
    echo ""
    
    # 读取端口配置
    local neuro_node_http=$(grep "NEURO_NODE_HTTP_PORT" "$ENV_FILE" | cut -d= -f2 || echo "8080")
    local validator_admin=$(grep "VALIDATOR_ADMIN_PORT" "$ENV_FILE" | cut -d= -f2 || echo "50052")
    local hook_agent_http=$(grep "HOOK_AGENT_HTTP_PORT" "$ENV_FILE" | cut -d= -f2 || echo "8081")
    local grafana_port=$(grep "GRAFANA_PORT" "$ENV_FILE" | cut -d= -f2 || echo "3000")
    
    echo "  Neuro-Node (神经节):"
    echo "    - gRPC:    localhost:50050"
    echo "    - HTTP:    http://localhost:${neuro_node_http}"
    echo "    - Metrics: http://localhost:9090"
    echo ""
    echo "  Validator (验证器):"
    echo "    - gRPC:    localhost:50051"
    echo "    - Admin:   http://localhost:${validator_admin}"
    echo "    - Metrics: http://localhost:9091"
    echo ""
    echo "  Hook-Agent (终端Hook):"
    echo "    - gRPC:    localhost:50053"
    echo "    - HTTP:    http://localhost:${hook_agent_http}"
    echo "    - Metrics: http://localhost:9092"
    echo ""
    
    if [[ "$PROFILE" == "monitoring" ]] || [[ "$PROFILE" == "full" ]]; then
        echo "  监控服务:"
        echo "    - Grafana:  http://localhost:${grafana_port}"
        echo "    - Prometheus: http://localhost:9093"
        echo ""
    fi
    
    echo "  常用命令:"
    echo "    查看日志:   $0 logs [service]"
    echo "    查看状态:   $0 status"
    echo "    停止服务:   $0 stop"
    echo ""
    echo "=========================================="
}

# 主函数
main() {
    local command="start"
    local service=""
    
    # 解析参数
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -p|--profile)
                PROFILE="$2"
                shift 2
                ;;
            -f|--file)
                COMPOSE_FILE="$2"
                shift 2
                ;;
            -e|--env)
                ENV_FILE="$2"
                shift 2
                ;;
            -h|--help)
                print_help
                exit 0
                ;;
            start|stop|restart|status|logs|clean|build|init)
                command="$1"
                shift
                ;;
            *)
                service="$1"
                shift
                ;;
        esac
    done
    
    # 切换到项目根目录
    cd "$PROJECT_ROOT"
    
    # 执行命令
    case "$command" in
        init)
            init_environment
            ;;
        build)
            check_dependencies
            build_images
            ;;
        start)
            check_dependencies
            init_environment
            start_services
            ;;
        stop)
            stop_services
            ;;
        restart)
            restart_services
            ;;
        status)
            show_status
            ;;
        logs)
            show_logs "$service"
            ;;
        clean)
            clean_environment
            ;;
        *)
            log_error "未知命令: $command"
            print_help
            exit 1
            ;;
    esac
}

# 运行主函数
main "$@"
