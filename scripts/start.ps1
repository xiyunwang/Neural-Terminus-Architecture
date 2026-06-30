# NTA Docker Compose 一键启动脚本 (PowerShell版本)
# 版本: 1.0.0

#Requires -Version 5.1

[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet("start", "stop", "restart", "status", "logs", "clean", "build", "init")]
    [string]$Command = "start",
    
    [Parameter()]
    [string]$Profile = "",
    
    [Parameter()]
    [string]$ComposeFile = "",
    
    [Parameter()]
    [string]$EnvFile = "",
    
    [Parameter()]
    [string]$Service = "",
    
    [Parameter()]
    [switch]$Help
)

# 颜色定义
$Colors = @{
    Info = "Cyan"
    Success = "Green"
    Warn = "Yellow"
    Error = "Red"
}

# 脚本目录
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ProjectRoot = Split-Path -Parent $ScriptDir

# 默认配置
if ([string]::IsNullOrEmpty($ComposeFile)) {
    $ComposeFile = Join-Path $ProjectRoot "docker-compose.yml"
}
if ([string]::IsNullOrEmpty($EnvFile)) {
    $EnvFile = Join-Path $ProjectRoot ".env"
}

# 打印帮助信息
function Show-Help {
    @"
NTA Docker Compose 一键启动脚本 (PowerShell)

用法: .\start.ps1 [命令] [选项]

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
    -Profile PROFILE         使用指定profile (monitoring|full)
    -ComposeFile FILE        指定compose文件
    -EnvFile FILE            指定环境文件
    -Service SERVICE         指定服务名称 (用于logs命令)
    -Help                    显示帮助信息

示例:
    .\start.ps1 start                    # 启动核心服务
    .\start.ps1 start -Profile monitoring # 启动核心服务+监控
    .\start.ps1 logs -Service validator  # 查看验证器日志
    .\start.ps1 status                   # 查看服务状态

"@
}

# 打印带颜色的消息
function Write-Log {
    param(
        [Parameter(Mandatory)]
        [string]$Message,
        
        [Parameter()]
        [ValidateSet("Info", "Success", "Warn", "Error")]
        [string]$Level = "Info"
    )
    
    $prefix = switch ($Level) {
        "Info"    { "[INFO]" }
        "Success" { "[SUCCESS]" }
        "Warn"    { "[WARN]" }
        "Error"   { "[ERROR]" }
    }
    
    Write-Host "$prefix $Message" -ForegroundColor $Colors[$Level]
}

# 检查依赖
function Test-Dependencies {
    $deps = @("docker", "docker-compose")
    foreach ($dep in $deps) {
        if (-not (Get-Command $dep -ErrorAction SilentlyContinue)) {
            Write-Log "缺少依赖: $dep" -Level Error
            exit 1
        }
    }
    Write-Log "依赖检查通过" -Level Success
}

# 初始化环境
function Initialize-Environment {
    Write-Log "初始化NTA环境..."
    
    # 创建必要的目录
    $dirs = @(
        (Join-Path $ProjectRoot "logs\neuro-node"),
        (Join-Path $ProjectRoot "logs\validator"),
        (Join-Path $ProjectRoot "logs\hook-agent"),
        (Join-Path $ProjectRoot "secrets")
    )
    
    foreach ($dir in $dirs) {
        if (-not (Test-Path $dir)) {
            New-Item -ItemType Directory -Force -Path $dir | Out-Null
        }
    }
    
    # 检查并创建.env文件
    if (-not (Test-Path $EnvFile)) {
        Write-Log "环境文件不存在，请手动创建 .env 文件" -Level Warn
    }
    
    # 检查密钥文件
    $hmacKeyFile = Join-Path $ProjectRoot "secrets\hmac_key.txt"
    if (-not (Test-Path $hmacKeyFile)) {
        Write-Log "HMAC密钥不存在，创建默认密钥..." -Level Warn
        # 生成随机密钥
        $bytes = New-Object byte[] 32
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        $rng.GetBytes($bytes)
        $key = [BitConverter]::ToString($bytes).Replace("-", "").ToLower()
        $key | Out-File -FilePath $hmacKeyFile -Encoding utf8
    }
    
    Write-Log "环境初始化完成" -Level Success
}

# 构建镜像
function Build-Images {
    Write-Log "构建NTA Docker镜像..."
    
    $composeArgs = @("-f", $ComposeFile, "--env-file", $EnvFile)
    if ($Profile) {
        $composeArgs += @("--profile", $Profile)
    }
    
    & docker-compose $composeArgs build
    if ($LASTEXITCODE -ne 0) {
        Write-Log "镜像构建失败" -Level Error
        exit 1
    }
    
    Write-Log "镜像构建完成" -Level Success
}

# 启动服务
function Start-Services {
    Write-Log "启动NTA服务..."
    
    $composeArgs = @("-f", $ComposeFile, "--env-file", $EnvFile)
    if ($Profile) {
        $composeArgs += @("--profile", $Profile)
        Write-Log "使用profile: $Profile"
    }
    
    # 拉取最新镜像
    Write-Log "拉取基础镜像..."
    & docker-compose $composeArgs pull
    
    # 启动服务
    Write-Log "启动容器..."
    & docker-compose $composeArgs up -d --build
    if ($LASTEXITCODE -ne 0) {
        Write-Log "服务启动失败" -Level Error
        exit 1
    }
    
    Write-Log "服务启动完成" -Level Success
    
    # 显示服务状态
    Show-Status
    
    # 显示访问信息
    Show-AccessInfo
}

# 停止服务
function Stop-Services {
    Write-Log "停止NTA服务..."
    
    $composeArgs = @("-f", $ComposeFile, "--env-file", $EnvFile)
    if ($Profile) {
        $composeArgs += @("--profile", $Profile)
    }
    
    & docker-compose $composeArgs down --remove-orphans
    Write-Log "服务已停止" -Level Success
}

# 重启服务
function Restart-Services {
    Write-Log "重启NTA服务..."
    Stop-Services
    Start-Sleep -Seconds 2
    Start-Services
}

# 显示状态
function Show-Status {
    Write-Log "服务状态:"
    Write-Host ""
    
    $composeArgs = @("-f", $ComposeFile, "--env-file", $EnvFile)
    if ($Profile) {
        $composeArgs += @("--profile", $Profile)
    }
    
    & docker-compose $composeArgs ps
    
    Write-Host ""
    Write-Log "健康检查:"
    
    $services = @("neuro-node", "validator", "hook-agent")
    foreach ($svc in $services) {
        $status = & docker-compose $composeArgs ps $svc 2>$null
        if ($status -match "healthy") {
            Write-Log "$svc`: 健康" -Level Success
        } elseif ($status -match "running") {
            Write-Log "$svc`: 运行中 (健康检查未完成)" -Level Warn
        } else {
            Write-Log "$svc`: 未运行" -Level Error
        }
    }
}

# 查看日志
function Show-Logs {
    param([string]$ServiceName)
    
    $composeArgs = @("-f", $ComposeFile, "--env-file", $EnvFile)
    if ($Profile) {
        $composeArgs += @("--profile", $Profile)
    }
    
    if ($ServiceName) {
        Write-Log "显示 $ServiceName 日志..."
        & docker-compose $composeArgs logs -f $ServiceName
    } else {
        Write-Log "显示所有服务日志..."
        & docker-compose $composeArgs logs -f
    }
}

# 清理环境
function Clear-Environment {
    Write-Log "即将清理所有数据..." -Level Warn
    Write-Host "这将删除:"
    Write-Host "  - Docker容器"
    Write-Host "  - Docker卷"
    Write-Host "  - SQLite数据库"
    Write-Host "  - 日志文件"
    Write-Host ""
    
    $confirm = Read-Host "确认要继续吗? (yes/no)"
    
    if ($confirm -ne "yes") {
        Write-Log "操作已取消"
        return
    }
    
    $composeArgs = @("-f", $ComposeFile, "--env-file", $EnvFile)
    if ($Profile) {
        $composeArgs += @("--profile", $Profile)
    }
    
    Write-Log "停止并删除容器..."
    & docker-compose $composeArgs down -v --remove-orphans
    
    Write-Log "删除构建的镜像..."
    docker rmi nta/neuro-node nta/validator nta/hook-agent 2>$null
    
    Write-Log "清理日志文件..."
    Remove-Item -Path "$ProjectRoot\logs\*" -Recurse -Force -ErrorAction SilentlyContinue
    
    Write-Log "环境清理完成" -Level Success
}

# 显示访问信息
function Show-AccessInfo {
    Write-Host ""
    Write-Host "=========================================="
    Write-Host "        NTA 服务访问信息"
    Write-Host "=========================================="
    Write-Host ""
    
    Write-Host "  Neuro-Node (神经节):"
    Write-Host "    - gRPC:    localhost:50050"
    Write-Host "    - HTTP:    http://localhost:8080"
    Write-Host "    - Metrics: http://localhost:9090"
    Write-Host ""
    Write-Host "  Validator (验证器):"
    Write-Host "    - gRPC:    localhost:50051"
    Write-Host "    - Admin:   http://localhost:50052"
    Write-Host "    - Metrics: http://localhost:9091"
    Write-Host ""
    Write-Host "  Hook-Agent (终端Hook):"
    Write-Host "    - gRPC:    localhost:50053"
    Write-Host "    - HTTP:    http://localhost:8081"
    Write-Host "    - Metrics: http://localhost:9092"
    Write-Host ""
    
    if ($Profile -in @("monitoring", "full")) {
        Write-Host "  监控服务:"
        Write-Host "    - Grafana:    http://localhost:3000"
        Write-Host "    - Prometheus: http://localhost:9093"
        Write-Host ""
    }
    
    Write-Host "  常用命令:"
    Write-Host "    查看日志:   .\start.ps1 logs -Service validator"
    Write-Host "    查看状态:   .\start.ps1 status"
    Write-Host "    停止服务:   .\start.ps1 stop"
    Write-Host ""
    Write-Host "=========================================="
}

# 主逻辑
if ($Help) {
    Show-Help
    exit 0
}

Set-Location $ProjectRoot

switch ($Command) {
    "init" {
        Initialize-Environment
    }
    "build" {
        Test-Dependencies
        Build-Images
    }
    "start" {
        Test-Dependencies
        Initialize-Environment
        Start-Services
    }
    "stop" {
        Stop-Services
    }
    "restart" {
        Restart-Services
    }
    "status" {
        Show-Status
    }
    "logs" {
        Show-Logs -ServiceName $Service
    }
    "clean" {
        Clear-Environment
    }
    default {
        Write-Log "未知命令: $Command" -Level Error
        Show-Help
        exit 1
    }
}
