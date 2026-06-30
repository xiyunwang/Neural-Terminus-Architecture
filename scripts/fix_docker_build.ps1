#!/usr/bin/env pwsh
# =============================================================================
# NTA Docker 构建问题诊断与修复脚本
# 用途: 解决 "failed to compute cache key" 错误
# =============================================================================

param(
    [switch]$CleanCache,
    [switch]$Rebuild,
    [switch]$Diagnostics
)

Write-Host "═══════════════════════════════════════════════════════════════" -ForegroundColor Cyan
Write-Host "        NTA Docker 构建问题诊断与修复脚本" -ForegroundColor Green
Write-Host "═══════════════════════════════════════════════════════════════" -ForegroundColor Cyan
Write-Host ""

# 颜色定义
$Red = "Red"
$Green = "Green"
$Yellow = "Yellow"
$Cyan = "Cyan"

# =============================================================================
# 诊断函数
# =============================================================================
function Test-DockerEnvironment {
    Write-Host "[1/5] 检查 Docker 环境..." -ForegroundColor $Yellow
    
    # 检查 Docker 是否运行
    try {
        $dockerInfo = docker info 2>&1
        if ($LASTEXITCODE -ne 0) {
            Write-Host "  ✗ Docker 守护进程未运行" -ForegroundColor $Red
            return $false
        }
        Write-Host "  ✓ Docker 守护进程运行正常" -ForegroundColor $Green
    } catch {
        Write-Host "  ✗ Docker 命令执行失败: $_" -ForegroundColor $Red
        return $false
    }
    
    # 检查 Docker 版本
    $dockerVersion = docker version --format '{{.Server.Version}}' 2>$null
    Write-Host "  ✓ Docker 版本: $dockerVersion" -ForegroundColor $Green
    
    # 检查 BuildKit 状态
    $buildKitStatus = docker info 2>&1 | Select-String "BuildKit"
    if ($buildKitStatus) {
        Write-Host "  ✓ BuildKit 状态: $buildKitStatus" -ForegroundColor $Green
    }
    
    return $true
}

function Test-FileStructure {
    Write-Host ""
    Write-Host "[2/5] 检查文件结构..." -ForegroundColor $Yellow
    
    $requiredFiles = @(
        "cargo.toml",
        "Cargo.lock",
        "docker-compose.yml"
    )
    
    $allExist = $true
    foreach ($file in $requiredFiles) {
        if (Test-Path $file) {
            Write-Host "  ✓ $file" -ForegroundColor $Green
        } else {
            Write-Host "  ✗ $file (缺失)" -ForegroundColor $Red
            $allExist = $false
        }
    }
    
    # 检查 Dockerfile
    $dockerfiles = @(
        "docker/neuro-node/Dockerfile",
        "docker/validator/Dockerfile",
        "docker/hook-agent/Dockerfile"
    )
    
    foreach ($df in $dockerfiles) {
        if (Test-Path $df) {
            Write-Host "  ✓ $df" -ForegroundColor $Green
        } else {
            Write-Host "  ✗ $df (缺失)" -ForegroundColor $Red
            $allExist = $false
        }
    }
    
    # 检查文件名大小写问题
    Write-Host ""
    Write-Host "  检查文件名大小写..." -ForegroundColor $Cyan
    $cargoFiles = Get-ChildItem -Filter "*.toml" -ErrorAction SilentlyContinue
    foreach ($file in $cargoFiles) {
        if ($file.Name -ceq "Cargo.toml") {
            Write-Host "    ✓ 文件名大小写正确: $($file.Name)" -ForegroundColor $Green
        } elseif ($file.Name -ceq "cargo.toml") {
            Write-Host "    ⚠ 建议重命名为 Cargo.toml (大写C): $($file.Name)" -ForegroundColor $Yellow
        }
    }
    
    return $allExist
}

function Test-DockerComposeConfig {
    Write-Host ""
    Write-Host "[3/5] 检查 Docker Compose 配置..." -ForegroundColor $Yellow
    
    # 验证 docker-compose.yml 语法
    $configOutput = docker-compose config 2>&1
    if ($LASTEXITCODE -eq 0) {
        Write-Host "  ✓ docker-compose.yml 语法正确" -ForegroundColor $Green
    } else {
        Write-Host "  ✗ docker-compose.yml 语法错误:" -ForegroundColor $Red
        Write-Host $configOutput -ForegroundColor $Red
        return $false
    }
    
    return $true
}

function Clear-DockerBuildCache {
    Write-Host ""
    Write-Host "[4/5] 清理 Docker 构建缓存..." -ForegroundColor $Yellow
    
    Write-Host "  停止所有运行中的容器..." -ForegroundColor $Cyan
    docker-compose down --remove-orphans 2>&1 | Out-Null
    
    Write-Host "  删除相关镜像..." -ForegroundColor $Cyan
    $images = docker images --format "{{.Repository}}:{{.Tag}}" | Select-String "nta/"
    foreach ($img in $images) {
        docker rmi $img -f 2>&1 | Out-Null
        Write-Host "    已删除: $img" -ForegroundColor $Green
    }
    
    Write-Host "  清理构建缓存..." -ForegroundColor $Cyan
    docker builder prune -f 2>&1 | Out-Null
    
    Write-Host "  清理系统缓存..." -ForegroundColor $Cyan
    docker system prune -f 2>&1 | Out-Null
    
    Write-Host "  ✓ 缓存清理完成" -ForegroundColor $Green
}

function Build-Images {
    Write-Host ""
    Write-Host "[5/5] 重新构建镜像..." -ForegroundColor $Yellow
    
    # 使用 --no-cache 重新构建
    Write-Host "  正在构建镜像 (这可能需要几分钟)..." -ForegroundColor $Cyan
    
    # 单独构建每个服务以便更好地调试
    $services = @("validator", "neuro-node", "hook-agent")
    
    foreach ($service in $services) {
        Write-Host ""
        Write-Host "  构建 $service..." -ForegroundColor $Cyan
        docker-compose build --no-cache $service 2>&1
        
        if ($LASTEXITCODE -ne 0) {
            Write-Host "  ✗ $service 构建失败" -ForegroundColor $Red
            return $false
        } else {
            Write-Host "  ✓ $service 构建成功" -ForegroundColor $Green
        }
    }
    
    return $true
}

function Show-BuildTips {
    Write-Host ""
    Write-Host "═══════════════════════════════════════════════════════════════" -ForegroundColor Cyan
    Write-Host "                    手动修复建议" -ForegroundColor Yellow
    Write-Host "═══════════════════════════════════════════════════════════════" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "如果自动修复无效，请尝试以下步骤:"
    Write-Host ""
    Write-Host "1. 完全重置 Docker 环境:" -ForegroundColor $Cyan
    Write-Host "   docker-compose down -v"
    Write-Host "   docker system prune -a -f"
    Write-Host "   docker builder prune -a -f"
    Write-Host ""
    Write-Host "2. 禁用 BuildKit (临时解决方案):" -ForegroundColor $Cyan
    Write-Host "   `$env:DOCKER_BUILDKIT = '0'"
    Write-Host "   docker-compose build"
    Write-Host ""
    Write-Host "3. 手动构建单个服务进行调试:" -ForegroundColor $Cyan
    Write-Host "   docker build -f docker/validator/Dockerfile . --no-cache"
    Write-Host ""
    Write-Host "4. 检查文件编码问题:" -ForegroundColor $Cyan
    Write-Host "   - 确保 Dockerfile 使用 UTF-8 编码"
    Write-Host "   - 确保所有 shell 脚本使用 LF 换行符"
    Write-Host ""
    Write-Host "5. 使用传统构建器:" -ForegroundColor $Cyan
    Write-Host "   docker-compose build --progress=plain --no-cache 2>&1"
    Write-Host ""
}

# =============================================================================
# 主程序
# =============================================================================

# 诊断模式
if ($Diagnostics) {
    Test-DockerEnvironment
    Test-FileStructure
    Test-DockerComposeConfig
    exit 0
}

# 清理缓存模式
if ($CleanCache) {
    Clear-DockerBuildCache
    exit 0
}

# 完整修复流程
$envCheck = Test-DockerEnvironment
if (-not $envCheck) {
    Write-Host ""
    Write-Host "✗ Docker 环境检查失败，请确保 Docker Desktop 正在运行" -ForegroundColor $Red
    exit 1
}

$fileCheck = Test-FileStructure
if (-not $fileCheck) {
    Write-Host ""
    Write-Host "✗ 文件结构检查失败，请确保在项目根目录运行此脚本" -ForegroundColor $Red
    exit 1
}

$configCheck = Test-DockerComposeConfig
if (-not $configCheck) {
    Write-Host ""
    Write-Host "✗ Docker Compose 配置检查失败" -ForegroundColor $Red
    exit 1
}

# 清理缓存
Clear-DockerBuildCache

# 重建镜像
if ($Rebuild -or -not $CleanCache) {
    $buildResult = Build-Images
    if ($buildResult) {
        Write-Host ""
        Write-Host "═══════════════════════════════════════════════════════════════" -ForegroundColor Cyan
        Write-Host "              ✓ 所有镜像构建成功!" -ForegroundColor Green
        Write-Host "═══════════════════════════════════════════════════════════════" -ForegroundColor Cyan
        Write-Host ""
        Write-Host "现在可以启动服务了:"
        Write-Host "  docker-compose up -d" -ForegroundColor $Cyan
    } else {
        Write-Host ""
        Write-Host "✗ 构建失败" -ForegroundColor $Red
        Show-BuildTips
        exit 1
    }
}

Show-BuildTips
