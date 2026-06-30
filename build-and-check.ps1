# NTA Docker 构建和监控脚本
param(
    [switch]$Build,
    [switch]$Status,
    [switch]$Logs
)

$DOCKER = "C:\Program Files\Docker\Docker\resources\bin\docker.exe"
$PROJECT_ROOT = $PSScriptRoot
$COMPOSE_FILE = Join-Path $PROJECT_ROOT "docker-compose.yml"
$BUILD_LOG = Join-Path $PROJECT_ROOT "build.log"
$BUILD_ERROR_LOG = Join-Path $PROJECT_ROOT "build-error.log"

function Show-Status {
    Write-Host "`n========================================" -ForegroundColor Cyan
    Write-Host "NTA Docker 构建状态检查" -ForegroundColor Cyan
    Write-Host "========================================" -ForegroundColor Cyan
    
    Write-Host "`n[1] 已构建的镜像:" -ForegroundColor Yellow
    & $DOCKER images | findstr nta
    
    Write-Host "`n[2] 运行中的容器:" -ForegroundColor Yellow
    & $DOCKER ps --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"
    
    Write-Host "`n[3] 所有容器（包括已停止）:" -ForegroundColor Yellow
    & $DOCKER ps -a --format "table {{.Names}}\t{{.Status}}\t{{.Image}}"
    
    Write-Host "`n[4] 构建缓存:" -ForegroundColor Yellow
    & $DOCKER system df | findstr -E "(Images|Containers|Build Cache)"
    
    Write-Host "`n========================================" -ForegroundColor Green
}

function Start-Build {
    Write-Host "开始后台构建 NTA 服务..." -ForegroundColor Green
    Write-Host "构建日志将输出到: $BUILD_LOG" -ForegroundColor Yellow
    
    # 后台构建并记录日志
    Start-Process -FilePath $DOCKER -ArgumentList "compose", "-f", $COMPOSE_FILE, "build" -RedirectStandardOutput $BUILD_LOG -RedirectStandardError $BUILD_ERROR_LOG -WindowStyle Hidden
    
    Write-Host "`n构建已在后台启动！" -ForegroundColor Green
    Write-Host "使用以下命令查看实时日志:" -ForegroundColor Cyan
    Write-Host "  Get-Content '$BUILD_LOG' -Wait -Tail 20"
    Write-Host "`n或运行: .\build-and-check.ps1 -Status 查看状态"
}

function Show-Logs {
    if (Test-Path $BUILD_LOG) {
        Write-Host "`n=== 最近 30 行构建日志 ===" -ForegroundColor Cyan
        Get-Content $BUILD_LOG -Tail 30
    } else {
        Write-Host "构建日志尚未生成" -ForegroundColor Yellow
    }
    
    if (Test-Path $BUILD_ERROR_LOG) {
        $errorContent = Get-Content $BUILD_ERROR_LOG -Raw
        if ($errorContent) {
            Write-Host "`n=== 错误日志 ===" -ForegroundColor Red
            Write-Host $errorContent
        }
    }
}

# 主逻辑
if ($Build) {
    Start-Build
} elseif ($Logs) {
    Show-Logs
} else {
    Show-Status
}
