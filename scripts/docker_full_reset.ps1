#!/usr/bin/env pwsh
# NTA Docker 完全重置脚本 - 解决缓存损坏问题

Write-Host "═══════════════════════════════════════════════════════════════" -ForegroundColor Red
Write-Host "              NTA Docker 完全重置脚本" -ForegroundColor Yellow
Write-Host "═══════════════════════════════════════════════════════════════" -ForegroundColor Red
Write-Host ""

$confirm = Read-Host "这将删除所有容器、镜像和缓存！确认继续? (yes/no)"
if ($confirm -ne "yes") {
    Write-Host "已取消" -ForegroundColor Yellow
    exit 0
}

Write-Host ""
Write-Host "[1/6] 停止所有容器..." -ForegroundColor Cyan
docker-compose down -v --remove-orphans 2>&1 | Out-Null

Write-Host "[2/6] 删除 nta 镜像..." -ForegroundColor Cyan
$images = docker images --format "{{.Repository}}:{{.Tag}}" | Select-String "nta/"
foreach ($img in $images) {
    docker rmi $img -f 2>&1 | Out-Null
    Write-Host "  已删除: $img" -ForegroundColor Green
}

Write-Host "[3/6] 清理构建缓存..." -ForegroundColor Cyan
docker builder prune -a -f 2>&1 | Out-Null

Write-Host "[4/6] 清理系统缓存..." -ForegroundColor Cyan
docker system prune -a -f 2>&1 | Out-Null

Write-Host "[5/6] 禁用 BuildKit 重新构建..." -ForegroundColor Cyan
$env:DOCKER_BUILDKIT = '0'
docker-compose build --no-cache

Write-Host "[6/6] 恢复 BuildKit 并启动..." -ForegroundColor Cyan
$env:DOCKER_BUILDKIT = '1'
docker-compose up -d

Write-Host ""
Write-Host "═══════════════════════════════════════════════════════════════" -ForegroundColor Green
Write-Host "              重置完成！检查服务状态:" -ForegroundColor Green
Write-Host "═══════════════════════════════════════════════════════════════" -ForegroundColor Green
docker ps --format "table {{.Names}}	{{.Status}}"
