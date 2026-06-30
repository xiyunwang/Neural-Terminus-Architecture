@echo off
chcp 65001 >nul
echo ==========================================
echo NTA Docker 构建监控脚本
echo ==========================================
echo.

set DOCKER="C:\Program Files\Docker\Docker\resources\bin\docker.exe"

echo [当前镜像状态]
%DOCKER% images | findstr nta
echo.

echo [当前容器状态]
%DOCKER% ps -a --format "table {{.Names}}\t{{.Status}}\t{{.Image}}"
echo.

echo [构建缓存使用情况]
%DOCKER% system df
pause
