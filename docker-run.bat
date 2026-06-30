@echo off
chcp 65001 >nul
echo ==========================================
echo NTA Docker 服务启动脚本
echo ==========================================
echo.

set DOCKER="C:\Program Files\Docker\Docker\resources\bin\docker.exe"
set COMPOSE_FILE=d:\AB_my_project\nta\docker-compose.yml

echo [1/3] 启动服务: neuro-node, validator, hook-agent...
%DOCKER% compose -f %COMPOSE_FILE% up -d neuro-node validator hook-agent
if %errorlevel% neq 0 (
    echo [错误] 服务启动失败，请检查 Docker Desktop 是否正常运行
    pause
    exit /b 1
)
echo [成功] 服务已启动
echo.

echo [2/3] 验证运行状态（请手动截图保存为: NTA_Docker运行状态.png）...
echo.
%DOCKER% ps --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"
echo.
echo 提示: 请截图保存为 "NTA_Docker运行状态.png"
echo.
pause

echo [3/3] 获取验证器日志（请手动截图保存为: NTA_文件删除保护日志样例.png）...
echo.
%DOCKER% logs --tail 30 nta-validator
echo.
echo 提示: 请截图保存为 "NTA_文件删除保护日志样例.png"
echo.
pause

echo ==========================================
echo 所有操作完成！
echo ==========================================
pause
