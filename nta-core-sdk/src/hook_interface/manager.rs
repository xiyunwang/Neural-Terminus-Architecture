// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Apache-2.0

//! Hook管理器统一接口
//!
//! 提供跨平台的Hook管理抽象，运行时自动选择最佳后端。

use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use super::error::{HookError, HookId, HookResult};
use super::types::{HookConfig, HookHandler, HookInfo, HookStatus, HookTarget};

/// Hook管理器trait - 跨平台统一接口
pub trait HookManager: Send + Sync {
    /// 安装Hook
    fn install_hook(
        &mut self,
        target: HookTarget,
        handler: Box<dyn HookHandler>,
        config: Option<HookConfig>,
    ) -> HookResult<HookId>;

    /// 卸载Hook
    fn uninstall_hook(&mut self, id: HookId) -> HookResult<()>;

    /// 启用Hook
    fn enable_hook(&mut self, id: HookId) -> HookResult<()>;

    /// 禁用Hook
    fn disable_hook(&mut self, id: HookId) -> HookResult<()>;

    /// 获取Hook状态
    fn get_status(&self, id: HookId) -> Option<HookStatus>;

    /// 获取Hook信息
    fn get_info(&self, id: HookId) -> Option<HookInfo>;

    /// 列出所有Hook
    fn list_hooks(&self) -> Vec<HookInfo>;

    /// 启用所有Hook
    fn enable_all(&mut self) -> HookResult<()> {
        let ids: Vec<_> = self.list_hooks().iter().map(|h| h.id).collect();
        for id in ids {
            self.enable_hook(id)?;
        }
        Ok(())
    }

    /// 禁用所有Hook
    fn disable_all(&mut self) -> HookResult<()> {
        let ids: Vec<_> = self.list_hooks().iter().map(|h| h.id).collect();
        for id in ids {
            self.disable_hook(id)?;
        }
        Ok(())
    }

    /// 获取Hook调用统计
    fn get_statistics(&self, id: HookId) -> Option<HookStatistics>;
}

/// Hook统计信息
#[derive(Debug, Clone, Copy, Default)]
pub struct HookStatistics {
    /// 总调用次数
    pub total_calls: u64,
    /// 阻断次数
    pub blocked_calls: u64,
    /// 修改参数次数
    pub modified_args: u64,
    /// 替换返回值次数
    pub replaced_results: u64,
    /// 平均处理时间（微秒）
    pub avg_latency_us: u64,
    /// 最后调用时间
    pub last_call: Option<std::time::Instant>,
}

/// 统一Hook管理器
pub struct UnifiedHookManager {
    hooks: Arc<Mutex<HashMap<HookId, UnifiedHook>>>,
    next_id: AtomicU64,
    statistics: Arc<Mutex<HashMap<HookId, HookStatistics>>>,
}

struct UnifiedHook {
    id: HookId,
    target: HookTarget,
    handler: Box<dyn HookHandler>,
    config: HookConfig,
    status: HookStatus,
    installed_at: std::time::Instant,
}

impl UnifiedHookManager {
    /// 创建新的统一Hook管理器
    pub fn new() -> Self {
        Self {
            hooks: Arc::new(Mutex::new(HashMap::new())),
            next_id: AtomicU64::new(1),
            statistics: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// 创建平台特定的Hook管理器
    pub fn create_platform_manager() -> Box<dyn HookManager> {
        #[cfg(target_os = "windows")]
        {
            Box::new(WindowsHookManagerAdapter::new())
        }
        #[cfg(target_os = "macos")]
        {
            Box::new(MacOSHookManagerAdapter::new())
        }
        #[cfg(target_os = "linux")]
        {
            Box::new(LinuxHookManagerAdapter::new())
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
        {
            panic!("Unsupported platform")
        }
    }

    /// 更新统计信息
    fn update_statistics(&self, id: HookId, blocked: bool, modified: bool) {
        let mut stats = self.statistics.lock().unwrap();
        let entry = stats.entry(id).or_default();
        entry.total_calls += 1;
        if blocked {
            entry.blocked_calls += 1;
        }
        if modified {
            entry.modified_args += 1;
        }
        entry.last_call = Some(std::time::Instant::now());
    }
}

impl Default for UnifiedHookManager {
    fn default() -> Self {
        Self::new()
    }
}

impl HookManager for UnifiedHookManager {
    fn install_hook(
        &mut self,
        target: HookTarget,
        handler: Box<dyn HookHandler>,
        config: Option<HookConfig>,
    ) -> HookResult<HookId> {
        let id = HookId(self.next_id.fetch_add(1, Ordering::SeqCst));
        let config = config.unwrap_or_default();

        let hook = UnifiedHook {
            id,
            target: target.clone(),
            handler,
            config,
            status: HookStatus::Installed,
            installed_at: std::time::Instant::now(),
        };

        self.hooks.lock().unwrap().insert(id, hook);
        Ok(id)
    }

    fn uninstall_hook(&mut self, id: HookId) -> HookResult<()> {
        self.hooks
            .lock()
            .unwrap()
            .remove(&id)
            .ok_or_else(|| HookError::HookNotFound(id))?;
        self.statistics.lock().unwrap().remove(&id);
        Ok(())
    }

    fn enable_hook(&mut self, id: HookId) -> HookResult<()> {
        let mut hooks = self.hooks.lock().unwrap();
        let hook = hooks
            .get_mut(&id)
            .ok_or_else(|| HookError::HookNotFound(id))?;
        hook.status = HookStatus::Enabled;
        Ok(())
    }

    fn disable_hook(&mut self, id: HookId) -> HookResult<()> {
        let mut hooks = self.hooks.lock().unwrap();
        let hook = hooks
            .get_mut(&id)
            .ok_or_else(|| HookError::HookNotFound(id))?;
        hook.status = HookStatus::Disabled;
        Ok(())
    }

    fn get_status(&self, id: HookId) -> Option<HookStatus> {
        self.hooks.lock().unwrap().get(&id).map(|h| h.status)
    }

    fn get_info(&self, id: HookId) -> Option<HookInfo> {
        let hooks = self.hooks.lock().unwrap();
        let hook = hooks.get(&id)?;
        let stats = self.statistics.lock().unwrap().get(&id).copied();

        Some(HookInfo {
            id: hook.id,
            target: hook.target.clone(),
            status: hook.status,
            installed_at: hook.installed_at,
            call_count: stats.map(|s| s.total_calls).unwrap_or(0),
            block_count: stats.map(|s| s.blocked_calls).unwrap_or(0),
        })
    }

    fn list_hooks(&self) -> Vec<HookInfo> {
        let hooks = self.hooks.lock().unwrap();
        let stats = self.statistics.lock().unwrap();

        hooks
            .values()
            .map(|hook| HookInfo {
                id: hook.id,
                target: hook.target.clone(),
                status: hook.status,
                installed_at: hook.installed_at,
                call_count: stats.get(&hook.id).map(|s| s.total_calls).unwrap_or(0),
                block_count: stats.get(&hook.id).map(|s| s.blocked_calls).unwrap_or(0),
            })
            .collect()
    }

    fn get_statistics(&self, id: HookId) -> Option<HookStatistics> {
        self.statistics.lock().unwrap().get(&id).copied()
    }
}

/// Windows平台适配器
#[cfg(target_os = "windows")]
struct WindowsHookManagerAdapter {
    inner: super::windows::WindowsHookManager,
}

#[cfg(target_os = "windows")]
impl WindowsHookManagerAdapter {
    fn new() -> Self {
        Self {
            inner: super::windows::WindowsHookManager::new(),
        }
    }
}

#[cfg(target_os = "windows")]
impl HookManager for WindowsHookManagerAdapter {
    fn install_hook(
        &mut self,
        target: HookTarget,
        handler: Box<dyn HookHandler>,
        _config: Option<HookConfig>,
    ) -> HookResult<HookId> {
        self.inner.install_hook(&target, handler)
    }

    fn uninstall_hook(&mut self, id: HookId) -> HookResult<()> {
        self.inner.uninstall_hook(id)
    }

    fn enable_hook(&mut self, id: HookId) -> HookResult<()> {
        self.inner.enable_hook(id)
    }

    fn disable_hook(&mut self, id: HookId) -> HookResult<()> {
        self.inner.disable_hook(id)
    }

    fn get_status(&self, id: HookId) -> Option<HookStatus> {
        self.inner.get_status(id)
    }

    fn get_info(&self, id: HookId) -> Option<HookInfo> {
        // 简化实现
        None
    }

    fn list_hooks(&self) -> Vec<HookInfo> {
        Vec::new()
    }

    fn get_statistics(&self, _id: HookId) -> Option<HookStatistics> {
        None
    }
}

/// macOS平台适配器
#[cfg(target_os = "macos")]
struct MacOSHookManagerAdapter {
    inner: super::macos::MacOSHookManager,
}

#[cfg(target_os = "macos")]
impl MacOSHookManagerAdapter {
    fn new() -> Self {
        Self {
            inner: super::macos::MacOSHookManager::new(),
        }
    }
}

#[cfg(target_os = "macos")]
impl HookManager for MacOSHookManagerAdapter {
    fn install_hook(
        &mut self,
        target: HookTarget,
        handler: Box<dyn HookHandler>,
        _config: Option<HookConfig>,
    ) -> HookResult<HookId> {
        self.inner.install_hook(&target, handler)
    }

    fn uninstall_hook(&mut self, id: HookId) -> HookResult<()> {
        self.inner.uninstall_hook(id)
    }

    fn enable_hook(&mut self, id: HookId) -> HookResult<()> {
        self.inner.enable_hook(id)
    }

    fn disable_hook(&mut self, id: HookId) -> HookResult<()> {
        self.inner.disable_hook(id)
    }

    fn get_status(&self, id: HookId) -> Option<HookStatus> {
        self.inner.get_status(id)
    }

    fn get_info(&self, _id: HookId) -> Option<HookInfo> {
        None
    }

    fn list_hooks(&self) -> Vec<HookInfo> {
        Vec::new()
    }

    fn get_statistics(&self, _id: HookId) -> Option<HookStatistics> {
        None
    }
}

/// Linux平台适配器
#[cfg(target_os = "linux")]
struct LinuxHookManagerAdapter;

#[cfg(target_os = "linux")]
impl LinuxHookManagerAdapter {
    fn new() -> Self {
        Self
    }
}

#[cfg(target_os = "linux")]
impl HookManager for LinuxHookManagerAdapter {
    fn install_hook(
        &mut self,
        _target: HookTarget,
        _handler: Box<dyn HookHandler>,
        _config: Option<HookConfig>,
    ) -> HookResult<HookId> {
        // Linux LD_PRELOAD在编译时确定，运行时动态管理有限
        Err(HookError::PlatformNotSupported {
            platform: "Linux runtime hook management".to_string(),
        })
    }

    fn uninstall_hook(&mut self, id: HookId) -> HookResult<()> {
        Err(HookError::HookNotFound(id))
    }

    fn enable_hook(&mut self, id: HookId) -> HookResult<()> {
        Err(HookError::HookNotFound(id))
    }

    fn disable_hook(&mut self, id: HookId) -> HookResult<()> {
        Err(HookError::HookNotFound(id))
    }

    fn get_status(&self, _id: HookId) -> Option<HookStatus> {
        None
    }

    fn get_info(&self, _id: HookId) -> Option<HookInfo> {
        None
    }

    fn list_hooks(&self) -> Vec<HookInfo> {
        Vec::new()
    }

    fn get_statistics(&self, _id: HookId) -> Option<HookStatistics> {
        None
    }
}

/// Hook构建器
pub struct HookBuilder {
    target: Option<HookTarget>,
    handler: Option<Box<dyn HookHandler>>,
    config: HookConfig,
}

impl HookBuilder {
    /// 创建新的Hook构建器
    pub fn new() -> Self {
        Self {
            target: None,
            handler: None,
            config: HookConfig::default(),
        }
    }

    /// 设置目标
    pub fn target(mut self, target: HookTarget) -> Self {
        self.target = Some(target);
        self
    }

    /// 设置处理器
    pub fn handler(mut self, handler: Box<dyn HookHandler>) -> Self {
        self.handler = Some(handler);
        self
    }

    /// 设置自动启用
    pub fn auto_enable(mut self, enable: bool) -> Self {
        self.config.auto_enable = enable;
        self
    }

    /// 设置采样率
    pub fn sample_rate(mut self, rate: f64) -> Self {
        self.config.sample_rate = rate.clamp(0.0, 1.0);
        self
    }

    /// 设置超时
    pub fn timeout(mut self, ms: u64) -> Self {
        self.config.timeout_ms = ms;
        self
    }

    /// 构建并安装Hook
    pub fn install(self, manager: &mut dyn HookManager) -> HookResult<HookId> {
        let target = self
            .target
            .ok_or_else(|| HookError::InternalError("Hook target not set".to_string()))?;
        let handler = self
            .handler
            .ok_or_else(|| HookError::InternalError("Hook handler not set".to_string()))?;

        manager.install_hook(target, handler, Some(self.config))
    }
}

impl Default for HookBuilder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hook_interface::types::{HookAction, HookContext, HookResult as HookFnResult};

    struct TestHandler;

    impl HookHandler for TestHandler {
        fn on_enter(&self, _context: &mut HookContext) -> HookAction {
            HookAction::Allow
        }

        fn on_exit(&self, _context: &mut HookContext, _result: &HookFnResult) {}
    }

    #[test]
    fn test_unified_hook_manager() {
        let mut manager = UnifiedHookManager::new();

        let target = HookTarget::function("kernel32.dll", "CreateFileW");
        let handler: Box<dyn HookHandler> = Box::new(TestHandler);

        let id = manager.install_hook(target, handler, None).unwrap();
        assert!(manager.get_status(id).is_some());

        let info = manager.get_info(id).unwrap();
        assert_eq!(info.id, id);

        manager.enable_hook(id).unwrap();
        assert_eq!(manager.get_status(id), Some(HookStatus::Enabled));

        manager.disable_hook(id).unwrap();
        assert_eq!(manager.get_status(id), Some(HookStatus::Disabled));

        manager.uninstall_hook(id).unwrap();
        assert!(manager.get_status(id).is_none());
    }

    #[test]
    fn test_hook_builder() {
        let builder = HookBuilder::new()
            .target(HookTarget::function("kernel32.dll", "CreateFileW"))
            .handler(Box::new(TestHandler))
            .auto_enable(true)
            .sample_rate(0.5)
            .timeout(1000);

        assert!(builder.target.is_some());
        assert!(builder.handler.is_some());
        assert_eq!(builder.config.auto_enable, true);
    }

    #[test]
    fn test_hook_not_found() {
        let mut manager = UnifiedHookManager::new();
        let result = manager.uninstall_hook(HookId(999));
        assert!(matches!(result, Err(HookError::HookNotFound(_))));
    }
}
