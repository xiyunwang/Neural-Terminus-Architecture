// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Apache-2.0

//! macOS平台Hook实现
//!
//! 使用`__interpose`机制实现函数Hook，兼容SIP（系统完整性保护）。
//! 注意：SIP仅对非系统进程有效，系统进程需要使用ESF或DriverKit。

use std::ffi::c_void;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use super::error::{HookError, HookId, HookResult};
use super::types::{HookHandler, HookStatus, HookTarget};

/// macOS Hook管理器 - __interpose实现
///
/// SIP兼容：仅对非系统进程有效
pub struct MacOSHookManager {
    interpose_handlers: Mutex<Vec<InterposeEntry>>,
    next_id: AtomicU64,
}

/// Interpose条目
#[repr(C)]
pub struct InterposeEntry {
    /// 替换函数地址
    pub replacement: *const c_void,
    /// 原始函数地址
    pub original: *const c_void,
}

// 原始指针需要手动实现Send + Sync
unsafe impl Send for InterposeEntry {}
unsafe impl Sync for InterposeEntry {}

/// Hook实例信息
struct MacOSHook {
    id: HookId,
    target: String,
    entry_index: usize,
    handler: Box<dyn HookHandler>,
    status: HookStatus,
}

impl MacOSHookManager {
    /// 创建新的Hook管理器
    pub fn new() -> Self {
        Self {
            interpose_handlers: Mutex::new(Vec::new()),
            next_id: AtomicU64::new(1),
        }
    }

    /// 安装Hook
    pub fn install_hook(
        &self,
        target: &HookTarget,
        handler: Box<dyn HookHandler>,
    ) -> HookResult<HookId> {
        let id = HookId(self.next_id.fetch_add(1, Ordering::SeqCst));
        let target_addr = self.resolve_target(target)?;

        // 检查SIP是否阻止
        self.check_sip_blocking(target)?;

        // 创建__interpose条目
        let entry = InterposeEntry {
            replacement: Self::wrap_handler(&handler),
            original: target_addr,
        };

        let mut handlers = self.interpose_handlers.lock().unwrap();
        let entry_index = handlers.len();
        handlers.push(entry);

        // 标记为已安装
        let target_str = format!("{}", target);
        let _hook = MacOSHook {
            id,
            target: target_str,
            entry_index,
            handler,
            status: HookStatus::Installed,
        };

        // 注意：实际生效需要动态链接器重新加载或进程重启
        // 这里仅注册Hook，实际Hook需要特殊的加载机制

        Ok(id)
    }

    /// 卸载Hook
    pub fn uninstall_hook(&self, id: HookId) -> HookResult<()> {
        // __interpose机制不支持动态卸载，标记为禁用
        Err(HookError::InternalError(format!(
            "Hook {:?} cannot be uninstalled on macOS (interpose limitation)",
            id
        )))
    }

    /// 启用Hook
    pub fn enable_hook(&self, id: HookId) -> HookResult<()> {
        // __interpose条目在加载时即生效，无法动态启用
        Err(HookError::InternalError(format!(
            "Hook {:?} enable not supported on macOS",
            id
        )))
    }

    /// 禁用Hook
    pub fn disable_hook(&self, id: HookId) -> HookResult<()> {
        // __interpose条目无法动态禁用
        Err(HookError::InternalError(format!(
            "Hook {:?} disable not supported on macOS",
            id
        )))
    }

    /// 获取Hook状态
    pub fn get_status(&self, id: HookId) -> Option<HookStatus> {
        // 简化实现
        if id.0 > 0 && id.0 < self.next_id.load(Ordering::SeqCst) {
            Some(HookStatus::Installed)
        } else {
            None
        }
    }

    /// 解析Hook目标地址
    fn resolve_target(&self, target: &HookTarget) -> HookResult<*const c_void> {
        match target {
            HookTarget::Symbol { library, symbol } => self.resolve_symbol_address(library, symbol),
            HookTarget::Function { module, name } => self.resolve_symbol_address(module, name),
            HookTarget::Address(addr) => Ok(*addr),
        }
    }

    /// 解析符号地址
    fn resolve_symbol_address(&self, library: &str, symbol: &str) -> HookResult<*const c_void> {
        // 简化实现：实际应使用dlsym
        Err(HookError::TargetResolutionFailed {
            target: format!("{}:{}", library, symbol),
            reason: "Symbol resolution not available in cross-platform SDK".to_string(),
        })
    }

    /// 检查SIP是否阻止操作
    fn check_sip_blocking(&self, target: &HookTarget) -> HookResult<()> {
        // 检查是否尝试Hook系统库
        if let HookTarget::Symbol { library, .. } = target {
            let lib_lower = library.to_lowercase();
            if lib_lower.contains("/usr/lib/") || lib_lower.contains("/system/") {
                return Err(HookError::SIPBlocked {
                    operation: format!("Hook system library: {}", library),
                });
            }
        }
        Ok(())
    }

    /// 包装handler为可调用函数
    fn wrap_handler(_handler: &Box<dyn HookHandler>) -> *const c_void {
        // 简化实现：实际应创建trampoline函数
        // 返回一个占位地址
        0x10000 as *const c_void
    }

    /// 获取__interpose段数据（用于链接时注册）
    pub fn get_interpose_section(&self) -> Vec<InterposeEntry> {
        self.interpose_handlers.lock().unwrap().clone()
    }
}

impl Default for MacOSHookManager {
    fn default() -> Self {
        Self::new()
    }
}

/// macOS关键API拦截清单
pub mod api_targets {
    // 文件操作
    pub const OPEN: &str = "open";
    pub const OPENAT: &str = "openat";
    pub const UNLINK: &str = "unlink";
    pub const UNLINKAT: &str = "unlinkat";
    pub const RENAME: &str = "rename";
    pub const FTRUNCATE: &str = "ftruncate";
    pub const FCHMOD: &str = "fchmod";
    pub const FCNTL: &str = "fcntl";

    // 进程管理
    pub const POSIX_SPAWN: &str = "posix_spawn";
    pub const FORK: &str = "fork";
    pub const VFORK: &str = "vfork";
    pub const EXECVE: &str = "execve";
    pub const EXECVP: &str = "execvp";
    pub const SYSTEM: &str = "system";

    // 网络通信
    pub const CONNECT: &str = "connect";
    pub const BIND: &str = "bind";
    pub const LISTEN: &str = "listen";
    pub const ACCEPT: &str = "accept";
    pub const SENDTO: &str = "sendto";
    pub const RECVFROM: &str = "recvfrom";
    pub const SOCKET: &str = "socket";
    pub const SOCKETPAIR: &str = "socketpair";

    // 权限操作
    pub const SETUID: &str = "setuid";
    pub const SETGID: &str = "setgid";
    pub const SETEUID: &str = "seteuid";
    pub const SETEGID: &str = "setegid";
    pub const CHMOD: &str = "chmod";
    pub const CHOWN: &str = "chown";
    pub const CHROOT: &str = "chroot";

    // 内存操作
    pub const MMAP: &str = "mmap";
    pub const MPROTECT: &str = "mprotect";
    pub const MUNMAP: &str = "munmap";

    // IPC
    pub const SHM_OPEN: &str = "shm_open";
    pub const MSGGET: &str = "msgget";
    pub const SEMGET: &str = "semget";
}

/// SIP绕过方案（仅用于测试/企业部署）
#[cfg(feature = "sip-bypass")]
pub mod sip_bypass {
    use super::*;

    /// Endpoint Security Framework (ESF)
    ///
    /// 需申请com.apple.developer.endpoint-security.client entitlement
    pub struct ESFMonitor;

    impl ESFMonitor {
        /// 创建ESF监控
        pub fn new() -> HookResult<Self> {
            // 实际实现需要与EndpointSecurity框架交互
            Err(HookError::PlatformNotSupported {
                platform: "ESF requires special entitlement".to_string(),
            })
        }
    }

    /// DriverKit方案
    ///
    /// 需苹果审核和特殊签名
    pub struct DriverKitMonitor;

    impl DriverKitMonitor {
        /// 创建DriverKit监控
        pub fn new() -> HookResult<Self> {
            Err(HookError::PlatformNotSupported {
                platform: "DriverKit requires Apple approval".to_string(),
            })
        }
    }
}

/// Objective-C运行时Hook（可选）
pub mod objc {
    /// Objective-C方法交换
    ///
    /// # Safety
    /// 必须确保类和方法存在，且不在多线程环境中执行
    pub unsafe fn swizzle_method(
        _class_name: &str,
        _original_selector: &str,
        _replacement: *const c_void,
    ) -> HookResult<()> {
        // 实际实现需要与Objective-C运行时交互
        Err(HookError::PlatformNotSupported {
            platform: "Objective-C swizzling".to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hook_manager_creation() {
        let manager = MacOSHookManager::new();
        assert!(manager.get_status(HookId(999)).is_none());
    }

    #[test]
    fn test_sip_blocking() {
        let manager = MacOSHookManager::new();
        let target = HookTarget::Symbol {
            library: "/usr/lib/libSystem.dylib".to_string(),
            symbol: "open".to_string(),
        };

        let result = manager.check_sip_blocking(&target);
        assert!(matches!(result, Err(HookError::SIPBlocked { .. })));
    }

    #[test]
    fn test_api_targets() {
        assert_eq!(api_targets::OPEN, "open");
        assert_eq!(api_targets::POSIX_SPAWN, "posix_spawn");
        assert_eq!(api_targets::CONNECT, "connect");
    }
}
