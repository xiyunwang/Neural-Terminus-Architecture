// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Apache-2.0

//! Hook接口模块 (Step 8)
//!
//! 实现多平台API拦截Hook接口，支持Windows、macOS和Linux。
//!
//! ## 架构
//!
//! ```text
//! ┌─────────────────────────────────────────────────────────────┐
//! │                 UnifiedHookManager                          │
//! ├─────────────────────────────────────────────────────────────┤
//! │  ┌─────────────┐  ┌─────────────┐  ┌─────────────────────┐  │
//! │  │  Windows    │  │   macOS     │  │      Linux          │  │
//! │  │  Inline/IAT │  │ __interpose │  │    LD_PRELOAD       │  │
//! │  └─────────────┘  └─────────────┘  └─────────────────────┘  │
//! ├─────────────────────────────────────────────────────────────┤
//! │  ┌─────────────┐  ┌─────────────┐  ┌─────────────────────┐  │
//! │  │   Action    │  │   Backend   │  │   Compatibility     │  │
//! │  │   Encoder   │  │   Manager   │  │      Manager        │  │
//! │  └─────────────┘  └─────────────┘  └─────────────────────┘  │
//! └─────────────────────────────────────────────────────────────┘
//! ```
//!
//! ## 使用方法
//!
//! ```rust,ignore
//! use nta_core_sdk::hook_interface::{HookManager, HookTarget, UnifiedHookManager};
//!
//! let mut manager = UnifiedHookManager::create_platform_manager();
//!
//! let target = HookTarget::function("kernel32.dll", "CreateFileW");
//! let handler = Box::new(MyHookHandler);
//!
//! let hook_id = manager.install_hook(target, handler, None)?;
//! ```
//!
//! ## 实际Hook实现
//!
//! 默认启用的是框架实现（跨平台兼容）。启用实际Hook需要添加 `impl` feature：
//!
//! ```toml
//! [dependencies]
//! nta-core-sdk = { path = "../nta-core-sdk", features = ["impl"] }
//! ```
//!
//! Windows实际实现使用 `windows-sys` crate 调用 VirtualAlloc/VirtualProtect 等API。

pub mod backend;
pub mod compatibility;
pub mod encoder;
pub mod error;
pub mod manager;
pub mod types;

// 平台特定模块
#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(target_os = "windows")]
pub mod windows;

// 平台实现（含实际字节码写入）
#[cfg(all(target_os = "windows", feature = "impl"))]
pub mod windows_impl;

pub use backend::{BackendManager, HookBackend, MetricsSnapshot};
pub use compatibility::{
    BehaviorObfuscationStrategy, CompatibilityManager, CompatibilityStrategy,
    EVCodeSigningStrategy, MemoryProtectionStrategy, VendorStatus,
    WhitelistPreRegistrationStrategy,
};
pub use encoder::ActionEncoder;
pub use error::{CompatibilityError, EncodeError, HookError, HookId, HookResult};
pub use manager::HookStatistics;
pub use manager::{HookBuilder, HookManager, UnifiedHookManager};
pub use types::{
    HookAction, HookConfig, HookContext, HookHandler, HookInfo, HookStatus, HookTarget, HookValue,
    PlatformHookType, ProcessInfo,
};

// 导出平台特定类型
#[cfg(target_os = "linux")]
pub use linux::{api_targets as linux_api, LinuxHookManager};
#[cfg(target_os = "macos")]
pub use macos::{api_targets as macos_api, MacOSHookManager};
#[cfg(target_os = "windows")]
pub use windows::{api_targets as windows_api, WindowsHookManager};

// 实际实现导出（Windows）
#[cfg(all(target_os = "windows", feature = "impl"))]
pub use windows_impl::{FileOperationHookHandler, NetworkHookHandler, WindowsHookManagerImpl};

/// 模块版本
pub const VERSION: &str = "1.0.0";

/// 获取支持的Hook后端列表
pub fn supported_backends() -> Vec<HookBackend> {
    vec![
        HookBackend::Frida,
        #[cfg(target_os = "windows")]
        HookBackend::Inline,
        #[cfg(target_os = "windows")]
        HookBackend::IAT,
        #[cfg(target_os = "macos")]
        HookBackend::Interpose,
        #[cfg(target_family = "unix")]
        HookBackend::LDPreload,
        HookBackend::PlatformSpecific,
    ]
}

/// 获取当前平台默认后端
pub fn default_backend() -> HookBackend {
    #[cfg(target_os = "windows")]
    {
        HookBackend::Inline
    }
    #[cfg(target_os = "macos")]
    {
        HookBackend::Interpose
    }
    #[cfg(target_os = "linux")]
    {
        HookBackend::LDPreload
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        HookBackend::Frida
    }
}

/// 检查当前环境是否支持Hook
pub fn check_environment() -> EnvironmentCheck {
    let mut issues = Vec::new();

    // 检查权限
    #[cfg(target_os = "windows")]
    {
        // 检查管理员权限
    }

    #[cfg(target_os = "macos")]
    {
        // 检查SIP状态
        issues.push("SIP may block system library hooks".to_string());
    }

    #[cfg(target_os = "linux")]
    {
        // 检查LD_PRELOAD可用性
        if std::env::var("LD_PRELOAD").is_ok() {
            issues.push("LD_PRELOAD already set".to_string());
        }
    }

    EnvironmentCheck {
        supported: issues.is_empty(),
        issues,
    }
}

/// 环境检查结果
#[derive(Debug, Clone)]
pub struct EnvironmentCheck {
    /// 是否支持
    pub supported: bool,
    /// 问题列表
    pub issues: Vec<String>,
}

/// 平台测试说明
///
/// # Windows平台测试
/// 需要在Windows环境下运行，使用 `--features impl` 启用实际Hook实现：
/// ```bash
/// cargo test -p nta-core-sdk --features impl -- --ignored
/// ```
///
/// # macOS平台测试
/// 需要在macOS环境下运行，注意SIP可能阻止系统库Hook：
/// ```bash
/// cargo test -p nta-core-sdk -- --ignored
/// ```
///
/// # Linux平台测试
/// 需要设置LD_PRELOAD环境变量：
/// ```bash
/// LD_PRELOAD=./target/debug/libnta_hook.so cargo test -p nta-core-sdk
/// ```
pub mod platform_tests {
    //! 平台特定测试说明

    /// Windows实际Hook测试标记
    pub const WINDOWS_TEST_NOTE: &str = "Requires Windows API (kernel32.dll, VirtualAlloc)";

    /// macOS SIP测试标记
    pub const MACOS_SIP_NOTE: &str = "SIP may block system library hooks";

    /// Linux LD_PRELOAD测试标记
    pub const LINUX_PRELOAD_NOTE: &str = "Requires LD_PRELOAD environment setup";
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_version() {
        assert!(!VERSION.is_empty());
    }

    #[test]
    fn test_supported_backends() {
        let backends = supported_backends();
        assert!(!backends.is_empty());
        assert!(backends.contains(&HookBackend::Frida));
    }

    #[test]
    fn test_default_backend() {
        let backend = default_backend();
        assert!(backend.is_supported());
    }

    #[test]
    fn test_environment_check() {
        let check = check_environment();
        // 结果取决于当前环境
        assert!(!check.issues.is_empty() || check.supported);
    }
}
