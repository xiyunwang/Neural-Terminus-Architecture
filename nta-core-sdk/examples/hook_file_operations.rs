// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Apache-2.0

//! 文件操作Hook示例
//!
//! 演示如何使用Hook接口拦截文件操作并进行验证。
//!
//! 运行方式：
//! ```bash
//! cargo run --example hook_file_operations --features impl
//! ```

use nta_core_sdk::hook_interface::{
    FileOperationHookHandler, HookManager, HookTarget, WindowsHookManagerImpl,
};

fn main() {
    println!("NTA File Operation Hook Example");
    println!("================================\n");

    // 创建Hook处理器
    let handler = FileOperationHookHandler::new();
    println!("Created FileOperationHookHandler");

    // 创建Windows Hook管理器（实际实现）
    let mut manager = unsafe { WindowsHookManagerImpl::new() };
    println!("Created WindowsHookManagerImpl");

    // 尝试Hook CreateFileW
    let target = HookTarget::function("kernel32.dll", "CreateFileW");
    println!("Target: {}", target);

    match unsafe { manager.install_hook(&target, Box::new(handler)) } {
        Ok(hook_id) => {
            println!("✅ Hook installed successfully: HookId({})", hook_id.0);

            // 在实际应用中，这里会运行被监控的程序
            // 本示例仅演示Hook安装流程

            // 清理：卸载Hook
            if let Err(e) = unsafe { manager.uninstall_hook(hook_id) } {
                eprintln!("❌ Failed to uninstall hook: {}", e);
            } else {
                println!("✅ Hook uninstalled successfully");
            }
        }
        Err(e) => {
            eprintln!("❌ Failed to install hook: {}", e);
            eprintln!("Note: This example requires --features impl and Windows environment");
        }
    }

    println!("\nExample completed.");
}
