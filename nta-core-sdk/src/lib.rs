// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Apache-2.0

//! NTA Core SDK - 神经终端架构核心SDK
//!
//! 本crate提供NTA系统的核心类型定义和SDK客户端接口，
//! 遵循Apache 2.0许可证开源。
//!
//! ## 模块结构
//!
//! - [`shared_types`][]: 跨组件共享的基础数据结构
//! - [`hook_interface`][]: 多平台API拦截Hook接口（Step 8）

pub mod shared_types;

// Hook接口模块（Step 8）
pub mod hook_interface;

// 版本信息
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
