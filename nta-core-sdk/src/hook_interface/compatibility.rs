// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Apache-2.0

//! 杀软兼容性管理器
//!
//! 实现与主流杀毒软件的兼容性策略，包括EV代码签名、行为混淆和白名单预注册。

use std::collections::HashMap;

use super::error::CompatibilityError;

/// 兼容性结果类型
pub type CompatibilityResult<T> = Result<T, CompatibilityError>;

/// 杀软兼容性管理器
pub struct CompatibilityManager {
    strategies: Vec<Box<dyn CompatibilityStrategy>>,
    vendor_status: HashMap<String, VendorStatus>,
}

/// 杀软厂商状态
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VendorStatus {
    /// 未检测
    NotDetected,
    /// 已检测但兼容
    Compatible,
    /// 检测到拦截
    Blocking,
    /// 已注册白名单
    Whitelisted,
}

impl CompatibilityManager {
    /// 创建新的兼容性管理器
    pub fn new() -> Self {
        Self {
            strategies: Vec::new(),
            vendor_status: HashMap::new(),
        }
    }

    /// 添加兼容性策略
    pub fn add_strategy(&mut self, strategy: Box<dyn CompatibilityStrategy>) {
        self.strategies.push(strategy);
    }

    /// 应用所有兼容性策略
    pub fn apply(&mut self) -> CompatibilityResult<()> {
        for strategy in &self.strategies {
            strategy.apply()?;
        }
        Ok(())
    }

    /// 检测当前环境的杀软
    pub fn detect_av(&mut self) -> HashMap<String, VendorStatus> {
        // Windows平台检测
        #[cfg(target_os = "windows")]
        self.detect_windows_av();

        // macOS平台检测
        #[cfg(target_os = "macos")]
        self.detect_macos_av();

        // Linux平台检测
        #[cfg(target_os = "linux")]
        self.detect_linux_av();

        self.vendor_status.clone()
    }

    /// 检测Windows杀软
    #[cfg(target_os = "windows")]
    fn detect_windows_av(&mut self) {
        // 检测常见杀软进程
        let av_processes = [
            ("MsMpEng.exe", "Windows Defender"),
            ("avp.exe", "Kaspersky"),
            ("bdagent.exe", "Bitdefender"),
            ("mcshield.exe", "McAfee"),
            ("ccsvchst.exe", "Norton/Symantec"),
            ("avastsvc.exe", "Avast"),
            ("avgsvc.exe", "AVG"),
            ("ekrn.exe", "ESET"),
            ("sophosav.exe", "Sophos"),
            ("cb.exe", "Carbon Black"),
            ("sentinelagent.exe", "SentinelOne"),
            ("cylanceui.exe", "Cylance"),
            ("cyoptics.exe", "Cylance"),
            ("xagt.exe", "FireEye"),
            ("fnui.exe", "Fortinet"),
            ("psanhost.exe", "Panda"),
            ("tmbmsrv.exe", "Trend Micro"),
            ("wrsa.exe", "Webroot"),
            ("mbamservice.exe", "Malwarebytes"),
        ];

        for (process, vendor) in &av_processes {
            let status = if self.is_process_running(process) {
                VendorStatus::Compatible
            } else {
                VendorStatus::NotDetected
            };
            self.vendor_status.insert(vendor.to_string(), status);
        }
    }

    /// 检测macOS杀软
    #[cfg(target_os = "macos")]
    fn detect_macos_av(&mut self) {
        let av_processes = [
            ("XProtectService", "Apple XProtect"),
            ("MRT", "Apple Malware Removal Tool"),
            ("kav", "Kaspersky"),
            ("McAfee", "McAfee"),
            ("NortonSecurity", "Norton"),
            ("Avast", "Avast"),
            ("com.avast.proxy", "Avast"),
            ("SophosScanD", "Sophos"),
            ("CbDefense", "Carbon Black"),
            ("SentinelAgent", "SentinelOne"),
        ];

        for (process, vendor) in &av_processes {
            let status = if self.is_process_running(process) {
                VendorStatus::Compatible
            } else {
                VendorStatus::NotDetected
            };
            self.vendor_status.insert(vendor.to_string(), status);
        }
    }

    /// 检测Linux杀软
    #[cfg(target_os = "linux")]
    fn detect_linux_av(&mut self) {
        let av_processes = [
            ("clamd", "ClamAV"),
            ("freshclam", "ClamAV"),
            ("kavd", "Kaspersky"),
            ("aveserver", "Avast"),
            ("sophosd", "Sophos"),
            ("esets_daemon", "ESET"),
            ("falcon-sensor", "CrowdStrike"),
            ("ds_agent", "Trend Micro"),
        ];

        for (process, vendor) in &av_processes {
            let status = if self.is_process_running(process) {
                VendorStatus::Compatible
            } else {
                VendorStatus::NotDetected
            };
            self.vendor_status.insert(vendor.to_string(), status);
        }
    }

    /// 检查进程是否运行
    fn is_process_running(&self, _process: &str) -> bool {
        // 简化实现：实际应调用平台API
        false
    }

    /// 获取指定厂商状态
    pub fn get_vendor_status(&self, vendor: &str) -> VendorStatus {
        self.vendor_status
            .get(vendor)
            .copied()
            .unwrap_or(VendorStatus::NotDetected)
    }

    /// 是否检测到任何杀软
    pub fn has_detected_av(&self) -> bool {
        self.vendor_status
            .values()
            .any(|&s| s != VendorStatus::NotDetected)
    }
}

impl Default for CompatibilityManager {
    fn default() -> Self {
        Self::new()
    }
}

/// 兼容性策略trait
pub trait CompatibilityStrategy: Send + Sync {
    /// 应用策略
    fn apply(&self) -> CompatibilityResult<()>;
    /// 策略名称
    fn name(&self) -> &'static str;
}

/// EV代码签名策略
pub struct EVCodeSigningStrategy;

impl EVCodeSigningStrategy {
    /// 创建策略
    pub fn new() -> Self {
        Self
    }

    /// 验证代码签名
    fn verify_signature(&self) -> CompatibilityResult<bool> {
        // 简化实现：实际应调用平台API验证签名
        Ok(true)
    }
}

impl Default for EVCodeSigningStrategy {
    fn default() -> Self {
        Self::new()
    }
}

impl CompatibilityStrategy for EVCodeSigningStrategy {
    fn apply(&self) -> CompatibilityResult<()> {
        if !self.verify_signature()? {
            return Err(CompatibilityError::SignatureVerificationFailed {
                path: std::env::current_exe()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .to_string(),
            });
        }
        Ok(())
    }

    fn name(&self) -> &'static str {
        "EV Code Signing"
    }
}

/// 行为混淆策略
pub struct BehaviorObfuscationStrategy {
    /// 字符串加密
    pub encrypt_strings: bool,
    /// 控制流扁平化
    pub flatten_control_flow: bool,
    /// 导入表压缩
    pub compress_imports: bool,
    /// 延迟Hook激活
    pub delayed_activation: bool,
    /// 延迟时间（毫秒）
    pub delay_ms: u64,
}

impl BehaviorObfuscationStrategy {
    /// 创建策略
    pub fn new() -> Self {
        Self {
            encrypt_strings: true,
            flatten_control_flow: true,
            compress_imports: true,
            delayed_activation: true,
            delay_ms: 5000,
        }
    }

    /// 加密字符串
    fn encrypt_strings(&self) -> CompatibilityResult<()> {
        if self.encrypt_strings {
            // 简化实现：实际应加密所有敏感字符串
        }
        Ok(())
    }

    /// 扁平化控制流
    fn flatten_control_flow(&self) -> CompatibilityResult<()> {
        if self.flatten_control_flow {
            // 简化实现：实际应在编译时应用控制流扁平化
        }
        Ok(())
    }

    /// 压缩导入表
    fn compress_imports(&self) -> CompatibilityResult<()> {
        if self.compress_imports {
            // 简化实现：实际应压缩导入表
        }
        Ok(())
    }

    /// 延迟激活
    fn apply_delayed_activation(&self) -> CompatibilityResult<()> {
        if self.delayed_activation {
            std::thread::sleep(std::time::Duration::from_millis(self.delay_ms));
        }
        Ok(())
    }
}

impl Default for BehaviorObfuscationStrategy {
    fn default() -> Self {
        Self::new()
    }
}

impl CompatibilityStrategy for BehaviorObfuscationStrategy {
    fn apply(&self) -> CompatibilityResult<()> {
        self.encrypt_strings()?;
        self.flatten_control_flow()?;
        self.compress_imports()?;
        self.apply_delayed_activation()?;
        Ok(())
    }

    fn name(&self) -> &'static str {
        "Behavior Obfuscation"
    }
}

/// 白名单预注册策略
pub struct WhitelistPreRegistrationStrategy;

impl WhitelistPreRegistrationStrategy {
    /// 创建策略
    pub fn new() -> Self {
        Self
    }

    /// 注册Windows Defender ATP
    fn register_wdatp(&self) -> CompatibilityResult<()> {
        // 简化实现：实际应调用WDATP API
        Ok(())
    }

    /// 注册Kaspersky
    fn register_kaspersky(&self) -> CompatibilityResult<()> {
        // 简化实现：实际应调用Kaspersky API
        Ok(())
    }

    /// 注册Bitdefender
    fn register_bitdefender(&self) -> CompatibilityResult<()> {
        // 简化实现：实际应调用Bitdefender API
        Ok(())
    }

    /// 注册其他厂商
    fn register_other_vendors(&self) -> CompatibilityResult<()> {
        // 简化实现
        Ok(())
    }
}

impl Default for WhitelistPreRegistrationStrategy {
    fn default() -> Self {
        Self::new()
    }
}

impl CompatibilityStrategy for WhitelistPreRegistrationStrategy {
    fn apply(&self) -> CompatibilityResult<()> {
        self.register_wdatp()?;
        self.register_kaspersky()?;
        self.register_bitdefender()?;
        self.register_other_vendors()?;
        Ok(())
    }

    fn name(&self) -> &'static str {
        "Whitelist Pre-registration"
    }
}

/// 内存保护策略
pub struct MemoryProtectionStrategy {
    /// 使用RWX内存
    pub use_rwx_memory: bool,
    /// 使用内存池
    pub use_memory_pool: bool,
    /// 内存池大小
    pub pool_size: usize,
}

impl MemoryProtectionStrategy {
    /// 创建策略
    pub fn new() -> Self {
        Self {
            use_rwx_memory: false,
            use_memory_pool: true,
            pool_size: 1024 * 1024, // 1MB
        }
    }
}

impl Default for MemoryProtectionStrategy {
    fn default() -> Self {
        Self::new()
    }
}

impl CompatibilityStrategy for MemoryProtectionStrategy {
    fn apply(&self) -> CompatibilityResult<()> {
        if self.use_memory_pool {
            // 预分配内存池，避免频繁VirtualAlloc/mmap
        }

        if self.use_rwx_memory {
            // 注意：RWX内存可能被杀软标记为可疑
            // 仅在必要时使用
        }

        Ok(())
    }

    fn name(&self) -> &'static str {
        "Memory Protection"
    }
}

/// API调用混淆策略
pub struct ApiCallObfuscationStrategy;

impl ApiCallObfuscationStrategy {
    /// 创建策略
    pub fn new() -> Self {
        Self
    }

    /// 动态API解析
    fn dynamic_api_resolution(&self) -> CompatibilityResult<()> {
        // 使用GetProcAddress/dlsym动态解析API，避免静态导入
        Ok(())
    }

    /// 间接调用
    fn indirect_calls(&self) -> CompatibilityResult<()> {
        // 使用间接调用（寄存器/内存），避免直接调用
        Ok(())
    }

    /// API哈希
    fn api_hashing(&self) -> CompatibilityResult<()> {
        // 使用API名称哈希，避免明文字符串
        Ok(())
    }
}

impl Default for ApiCallObfuscationStrategy {
    fn default() -> Self {
        Self::new()
    }
}

impl CompatibilityStrategy for ApiCallObfuscationStrategy {
    fn apply(&self) -> CompatibilityResult<()> {
        self.dynamic_api_resolution()?;
        self.indirect_calls()?;
        self.api_hashing()?;
        Ok(())
    }

    fn name(&self) -> &'static str {
        "API Call Obfuscation"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compatibility_manager_creation() {
        let mut manager = CompatibilityManager::new();
        manager.add_strategy(Box::new(EVCodeSigningStrategy::new()));
        assert_eq!(manager.strategies.len(), 1);
    }

    #[test]
    fn test_vendor_status() {
        let manager = CompatibilityManager::new();
        assert_eq!(
            manager.get_vendor_status("Windows Defender"),
            VendorStatus::NotDetected
        );
    }

    #[test]
    fn test_ev_code_signing_strategy() {
        let strategy = EVCodeSigningStrategy::new();
        assert_eq!(strategy.name(), "EV Code Signing");
        assert!(strategy.apply().is_ok());
    }

    #[test]
    fn test_behavior_obfuscation_strategy() {
        let strategy = BehaviorObfuscationStrategy::new();
        assert_eq!(strategy.name(), "Behavior Obfuscation");
        assert_eq!(strategy.delay_ms, 5000);
    }

    #[test]
    fn test_whitelist_strategy() {
        let strategy = WhitelistPreRegistrationStrategy::new();
        assert_eq!(strategy.name(), "Whitelist Pre-registration");
    }
}
