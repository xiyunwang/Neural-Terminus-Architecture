# Step 8: Hook接口 (Hook Interface)

## 1. 步骤概览

| 属性 | 值 |
|:---|:---|
| **步骤ID** | STEP-008 |
| **步骤名称** | Hook接口 |
| **目标** | 实现多平台API拦截Hook接口 |
| **PDF章节** | 第1.2节 "Frida Hook详细实现方案" |
| **交付位置** | `nta-core-sdk/src/hook_interface/` |
| **前置依赖** | Step 6 (IPC协议) |
| **预计工时** | 6小时 |

## 2. 任务分解

| 任务ID | 前置依赖 | 输入上下文 | 输出交付物 | 技术约束 | 验证标准 | 预计工时 |
|:---|:---|:---|:---|:---|:---|:---|
| HOOK-001 | - | PDF p1.2.1 | `windows.rs` Windows实现 | Inline/IAT Hook | 兼容性测试 | 1.5h |
| HOOK-002 | - | PDF p1.2.2 | `macos.rs` macOS实现 | `__interpose` | SIP兼容 | 1.5h |
| HOOK-003 | - | PDF p1.2.1 | `linux.rs` Linux备选 | LD_PRELOAD | dlsym | 1h |
| HOOK-004 | HOOK-001~003 | PDF p1.2.3 | `compatibility.rs` 兼容性 | 杀软兼容 | 误报率<1% | 1h |
| HOOK-005 | 全部 | PDF p1.2 | `manager.rs` 统一管理 | 跨平台抽象 | 运行时切换 | 1h |

## 3. 跨平台抽象层

```rust
/// Hook管理器trait - 跨平台统一接口
pub trait HookManager: Send + Sync {
    /// 安装Hook
    fn install_hook(&mut self, target: HookTarget, handler: Box<dyn HookHandler>) -> Result<HookId, HookError>;
    
    /// 卸载Hook
    fn uninstall_hook(&mut self, id: HookId) -> Result<(), HookError>;
    
    /// 启用所有Hook
    fn enable_all(&mut self) -> Result<(), HookError>;
    
    /// 禁用所有Hook
    fn disable_all(&mut self) -> Result<(), HookError>;
    
    /// 获取Hook状态
    fn get_status(&self, id: HookId) -> Option<HookStatus>;
}

/// Hook目标
#[derive(Debug, Clone)]
pub enum HookTarget {
    /// 函数名（通过导出表查找）
    Function { module: String, name: String },
    /// 内存地址（直接指定）
    Address(*const c_void),
    /// 符号地址（通过符号表）
    Symbol { library: String, symbol: String },
}

/// Hook处理器
pub trait HookHandler: Send + Sync {
    /// Hook函数
    fn on_enter(&self, context: &mut HookContext) -> HookAction;
    
    /// 原始函数返回后
    fn on_exit(&self, context: &mut HookContext, result: &HookResult);
}

/// Hook上下文
pub struct HookContext {
    /// 原始函数参数
    pub args: Vec<HookValue>,
    /// 调用进程信息
    pub process: ProcessInfo,
    /// 调用线程ID
    pub thread_id: u64,
    /// 调用时间戳
    pub timestamp: Instant,
    /// 用户数据
    pub user_data: Option<Box<dyn Any>>,
}

/// Hook动作
#[derive(Debug, Clone, Copy)]
pub enum HookAction {
    /// 允许继续执行
    Allow,
    /// 阻断调用
    Block { reason: &'static str },
    /// 修改参数后执行
    ModifyArgs,
    /// 替换返回值（不执行原函数）
    ReplaceResult { value: HookValue },
}

/// Hook值类型
#[derive(Debug, Clone)]
pub enum HookValue {
    Void,
    Integer(i64),
    Unsigned(u64),
    Pointer(*mut c_void),
    String(String),
    Bytes(Vec<u8>),
}

/// Hook状态
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookStatus {
    Installed,
    Enabled,
    Disabled,
    Error,
}

/// HookID
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HookId(u64);
```

## 4. Windows平台实现

```rust
#[cfg(target_os = "windows")]
pub mod windows {
    use super::*;
    use windows_sys::Win32::{
        Foundation::*,
        System::{
            Diagnostics::Debug::*,
            LibraryLoader::*,
            Memory::*,
            Threading::*,
        },
    };

    /// Windows Hook管理器 - Inline Hook实现
    pub struct WindowsHookManager {
        hooks: HashMap<HookId, WindowsHook>,
        next_id: AtomicU64,
    }

    struct WindowsHook {
        id: HookId,
        target: *const c_void,
        original_bytes: Vec<u8>,
        handler: Box<dyn HookHandler>,
        status: HookStatus,
        hook_type: WindowsHookType,
    }

    enum WindowsHookType {
        /// Inline Hook（5-14字节跳转）
        Inline,
        /// IAT Hook（导入地址表替换）
        IAT,
    }

    impl HookManager for WindowsHookManager {
        fn install_hook(
            &mut self,
            target: HookTarget,
            handler: Box<dyn HookHandler>,
        ) -> Result<HookId, HookError> {
            let target_addr = self.resolve_target(&target)?;
            let id = HookId(self.next_id.fetch_add(1, Ordering::SeqCst));
            
            // 检测最佳Hook方式
            let hook_type = if self.can_use_iat(&target) {
                WindowsHookType::IAT
            } else {
                WindowsHookType::Inline
            };
            
            let hook = match hook_type {
                WindowsHookType::Inline => self.install_inline_hook(id, target_addr, handler)?,
                WindowsHookType::IAT => self.install_iat_hook(id, target_addr, handler)?,
            };
            
            self.hooks.insert(id, hook);
            Ok(id)
        }
        
        fn uninstall_hook(&mut self, id: HookId) -> Result<(), HookError> {
            let hook = self.hooks.remove(&id)
                .ok_or(HookError::HookNotFound)?;
            
            match hook.hook_type {
                WindowsHookType::Inline => self.uninstall_inline_hook(hook),
                WindowsHookType::IAT => self.uninstall_iat_hook(hook),
            }
        }
        
        fn enable_all(&mut self) -> Result<(), HookError> {
            for hook in self.hooks.values_mut() {
                if hook.status == HookStatus::Disabled {
                    self.enable_hook(hook)?;
                }
            }
            Ok(())
        }
        
        fn disable_all(&mut self) -> Result<(), HookError> {
            for hook in self.hooks.values_mut() {
                if hook.status == HookStatus::Enabled {
                    self.disable_hook(hook)?;
                }
            }
            Ok(())
        }
        
        fn get_status(&self, id: HookId) -> Option<HookStatus> {
            self.hooks.get(&id).map(|h| h.status)
        }
    }

    impl WindowsHookManager {
        /// Inline Hook安装（5字节jmp rel32 / 14字节mov+jmp）
        unsafe fn install_inline_hook(
            &self,
            id: HookId,
            target: *const c_void,
            handler: Box<dyn HookHandler>,
        ) -> Result<WindowsHook, HookError> {
            // 1. 保存原始指令
            let original_bytes = self.read_original_bytes(target, 14)?;
            
            // 2. 创建跳板（trampoline）
            let trampoline = self.create_trampoline(target, &original_bytes)?;
            
            // 3. 构造跳转指令（x64: mov rax, addr; jmp rax）
            let hook_bytes = if cfg!(target_arch = "x86_64") {
                // mov rax, 0x... (10字节)
                // jmp rax (2字节)
                // nop (2字节) - 对齐
                let mut bytes = vec![0x48, 0xB8]; // mov rax, imm64
                bytes.extend_from_slice(&(trampoline as u64).to_le_bytes());
                bytes.extend_from_slice(&[0xFF, 0xE0]); // jmp rax
                bytes.extend_from_slice(&[0x90, 0x90]); // nop nop
                bytes
            } else {
                // x86: 5字节 jmp rel32
                let offset = (trampoline as isize - target as isize - 5) as i32;
                let mut bytes = vec![0xE9]; // jmp rel32
                bytes.extend_from_slice(&offset.to_le_bytes());
                bytes
            };
            
            // 4. 修改内存保护并写入Hook
            self.write_hook_bytes(target, &hook_bytes)?;
            
            Ok(WindowsHook {
                id,
                target,
                original_bytes,
                handler,
                status: HookStatus::Enabled,
                hook_type: WindowsHookType::Inline,
            })
        }
        
        /// IAT Hook安装（导入地址表替换）
        unsafe fn install_iat_hook(
            &self,
            id: HookId,
            target: *const c_void,
            handler: Box<dyn HookHandler>,
        ) -> Result<WindowsHook, HookError> {
            // 1. 找到目标模块的IAT表
            let module = GetModuleHandleA(std::ptr::null());
            let iat_entry = self.find_iat_entry(module, target)?;
            
            // 2. 保存原始地址
            let original_addr = *iat_entry;
            
            // 3. 修改IAT条目（指向我们的处理函数）
            self.write_iat_entry(iat_entry, handler as *const _)?;
            
            Ok(WindowsHook {
                id,
                target,
                original_bytes: original_addr.to_le_bytes().to_vec(),
                handler,
                status: HookStatus::Enabled,
                hook_type: WindowsHookType::IAT,
            })
        }
        
        /// 创建跳板函数
        unsafe fn create_trampoline(
            &self,
            target: *const c_void,
            original_bytes: &[u8],
        ) -> Result<*const c_void, HookError> {
            // 分配可执行内存
            let trampoline = VirtualAlloc(
                std::ptr::null_mut(),
                32,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_EXECUTE_READWRITE,
            );
            
            if trampoline.is_null() {
                return Err(HookError::MemoryAllocationFailed);
            }
            
            // 复制原始指令
            std::ptr::copy_nonoverlapping(
                original_bytes.as_ptr(),
                trampoline as *mut u8,
                original_bytes.len(),
            );
            
            // 添加跳回原函数后续指令的jmp
            let return_addr = (target as usize + original_bytes.len()) as *const c_void;
            let jmp_back = self.create_jmp_instruction(trampoline.add(original_bytes.len()), return_addr);
            std::ptr::copy_nonoverlapping(
                jmp_back.as_ptr(),
                trampoline.add(original_bytes.len()) as *mut u8,
                jmp_back.len(),
            );
            
            // 修改内存保护为RX
            let mut old_protect = 0;
            VirtualProtect(
                trampoline,
                32,
                PAGE_EXECUTE_READ,
                &mut old_protect,
            );
            
            Ok(trampoline)
        }
    }

    /// 关键API拦截清单（PDF 1.2.1节）
    pub mod api_targets {
        // 文件操作
        pub const CREATE_FILE_W: &str = "CreateFileW";
        pub const DELETE_FILE_W: &str = "DeleteFileW";
        pub const MOVE_FILE_W: &str = "MoveFileW";
        
        // 进程管理
        pub const CREATE_PROCESS_W: &str = "CreateProcessW";
        pub const CREATE_PROCESS_AS_USER_W: &str = "CreateProcessAsUserW";
        
        // 注册表操作
        pub const REG_CREATE_KEY_EX_W: &str = "RegCreateKeyExW";
        pub const REG_SET_VALUE_EX_W: &str = "RegSetValueExW";
        
        // 网络通信
        pub const WIN_HTTP_CONNECT: &str = "WinHttpConnect";
        
        // 内存操作
        pub const VIRTUAL_ALLOC_EX: &str = "VirtualAllocEx";
        pub const WRITE_PROCESS_MEMORY: &str = "WriteProcessMemory";
        
        // 权限提升
        pub const ADJUST_TOKEN_PRIVILEGES: &str = "AdjustTokenPrivileges";
        pub const OPEN_PROCESS_TOKEN: &str = "OpenProcessToken";
    }
}
```

## 5. macOS平台实现

```rust
#[cfg(target_os = "macos")]
pub mod macos {
    use super::*;

    /// macOS Hook管理器 - __interpose实现
    /// 
    /// SIP兼容：仅对非系统进程有效
    pub struct MacOSHookManager {
        interpose_handlers: Vec<InterposeEntry>,
    }

    /// Interpose条目
    #[repr(C)]
    struct InterposeEntry {
        replacement: *const c_void,
        original: *const c_void,
    }

    impl HookManager for MacOSHookManager {
        fn install_hook(
            &mut self,
            target: HookTarget,
            handler: Box<dyn HookHandler>,
        ) -> Result<HookId, HookError> {
            let target_addr = self.resolve_target(&target)?;
            
            // macOS使用__interpose机制
            // 在__DATA,__interpose段注册替换函数
            let entry = InterposeEntry {
                replacement: Self::wrap_handler(handler),
                original: target_addr,
            };
            
            self.interpose_handlers.push(entry);
            
            // 标记为已安装（实际生效需要重新加载或动态链接）
            Ok(HookId(self.interpose_handlers.len() as u64))
        }
        
        // ... 其他方法实现
    }

    /// 关键API拦截清单（PDF 1.2.2节）
    pub mod api_targets {
        // 文件操作
        pub const OPEN: &str = "open";
        pub const UNLINK: &str = "unlink";
        pub const RENAME: &str = "rename";
        pub const FTRUNCATE: &str = "ftruncate";
        
        // 进程管理
        pub const POSIX_SPAWN: &str = "posix_spawn";
        pub const FORK: &str = "fork";
        pub const EXECVE: &str = "execve";
        
        // 网络通信
        pub const CONNECT: &str = "connect";
        pub const SENDTO: &str = "sendto";
        pub const SOCKET: &str = "socket";
        
        // 权限操作
        pub const SETUID: &str = "setuid";
        pub const SETGID: &str = "setgid";
        pub const CHMOD: &str = "chmod";
    }
}

/// SIP绕过方案（仅用于测试）
#[cfg(target_os = "macos")]
pub mod sip_bypass {
    /// Endpoint Security Framework (ESF)
    /// 
    /// 需申请com.apple.developer.endpoint-security.client entitlement
    pub struct ESFMonitor;
    
    /// DriverKit
    /// 
    /// 需苹果审核
    pub struct DriverKitMonitor;
}
```

## 6. Linux平台实现（备选）

```rust
#[cfg(target_os = "linux")]
pub mod linux {
    use super::*;
    use libc::{dlsym, RTLD_NEXT};

    /// Linux Hook管理器 - LD_PRELOAD实现
    pub struct LinuxHookManager;

    impl LinuxHookManager {
        /// 获取原始函数地址
        pub unsafe fn get_original<T>(name: &[u8]) -> Option<T> {
            let symbol = dlsym(RTLD_NEXT, name.as_ptr() as *const i8);
            if symbol.is_null() {
                None
            } else {
                Some(std::mem::transmute_copy(&symbol))
            }
        }
    }

    /// Hook宏 - 简化LD_PRELOAD Hook定义
    #[macro_export]
    macro_rules! hook_function {
        ($name:ident, $signature:ty, $body:block) => {
            #[no_mangle]
            pub unsafe extern "C" fn $name($($arg: $arg_type),*) -> $ret_type {
                static ORIGINAL: std::sync::OnceLock<$signature> = std::sync::OnceLock::new();
                let original = ORIGINAL.get_or_init(|| {
                    $crate::hook::linux::LinuxHookManager::get_original(
                        concat!(stringify!($name), "\0").as_bytes()
                    ).expect("Failed to get original function")
                });
                
                $body
            }
        };
    }

    /// 关键API拦截清单
    pub mod api_targets {
        pub const OPEN: &str = "open";
        pub const OPENAT: &str = "openat";
        pub const UNLINK: &str = "unlink";
        pub const UNLINKAT: &str = "unlinkat";
        pub const RENAME: &str = "rename";
        pub const SYSTEM: &str = "system";
        pub const EXECVE: &str = "execve";
        pub const CONNECT: &str = "connect";
    }
}
```

## 7. 动作编码器

```rust
/// 动作编码器 - 将系统API调用转换为NTAAction
pub struct ActionEncoder {
    client: ValidatorClient,
}

impl ActionEncoder {
    /// 编码文件操作
    pub fn encode_file_operation(
        &self,
        operation: &str,
        path: &str,
        params: HashMap<String, Value>,
    ) -> Result<NTAAction, EncodeError> {
        let component = ActionComponent {
            component_id: 1,
            component_type: match operation {
                "create" => ComponentType::FileWrite {
                    path: path.into(),
                    content_hash: [0; 32],
                    append: false,
                },
                "delete" => ComponentType::FileDelete {
                    path: path.into(),
                    recursive: params.get("recursive").and_then(|v| v.as_bool()).unwrap_or(false),
                    permanent: true,
                },
                "move" => ComponentType::FileMove {
                    source: path.into(),
                    destination: params.get("destination")
                        .and_then(|v| v.as_str())
                        .ok_or(EncodeError::MissingParameter("destination"))?
                        .into(),
                },
                _ => return Err(EncodeError::UnsupportedOperation(operation.to_string())),
            },
            parameters: params,
            metadata: ComponentMetadata::default(),
            risk_indicators: vec![],
        };
        
        Ok(NTAAction {
            version: 1,
            action_id: Uuid::new_v4(),
            timestamp: current_timestamp(),
            session_id: self.get_session_id(),
            components: vec![component],
            semantic_fingerprint: SemanticFingerprint::default(),
        })
    }
    
    /// 编码网络操作
    pub fn encode_network_operation(
        &self,
        url: &str,
        method: &str,
    ) -> Result<NTAAction, EncodeError> {
        // ... 类似实现
        todo!()
    }
    
    /// 发送动作到验证器
    pub async fn validate_action(&self, action: NTAAction) -> Result<ValidationResult, ClientError> {
        let request = NTARequest {
            session_id: action.session_id,
            context: self.get_context(),
            intent: IntentDescription::from(&action),
            semantic_embedding: vec![], // 由Hook代理填充或跳过
            confidence_score: 1.0, // Hook代理置信度固定为1.0
        };
        
        self.client.validate(request).await
    }
}
```

## 8. 杀软兼容性

```rust
/// 杀软兼容性管理器
pub struct CompatibilityManager {
    strategies: Vec<Box<dyn CompatibilityStrategy>>,
}

impl CompatibilityManager {
    /// 应用兼容性策略
    pub fn apply(&self) -> Result<(), CompatibilityError> {
        for strategy in &self.strategies {
            strategy.apply()?;
        }
        Ok(())
    }
}

/// 兼容性策略
pub trait CompatibilityStrategy: Send + Sync {
    fn apply(&self) -> Result<(), CompatibilityError>;
}

/// EV代码签名策略
pub struct EVCodeSigningStrategy;

impl CompatibilityStrategy for EVCodeSigningStrategy {
    fn apply(&self) -> Result<(), CompatibilityError> {
        // Windows: DigiCert/Sectigo EV证书
        // macOS: Apple Developer ID
        tracing::info!("应用EV代码签名策略");
        Ok(())
    }
}

/// 行为混淆策略
pub struct BehaviorObfuscationStrategy;

impl CompatibilityStrategy for BehaviorObfuscationStrategy {
    fn apply(&self) -> Result<(), CompatibilityError> {
        // 字符串加密
        // 控制流扁平化
        // 导入表压缩
        // 延迟Hook激活
        tracing::info!("应用行为混淆策略");
        Ok(())
    }
}

/// 白名单预注册策略
pub struct WhitelistPreRegistrationStrategy;

impl CompatibilityStrategy for WhitelistPreRegistrationStrategy {
    fn apply(&self) -> Result<(), CompatibilityError> {
        // Microsoft WDATP
        // Kaspersky
        // Bitdefender
        // ...
        tracing::info!("应用白名单预注册策略");
        Ok(())
    }
}
```

## 9. 切换机制

```rust
/// Hook后端类型
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookBackend {
    /// Frida（默认）
    Frida,
    /// LD_PRELOAD（Linux/macOS备选）
    LDPreload,
    /// 系统特定
    PlatformSpecific,
}

/// Hook后端管理器
pub struct BackendManager {
    current: HookBackend,
    metrics: Arc<HookMetrics>,
}

impl BackendManager {
    /// 检查是否需要切换后端
    pub fn check_switch_triggers(&self) -> Option<HookBackend> {
        let metrics = self.metrics.snapshot();
        
        // 崩溃频率 ≥3次/24h
        if metrics.crashes_24h >= 3 {
            return Some(HookBackend::LDPreload);
        }
        
        // 误报率 > 5%
        if metrics.false_positive_rate > 0.05 {
            return Some(HookBackend::PlatformSpecific);
        }
        
        // Hook延迟P99 > 10ms
        if metrics.hook_latency_p99 > Duration::from_millis(10) {
            return Some(HookBackend::LDPreload);
        }
        
        // 内存泄漏 > 50MB/h
        if metrics.memory_leak_rate > 50 * 1024 * 1024 {
            return Some(HookBackend::LDPreload);
        }
        
        None
    }
    
    /// 执行后端切换
    pub async fn switch_backend(&mut self, new_backend: HookBackend) -> Result<(), HookError> {
        tracing::warn!(from = ?self.current, to = ?new_backend, "切换Hook后端");
        
        // 1. 标记降级候选
        self.mark_degradation_candidate(new_backend);
        
        // 2. 新请求路由到新后端
        self.enable_new_backend(new_backend);
        
        // 3. 并行双路径运行24小时
        self.run_parallel_for(Duration::from_secs(86400)).await;
        
        // 4. 无差异则完全切换
        if self.compare_metrics().difference < 0.01 {
            self.disable_old_backend();
            self.current = new_backend;
            tracing::info!("Hook后端切换完成");
        } else {
            return Err(HookError::BackendSwitchFailed);
        }
        
        Ok(())
    }
}
```

## 10. 审查检查点

- [ ] Windows Inline Hook实现（5-14字节跳转）
- [ ] Windows IAT Hook备选
- [ ] macOS `__interpose`机制
- [ ] Linux LD_PRELOAD实现
- [ ] 跨平台统一抽象（HookManager trait）
- [ ] 动作编码器（API调用→NTAAction）
- [ ] 杀软兼容性策略（签名/混淆/白名单）
- [ ] 后端切换机制（自动检测+灰度切换）
- [ ] 关键API覆盖完整（文件/进程/网络/权限）
- [ ] 无 `unwrap()`/`expect()` 生产代码

## 11. 输出位置

```
nta-core-sdk/src/hook_interface/
├── lib.rs              # 模块导出（开源）
├── manager.rs          # Hook管理器统一接口 (HOOK-005)
├── types.rs            # 公共类型定义
├── encoder.rs          # 动作编码器
├── compatibility.rs    # 杀软兼容性 (HOOK-004)
├── backend.rs          # 后端切换机制
├── metrics.rs          # Hook指标收集
├── windows.rs          # Windows实现 (HOOK-001)
├── macos.rs            # macOS实现 (HOOK-002)
├── linux.rs            # Linux实现 (HOOK-003)
└── error.rs            # 错误类型
```

---

*步骤版本: v1.0*
*对应PDF: 执行方案.md 第1.2节*
