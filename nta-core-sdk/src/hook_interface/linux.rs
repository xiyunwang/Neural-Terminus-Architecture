// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Apache-2.0

//! Linux平台Hook实现
//!
//! 使用LD_PRELOAD机制实现函数Hook，这是Linux上最稳定可靠的Hook方式。

use std::ffi::{c_char, c_void, CStr};
use std::sync::OnceLock;

use super::error::{HookError, HookResult};

/// Linux Hook管理器 - LD_PRELOAD实现
pub struct LinuxHookManager;

impl LinuxHookManager {
    /// 创建新的Hook管理器
    pub fn new() -> Self {
        Self
    }

    /// 获取原始函数地址
    ///
    /// # Safety
    /// 必须确保name以null结尾，且RTLD_NEXT可用
    pub unsafe fn get_original<T>(name: &[u8]) -> Option<T> {
        let symbol = libc::dlsym(libc::RTLD_NEXT, name.as_ptr() as *const c_char);
        if symbol.is_null() {
            None
        } else {
            Some(std::mem::transmute_copy(&symbol))
        }
    }

    /// 获取原始函数（带缓存）
    pub fn get_original_cached<T: Copy>(name: &'static [u8]) -> HookResult<T> {
        static CACHE: OnceLock<HashMap<&'static [u8], *const c_void>> = OnceLock::new();

        let cache = CACHE.get_or_init(HashMap::new);

        if let Some(&addr) = cache.get(name) {
            return Ok(unsafe { std::mem::transmute_copy(&addr) });
        }

        // 未缓存，需要动态获取
        let addr = unsafe { libc::dlsym(libc::RTLD_NEXT, name.as_ptr() as *const c_char) };

        if addr.is_null() {
            return Err(HookError::TargetResolutionFailed {
                target: String::from_utf8_lossy(name).to_string(),
                reason: "dlsym returned null".to_string(),
            });
        }

        // 注意：实际缓存需要Mutex保护，这里简化处理
        Ok(unsafe { std::mem::transmute_copy(&addr) })
    }

    /// 检查LD_PRELOAD是否生效
    pub fn is_preload_active() -> bool {
        // 检查LD_PRELOAD环境变量
        std::env::var("LD_PRELOAD").is_ok()
    }

    /// 获取当前模块路径
    pub fn get_module_path() -> Option<String> {
        // 读取/proc/self/maps获取当前模块路径
        std::fs::read_to_string("/proc/self/maps")
            .ok()
            .and_then(|content| {
                content
                    .lines()
                    .next()
                    .map(|line| line.split_whitespace().last())
                    .flatten()
                    .map(|s| s.to_string())
            })
    }
}

impl Default for LinuxHookManager {
    fn default() -> Self {
        Self::new()
    }
}

use std::collections::HashMap;

/// Hook函数宏 - 简化LD_PRELOAD Hook定义
///
/// # 使用示例
/// ```rust,ignore
/// hook_function!(
///     open,
///     unsafe extern "C" fn(*const c_char, c_int) -> c_int,
///     {
///         let original = LinuxHookManager::get_original::<unsafe extern "C" fn(*const c_char, c_int) -> c_int>(
///             b"open\0"
///         ).unwrap();
///         
///         // 在调用前执行Hook逻辑
///         println!("open called");
///         
///         // 调用原始函数
///         original(pathname, flags)
///     }
/// );
/// ```
#[macro_export]
macro_rules! hook_function {
    // 基本形式：函数名、签名、参数列表、函数体
    ($name:ident, $signature:ty, $($arg:ident: $arg_type:ty),* => $body:block) => {
        #[no_mangle]
        pub unsafe extern "C" fn $name($($arg: $arg_type),*) -> <&'static $signature as std::ops::FnOnce<($($arg_type,)*)>>::Output {
            static ORIGINAL: std::sync::OnceLock<$signature> = std::sync::OnceLock::new();
            let original = ORIGINAL.get_or_init(|| {
                $crate::hook_interface::linux::LinuxHookManager::get_original(
                    concat!(stringify!($name), "\0").as_bytes()
                ).expect("Failed to get original function")
            });

            $body
        }
    };

    // 简化形式：函数名、签名、函数体
    ($name:ident, $signature:ty, $body:block) => {
        #[no_mangle]
        pub unsafe extern "C" fn $name() -> <&'static $signature as std::ops::FnOnce<()>>::Output {
            static ORIGINAL: std::sync::OnceLock<$signature> = std::sync::OnceLock::new();
            let original = ORIGINAL.get_or_init(|| {
                $crate::hook_interface::linux::LinuxHookManager::get_original(
                    concat!(stringify!($name), "\0").as_bytes()
                ).expect("Failed to get original function")
            });

            $body
        }
    };
}

/// Linux关键API拦截清单
pub mod api_targets {
    // 文件操作
    pub const OPEN: &str = "open";
    pub const OPENAT: &str = "openat";
    pub const CREAT: &str = "creat";
    pub const UNLINK: &str = "unlink";
    pub const UNLINKAT: &str = "unlinkat";
    pub const RENAME: &str = "rename";
    pub const RENAMEAT: &str = "renameat";
    pub const RENAMEAT2: &str = "renameat2";
    pub const TRUNCATE: &str = "truncate";
    pub const FTRUNCATE: &str = "ftruncate";
    pub const CHMOD: &str = "chmod";
    pub const FCHMOD: &str = "fchmod";
    pub const CHOWN: &str = "chown";
    pub const FCHOWN: &str = "fchown";

    // 进程管理
    pub const FORK: &str = "fork";
    pub const VFORK: &str = "vfork";
    pub const CLONE: &str = "clone";
    pub const EXECVE: &str = "execve";
    pub const EXECV: &str = "execv";
    pub const EXECVP: &str = "execvp";
    pub const EXECVPE: &str = "execvpe";
    pub const SYSTEM: &str = "system";
    pub const KILL: &str = "kill";
    pub const TKILL: &str = "tkill";
    pub const EXIT: &str = "exit";
    pub const EXIT_GROUP: &str = "exit_group";

    // 网络通信
    pub const SOCKET: &str = "socket";
    pub const SOCKETPAIR: &str = "socketpair";
    pub const CONNECT: &str = "connect";
    pub const BIND: &str = "bind";
    pub const LISTEN: &str = "listen";
    pub const ACCEPT: &str = "accept";
    pub const ACCEPT4: &str = "accept4";
    pub const SENDTO: &str = "sendto";
    pub const RECVFROM: &str = "recvfrom";
    pub const SENDMSG: &str = "sendmsg";
    pub const RECVMSG: &str = "recvmsg";
    pub const SETSOCKOPT: &str = "setsockopt";
    pub const GETSOCKOPT: &str = "getsockopt";

    // 内存操作
    pub const MMAP: &str = "mmap";
    pub const MUNMAP: &str = "munmap";
    pub const MPROTECT: &str = "mprotect";
    pub const BRK: &str = "brk";
    pub const SBRK: &str = "sbrk";

    // IPC
    pub const SHMGET: &str = "shmget";
    pub const SHMAT: &str = "shmat";
    pub const SHMDT: &str = "shmdt";
    pub const MSGGET: &str = "msgget";
    pub const MSGSND: &str = "msgsnd";
    pub const MSGRCV: &str = "msgrcv";
    pub const SEMGET: &str = "semget";
    pub const SEMOP: &str = "semop";
    pub const SEMTIMEDOP: &str = "semtimedop";

    // 权限
    pub const SETUID: &str = "setuid";
    pub const SETGID: &str = "setgid";
    pub const SETEUID: &str = "seteuid";
    pub const SETEGID: &str = "setegid";
    pub const SETREUID: &str = "setreuid";
    pub const SETREGID: &str = "setregid";
    pub const SETRESUID: &str = "setresuid";
    pub const SETRESGID: &str = "setresgid";
    pub const SETFSUID: &str = "setfsuid";
    pub const SETFSGID: &str = "setfsgid";
    pub const SETGROUPS: &str = "setgroups";
    pub const CHROOT: &str = "chroot";
    pub const PIVOT_ROOT: &str = "pivot_root";
    pub const CAPSET: &str = "capset";
    pub const PRCTL: &str = "prctl";
}

/// ptrace辅助（用于进程跟踪）
pub mod ptrace {
    use super::*;

    /// 附加到目标进程
    pub fn attach(_pid: libc::pid_t) -> HookResult<()> {
        // 实际实现需要调用ptrace(PTRACE_ATTACH)
        Err(HookError::PlatformNotSupported {
            platform: "ptrace attach".to_string(),
        })
    }

    /// 设置系统调用拦截
    pub fn set_syscall_intercept(_pid: libc::pid_t) -> HookResult<()> {
        // 使用PTRACE_SYSEMU或PTRACE_O_TRACESYSGOOD
        Err(HookError::PlatformNotSupported {
            platform: "ptrace syscall intercept".to_string(),
        })
    }
}

/// seccomp辅助（系统调用过滤）
pub mod seccomp {
    /// seccomp动作
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum SeccompAction {
        /// 允许
        Allow,
        /// 拒绝
        Errno(i32),
        /// 跟踪
        Trace(u16),
        /// 杀死进程
        Kill,
    }

    /// seccomp规则
    pub struct SeccompRule {
        /// 系统调用号
        pub syscall_nr: i32,
        /// 动作
        pub action: SeccompAction,
    }

    /// 加载seccomp过滤器
    pub fn load_filter(_rules: &[SeccompRule]) -> HookResult<()> {
        // 实际实现需要使用libseccomp或seccomp syscall
        Err(HookError::PlatformNotSupported {
            platform: "seccomp filter".to_string(),
        })
    }
}

/// eBPF辅助（内核级Hook）
#[cfg(feature = "ebpf")]
pub mod ebpf {
    /// eBPF程序类型
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum BPFProgramType {
        /// 系统调用跟踪
        Kprobe,
        /// 用户空间探针
        Uprobe,
        /// 跟踪点
        Tracepoint,
    }

    /// 加载eBPF程序
    pub fn load_program(_path: &str, _typ: BPFProgramType) -> HookResult<u32> {
        // 实际实现需要使用libbpf
        Err(HookError::PlatformNotSupported { platform: "eBPF".to_string() })
    }
}

/// 系统调用跟踪
pub mod syscall {
    use super::*;

    /// 系统调用号（x86_64 Linux）
    #[allow(dead_code)]
    pub mod nr {
        pub const READ: i64 = 0;
        pub const WRITE: i64 = 1;
        pub const OPEN: i64 = 2;
        pub const CLOSE: i64 = 3;
        pub const STAT: i64 = 4;
        pub const FSTAT: i64 = 5;
        pub const LSTAT: i64 = 6;
        pub const POLL: i64 = 7;
        pub const LSEEK: i64 = 8;
        pub const MMAP: i64 = 9;
        pub const MPROTECT: i64 = 10;
        pub const MUNMAP: i64 = 11;
        pub const BRK: i64 = 12;
        pub const RT_SIGACTION: i64 = 13;
        pub const RT_SIGPROCMASK: i64 = 14;
        pub const RT_SIGRETURN: i64 = 15;
        pub const IOCTL: i64 = 16;
        pub const PREAD64: i64 = 17;
        pub const PWRITE64: i64 = 18;
        pub const READV: i64 = 19;
        pub const WRITEV: i64 = 20;
        pub const ACCESS: i64 = 21;
        pub const PIPE: i64 = 22;
        pub const SELECT: i64 = 23;
        pub const SCHED_YIELD: i64 = 24;
        pub const MREMAP: i64 = 25;
        pub const MSYNC: i64 = 26;
        pub const MINCORE: i64 = 27;
        pub const MADVISE: i64 = 28;
        pub const SHMGET: i64 = 29;
        pub const SHMAT: i64 = 30;
        pub const SHMCTL: i64 = 31;
        pub const DUP: i64 = 32;
        pub const DUP2: i64 = 33;
        pub const PAUSE: i64 = 34;
        pub const NANOSLEEP: i64 = 35;
        pub const GETITIMER: i64 = 36;
        pub const ALARM: i64 = 37;
        pub const SETITIMER: i64 = 38;
        pub const GETPID: i64 = 39;
        pub const SENDFILE: i64 = 40;
        pub const SOCKET: i64 = 41;
        pub const CONNECT: i64 = 42;
        pub const ACCEPT: i64 = 43;
        pub const SENDTO: i64 = 44;
        pub const RECVFROM: i64 = 45;
        pub const SENDMSG: i64 = 46;
        pub const RECVMSG: i64 = 47;
        pub const SHUTDOWN: i64 = 48;
        pub const BIND: i64 = 49;
        pub const LISTEN: i64 = 50;
        pub const GETSOCKNAME: i64 = 51;
        pub const GETPEERNAME: i64 = 52;
        pub const SOCKETPAIR: i64 = 53;
        pub const SETSOCKOPT: i64 = 54;
        pub const GETSOCKOPT: i64 = 55;
        pub const CLONE: i64 = 56;
        pub const FORK: i64 = 57;
        pub const VFORK: i64 = 58;
        pub const EXECVE: i64 = 59;
        pub const EXIT: i64 = 60;
        pub const WAIT4: i64 = 61;
        pub const KILL: i64 = 62;
    }

    /// 获取系统调用名
    pub fn get_syscall_name(_nr: i64) -> Option<&'static str> {
        // 简化实现：应返回系统调用名称
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hook_manager_creation() {
        let manager = LinuxHookManager::new();
        assert!(!LinuxHookManager::is_preload_active());
    }

    #[test]
    fn test_api_targets() {
        assert_eq!(api_targets::OPEN, "open");
        assert_eq!(api_targets::FORK, "fork");
        assert_eq!(api_targets::SOCKET, "socket");
        assert_eq!(api_targets::EXECVE, "execve");
    }

    #[test]
    fn test_syscall_numbers() {
        assert_eq!(syscall::nr::OPEN, 2);
        assert_eq!(syscall::nr::FORK, 57);
        assert_eq!(syscall::nr::EXECVE, 59);
    }
}
