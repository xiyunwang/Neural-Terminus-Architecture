// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! 分级超时处理 (IPC-004)
//!
//! 实现分级退避的超时策略，支持指数退避和优雅降级。

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::time::{sleep, Sleep};

use super::error::{IpcError, TimeoutError};

/// 超时配置
#[derive(Debug, Clone, Copy)]
pub struct TimeoutConfig {
    /// 首次请求超时
    pub initial_timeout: Duration,
    /// 第一次重试超时增量
    pub retry1_additional: Duration,
    /// 第二次重试超时增量
    pub retry2_additional: Duration,
    /// 最大重试次数
    pub max_retries: u32,
    /// 退避基数（指数退避，毫秒）
    pub backoff_base_ms: u64,
    /// 最大退避延迟
    pub max_backoff: Duration,
}

impl Default for TimeoutConfig {
    fn default() -> Self {
        Self {
            initial_timeout: Duration::from_millis(100),
            retry1_additional: Duration::from_millis(50),
            retry2_additional: Duration::from_millis(100),
            max_retries: 2,
            backoff_base_ms: 50,
            max_backoff: Duration::from_secs(5),
        }
    }
}

impl TimeoutConfig {
    /// 快速模式配置（低延迟优先）
    pub fn fast() -> Self {
        Self {
            initial_timeout: Duration::from_millis(50),
            retry1_additional: Duration::from_millis(25),
            retry2_additional: Duration::from_millis(50),
            max_retries: 1,
            backoff_base_ms: 25,
            max_backoff: Duration::from_millis(500),
        }
    }

    /// 可靠模式配置（高可靠性优先）
    pub fn reliable() -> Self {
        Self {
            initial_timeout: Duration::from_millis(200),
            retry1_additional: Duration::from_millis(100),
            retry2_additional: Duration::from_millis(200),
            max_retries: 3,
            backoff_base_ms: 100,
            max_backoff: Duration::from_secs(10),
        }
    }

    /// 计算第n次尝试的超时时间
    fn timeout_for_attempt(&self, attempt: u32) -> Duration {
        match attempt {
            0 => self.initial_timeout,
            1 => self.initial_timeout + self.retry1_additional,
            2 => self.initial_timeout + self.retry2_additional,
            _ => self.initial_timeout * 2u32.pow(attempt.min(4)),
        }
    }

    /// 计算退避延迟
    fn backoff_delay(&self, attempt: u32) -> Duration {
        let delay_ms = self
            .backoff_base_ms
            .saturating_mul(1u64.wrapping_shl(attempt.saturating_sub(1)));
        let delay = Duration::from_millis(delay_ms.min(self.max_backoff.as_millis() as u64));
        delay.min(self.max_backoff)
    }
}

/// 带超时的请求执行器
#[derive(Debug, Clone)]
pub struct TimeoutExecutor {
    config: TimeoutConfig,
}

impl TimeoutExecutor {
    /// 创建新的超时执行器
    pub fn new(config: TimeoutConfig) -> Self {
        Self { config }
    }

    /// 执行异步操作（带分级超时和重试）
    ///
    /// # 类型参数
    /// - `F`: 异步操作工厂函数
    /// - `Fut`: 异步操作Future类型
    /// - `T`: 返回值类型
    ///
    /// # 参数
    /// - `operation`: 异步操作工厂函数，每次重试时调用
    ///
    /// # 返回
    /// - `Ok(T)`: 操作成功
    /// - `Err(TimeoutError)`: 超时或操作失败
    pub async fn execute<F, Fut, T>(&self, operation: F) -> Result<T, TimeoutError>
    where
        F: Fn() -> Fut,
        Fut: Future<Output = Result<T, IpcError>>,
    {
        let mut attempt: u32 = 0;

        loop {
            let timeout = self.config.timeout_for_attempt(attempt);

            match tokio::time::timeout(timeout, operation()).await {
                Ok(Ok(result)) => {
                    if attempt > 0 {
                        tracing::info!(attempt = attempt + 1, "请求在重试后成功");
                    }
                    return Ok(result);
                }
                Ok(Err(e)) => {
                    // 业务错误，不重试
                    tracing::debug!(error = %e, attempt = attempt + 1, "业务错误，不重试");
                    return Err(TimeoutError::OperationFailed(e));
                }
                Err(_) => {
                    // 超时
                    attempt += 1;

                    if attempt > self.config.max_retries {
                        tracing::warn!(
                            max_retries = self.config.max_retries,
                            "请求超过最大重试次数"
                        );
                        return Err(TimeoutError::MaxRetriesExceeded);
                    }

                    tracing::warn!(
                        attempt = attempt,
                        timeout_ms = timeout.as_millis(),
                        "请求超时，准备重试"
                    );

                    // 指数退避延迟
                    let delay = self.config.backoff_delay(attempt);
                    sleep(delay).await;
                }
            }
        }
    }

    /// 执行操作（不返回详细错误信息，仅返回是否成功）
    pub async fn execute_simple<F, Fut, T>(&self, operation: F) -> Option<T>
    where
        F: Fn() -> Fut,
        Fut: Future<Output = Result<T, IpcError>>,
    {
        self.execute(operation).await.ok()
    }

    /// 获取配置
    pub fn config(&self) -> &TimeoutConfig {
        &self.config
    }
}

impl Default for TimeoutExecutor {
    fn default() -> Self {
        Self::new(TimeoutConfig::default())
    }
}

/// 带超时包装的未来
pub struct TimeoutFuture<F> {
    future: F,
    sleep: Pin<Box<Sleep>>,
}

impl<F> TimeoutFuture<F> {
    /// 创建带超时的Future
    pub fn new(future: F, timeout: Duration) -> Self {
        Self {
            future,
            sleep: Box::pin(sleep(timeout)),
        }
    }
}

impl<F, T> Future for TimeoutFuture<F>
where
    F: Future<Output = T>,
{
    type Output = Result<T, IpcError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = unsafe { self.get_unchecked_mut() };

        // 检查主Future
        let future = unsafe { Pin::new_unchecked(&mut this.future) };
        match future.poll(cx) {
            Poll::Ready(result) => Poll::Ready(Ok(result)),
            Poll::Pending => {
                // 检查超时
                let sleep = unsafe { Pin::new_unchecked(&mut this.sleep) };
                match sleep.poll(cx) {
                    Poll::Ready(_) => Poll::Ready(Err(IpcError::RequestTimeout { retry: 0 })),
                    Poll::Pending => Poll::Pending,
                }
            }
        }
    }
}

/// 便捷函数：包装Future添加超时
pub fn with_timeout<F, T>(future: F, timeout: Duration) -> TimeoutFuture<F>
where
    F: Future<Output = T>,
{
    TimeoutFuture::new(future, timeout)
}

/// 便捷函数：带超时的异步操作
pub async fn timeout<F, Fut, T>(duration: Duration, operation: F) -> Result<T, IpcError>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = T>,
{
    match tokio::time::timeout(duration, operation()).await {
        Ok(result) => Ok(result),
        Err(_) => Err(IpcError::RequestTimeout { retry: 0 }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;

    #[tokio::test]
    async fn test_successful_execution() {
        let executor = TimeoutExecutor::new(TimeoutConfig::fast());

        let result: Result<i32, TimeoutError> = executor.execute(|| async { Ok(42) }).await;

        assert_eq!(result.unwrap(), 42);
    }

    #[tokio::test]
    async fn test_timeout_retry() {
        let config = TimeoutConfig {
            initial_timeout: Duration::from_millis(10),
            max_retries: 2,
            backoff_base_ms: 10,
            ..Default::default()
        };
        let executor = TimeoutExecutor::new(config);

        let attempt_count = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let count = attempt_count.clone();

        let result: Result<(), TimeoutError> = executor
            .execute(move || {
                let count = count.clone();
                async move {
                    count.fetch_add(1, Ordering::SeqCst);
                    // 模拟总是超时的操作
                    sleep(Duration::from_secs(1)).await;
                    Ok(())
                }
            })
            .await;

        assert!(matches!(result, Err(TimeoutError::MaxRetriesExceeded)));
        assert_eq!(attempt_count.load(Ordering::SeqCst), 3); // 初始 + 2次重试
    }

    #[tokio::test]
    async fn test_business_error_no_retry() {
        let executor = TimeoutExecutor::new(TimeoutConfig::fast());

        let result: Result<(), TimeoutError> = executor
            .execute(|| async { Err(IpcError::InternalError("业务错误".to_string())) })
            .await;

        assert!(matches!(result, Err(TimeoutError::OperationFailed(_))));
    }

    #[test]
    fn test_timeout_config_calculation() {
        let config = TimeoutConfig::default();

        assert_eq!(config.timeout_for_attempt(0), Duration::from_millis(100));
        assert_eq!(config.timeout_for_attempt(1), Duration::from_millis(150));
        assert_eq!(config.timeout_for_attempt(2), Duration::from_millis(200));

        assert_eq!(config.backoff_delay(1), Duration::from_millis(50));
        assert_eq!(config.backoff_delay(2), Duration::from_millis(100));
        assert_eq!(config.backoff_delay(3), Duration::from_millis(200));
    }

    #[tokio::test]
    async fn test_with_timeout_helper() {
        // 成功的情况
        let result = with_timeout(async { 42 }, Duration::from_millis(100)).await;
        assert_eq!(result.unwrap(), 42);

        // 超时的情况
        let result = with_timeout(
            async {
                sleep(Duration::from_secs(1)).await;
                42
            },
            Duration::from_millis(10),
        )
        .await;
        assert!(matches!(result, Err(IpcError::RequestTimeout { .. })));
    }

    #[tokio::test]
    async fn test_timeout_helper() {
        // 成功
        let result: Result<i32, IpcError> =
            timeout(Duration::from_millis(100), || async { 42 }).await;
        assert_eq!(result.unwrap(), 42);

        // 超时
        let result: Result<(), IpcError> = timeout(Duration::from_millis(10), || async {
            sleep(Duration::from_secs(1)).await;
        })
        .await;
        assert!(matches!(result, Err(IpcError::RequestTimeout { .. })));
    }
}
