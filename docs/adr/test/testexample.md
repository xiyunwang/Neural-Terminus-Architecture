// 在测试模块顶部添加允许属性
#[cfg(test)]
mod tests {
    // 仅在此测试模块内允许unwrap和expect
    #![allow(clippy::unwrap_used)]
    #![allow(clippy::expect_used)]
    
    use super::*;

    #[test]
    fn test_rete_network_basic() {
        // 测试中可以使用unwrap
        let engine = ReteEngine::new().unwrap();
        let result = engine.validate_fact(test_fact).expect("should validate");
        assert_eq!(result.status, ValidationStatus::Pass);
    }
    
    #[test]
    fn test_async_validator() {
        // 甚至可以针对单个函数允许特定规则
        #[allow(clippy::await_holding_lock)] // 如果测试需要故意持有锁await
        async fn test_scenario() {
            // 测试代码...
        }
    }
}

// 或者在整个测试文件顶部（位于tests/目录下的文件）
#![cfg(test)]
#![allow(clippy::unwrap_used)]
#![allow(clippy::expect_used)]

// 所有测试函数...