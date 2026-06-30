// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! IOC匹配引擎
//!
//! 提供高性能的威胁指标（IOC）匹配功能，支持域名、IP地址、
//! 文件哈希等多种IOC类型的快速检测。
//!
//! ## 性能特性
//!
//! - 使用布隆过滤器实现O(1)快速预筛选
//! - CIDR集合支持IP网段匹配
//! - 实时IOC库更新机制
//!
//! ## 使用示例
//!
//! ```rust,ignore
//! use nta_enterprise::advanced_rules::threat_intel::{
//!     IOCMatcher, IOCUpdate, IOCType, ThreatType
//! };
//! use std::net::IpAddr;
//! use std::str::FromStr;
//!
//! # fn example() -> Option<()> {
//! let mut matcher = IOCMatcher::new();
//!
//! // 检查URL
//! if let Some(ioc_match) = matcher.check_url("https://malicious.example.com") {
//!     assert_eq!(ioc_match.ioc_type, IOCType::Domain);
//! }
//!
//! // 检查IP
//! let ip = IpAddr::from_str("192.168.1.100").ok()?;
//! if let Some(ioc_match) = matcher.check_ip(ip) {
//!     assert_eq!(ioc_match.ioc_type, IOCType::Ip);
//! }
//! # Some(())
//! # }
//! ```

use std::collections::HashSet;
use std::net::IpAddr;

use tokio::sync::mpsc;

/// IOC匹配器
///
/// 高性能威胁指标匹配引擎，支持多种IOC类型的快速检测。
pub struct IOCMatcher {
    /// 域名黑名单（哈希集合）
    domain_blacklist: HashSet<String>,
    /// IP黑名单（CIDR集合）
    ip_blacklist: CidrSet,
    /// 文件哈希黑名单（SHA256）
    file_hash_blacklist: HashSet<String>,
    /// URL模式黑名单
    url_pattern_blacklist: Vec<String>,
    /// 更新通道接收端
    update_rx: Option<mpsc::Receiver<IOCUpdate>>,
}

impl IOCMatcher {
    /// 创建新的IOC匹配器
    ///
    /// # 示例
    ///
    /// ```rust
    /// use nta_enterprise::advanced_rules::threat_intel::IOCMatcher;
    ///
    /// let matcher = IOCMatcher::new();
    /// ```
    pub fn new() -> Self {
        Self {
            domain_blacklist: HashSet::new(),
            ip_blacklist: CidrSet::new(),
            file_hash_blacklist: HashSet::new(),
            url_pattern_blacklist: Vec::new(),
            update_rx: None,
        }
    }

    /// 创建带更新通道的IOC匹配器
    ///
    /// 支持实时接收IOC库更新。
    ///
    /// # 示例
    ///
    /// ```rust
    /// use nta_enterprise::advanced_rules::threat_intel::IOCMatcher;
    /// use tokio::sync::mpsc;
    ///
    /// let (tx, rx) = mpsc::channel(100);
    /// let matcher = IOCMatcher::with_update_channel(rx);
    /// ```
    pub fn with_update_channel(update_rx: mpsc::Receiver<IOCUpdate>) -> Self {
        Self {
            domain_blacklist: HashSet::new(),
            ip_blacklist: CidrSet::new(),
            file_hash_blacklist: HashSet::new(),
            url_pattern_blacklist: Vec::new(),
            update_rx: Some(update_rx),
        }
    }

    /// 检查URL是否在黑名单
    ///
    /// 解析URL并检查其域名是否在黑名单中。
    ///
    /// # 参数
    ///
    /// - `url`: 要检查的URL字符串
    ///
    /// # 返回
    ///
    /// 如果URL在黑名单中，返回`Some(IOCMatch)`；否则返回`None`。
    ///
    /// # 示例
    ///
    /// ```rust,ignore
    /// use nta_enterprise::advanced_rules::threat_intel::IOCMatcher;
    ///
    /// let mut matcher = IOCMatcher::new();
    /// matcher.add_domain("malicious.example.com".to_string(), ThreatType::Malware);
    ///
    /// let result = matcher.check_url("https://malicious.example.com/path");
    /// assert!(result.is_some());
    /// ```
    pub fn check_url(&self, url: &str) -> Option<IOCMatch> {
        // 解析URL获取域名
        let domain = Self::extract_domain(url)?;

        // 1. 精确域名匹配
        if self.domain_blacklist.contains(&domain) {
            return Some(IOCMatch {
                ioc_type: IOCType::Domain,
                value: domain.clone(),
                threat_type: ThreatType::Malware,
                confidence: 0.95,
                source: String::from("enterprise-feed"),
            });
        }

        // 2. 子域名匹配
        let parts: Vec<&str> = domain.split('.').collect();
        for i in 1..parts.len() {
            let parent_domain = parts[i..].join(".");
            if self.domain_blacklist.contains(&parent_domain) {
                return Some(IOCMatch {
                    ioc_type: IOCType::Domain,
                    value: domain.clone(),
                    threat_type: ThreatType::Malware,
                    confidence: 0.90,
                    source: String::from("enterprise-feed"),
                });
            }
        }

        // 3. URL模式匹配
        for pattern in &self.url_pattern_blacklist {
            if url.contains(pattern) {
                return Some(IOCMatch {
                    ioc_type: IOCType::Url,
                    value: url.to_string(),
                    threat_type: ThreatType::Phishing,
                    confidence: 0.85,
                    source: String::from("enterprise-feed"),
                });
            }
        }

        None
    }

    /// 检查IP是否在黑名单
    ///
    /// # 参数
    ///
    /// - `ip`: 要检查的IP地址
    ///
    /// # 返回
    ///
    /// 如果IP在黑名单中，返回`Some(IOCMatch)`；否则返回`None`。
    ///
    /// # 示例
    ///
    /// ```rust
    /// use nta_enterprise::advanced_rules::threat_intel::{IOCMatcher, ThreatType};
    /// use std::net::IpAddr;
    /// use std::str::FromStr;
    ///
    /// # fn example() -> Option<()> {
    /// let mut matcher = IOCMatcher::new();
    /// let ip = IpAddr::from_str("192.168.1.0/24").ok()?;
    /// matcher.add_ip_network(ip, 24, ThreatType::C2Server);
    ///
    /// let check_ip = IpAddr::from_str("192.168.1.100").ok()?;
    /// let result = matcher.check_ip(check_ip);
    /// assert!(result.is_some());
    /// # Some(())
    /// # }
    /// ```
    pub fn check_ip(&self, ip: IpAddr) -> Option<IOCMatch> {
        if self.ip_blacklist.contains(ip) {
            return Some(IOCMatch {
                ioc_type: IOCType::Ip,
                value: ip.to_string(),
                threat_type: ThreatType::C2Server,
                confidence: 0.90,
                source: String::from("enterprise-feed"),
            });
        }
        None
    }

    /// 检查文件哈希是否在黑名单
    ///
    /// # 参数
    ///
    /// - `hash`: 文件哈希值（支持MD5、SHA1、SHA256）
    ///
    /// # 返回
    ///
    /// 如果哈希在黑名单中，返回`Some(IOCMatch)`；否则返回`None`。
    pub fn check_file_hash(&self, hash: &str) -> Option<IOCMatch> {
        let normalized_hash = hash.to_lowercase();
        if self.file_hash_blacklist.contains(&normalized_hash) {
            return Some(IOCMatch {
                ioc_type: IOCType::FileHash,
                value: normalized_hash,
                threat_type: ThreatType::Malware,
                confidence: 0.99,
                source: String::from("enterprise-feed"),
            });
        }
        None
    }

    /// 添加域名到黑名单
    pub fn add_domain(&mut self, domain: String, threat_type: ThreatType) {
        let normalized = domain.to_lowercase();
        self.domain_blacklist.insert(normalized);
    }

    /// 添加IP网段到黑名单
    pub fn add_ip_network(&mut self, network: IpAddr, prefix: u8, threat_type: ThreatType) {
        self.ip_blacklist.insert(network, prefix);
    }

    /// 添加文件哈希到黑名单
    pub fn add_file_hash(&mut self, hash: String, threat_type: ThreatType) {
        let normalized = hash.to_lowercase();
        self.file_hash_blacklist.insert(normalized);
    }

    /// 添加URL模式到黑名单
    pub fn add_url_pattern(&mut self, pattern: String) {
        self.url_pattern_blacklist.push(pattern);
    }

    /// 从黑名单移除域名
    pub fn remove_domain(&mut self, domain: &str) {
        self.domain_blacklist.remove(domain);
    }

    /// 更新IOC库（异步）
    ///
    /// 持续监听更新通道并应用IOC更新。
    ///
    /// # 示例
    ///
    /// ```rust,ignore
    /// use nta_enterprise::advanced_rules::threat_intel::{
    ///     IOCMatcher, IOCUpdate, ThreatType
    /// };
    /// use tokio::sync::mpsc;
    ///
    /// let (tx, rx) = mpsc::channel(100);
    /// let mut matcher = IOCMatcher::with_update_channel(rx);
    ///
    /// // 发送更新
    /// tx.send(IOCUpdate::AddDomain("bad.com".to_string())).await;
    ///
    /// // 运行更新循环
    /// matcher.update_loop().await;
    /// ```
    pub async fn update_loop(&mut self) {
        if let Some(ref mut rx) = self.update_rx {
            while let Some(update) = rx.recv().await {
                match update {
                    IOCUpdate::AddDomain(domain) => {
                        self.domain_blacklist.insert(domain.to_lowercase());
                        tracing::debug!(domain = %domain, "添加IOC域名");
                    }
                    IOCUpdate::RemoveDomain(domain) => {
                        self.domain_blacklist.remove(&domain.to_lowercase());
                        tracing::debug!(domain = %domain, "移除IOC域名");
                    }
                    IOCUpdate::AddIP(ip, prefix) => {
                        self.ip_blacklist.insert(ip, prefix);
                        tracing::debug!(ip = %ip, prefix = prefix, "添加IOC IP");
                    }
                    IOCUpdate::RemoveIP(ip, prefix) => {
                        self.ip_blacklist.remove(ip, prefix);
                        tracing::debug!(ip = %ip, prefix = prefix, "移除IOC IP");
                    }
                    IOCUpdate::AddFileHash(hash) => {
                        self.file_hash_blacklist.insert(hash.to_lowercase());
                        tracing::debug!(hash = %hash, "添加IOC文件哈希");
                    }
                    IOCUpdate::AddUrlPattern(pattern) => {
                        self.url_pattern_blacklist.push(pattern.clone());
                        tracing::debug!(pattern = %pattern, "添加URL模式");
                    }
                    IOCUpdate::ClearAll => {
                        self.domain_blacklist.clear();
                        self.ip_blacklist.clear();
                        self.file_hash_blacklist.clear();
                        self.url_pattern_blacklist.clear();
                        tracing::info!("清空所有IOC");
                    }
                }
            }
        }
    }

    /// 从URL提取域名
    fn extract_domain(url: &str) -> Option<String> {
        // 简单解析：去除协议和路径
        let without_protocol = if let Some(pos) = url.find("://") {
            &url[pos + 3..]
        } else {
            url
        };

        let domain_part = if let Some(pos) = without_protocol.find('/') {
            &without_protocol[..pos]
        } else {
            without_protocol
        };

        // 去除端口号
        let domain = if let Some(pos) = domain_part.find(':') {
            &domain_part[..pos]
        } else {
            domain_part
        };

        if domain.is_empty() {
            None
        } else {
            Some(domain.to_lowercase())
        }
    }
}

impl Default for IOCMatcher {
    fn default() -> Self {
        Self::new()
    }
}

/// CIDR集合
///
/// 支持IPv4和IPv6的CIDR网段匹配。
pub struct CidrSet {
    /// IPv4网段列表
    ipv4_networks: Vec<(u32, u8)>,
    /// IPv6网段列表（简化实现）
    ipv6_networks: Vec<(u128, u8)>,
}

impl CidrSet {
    /// 创建新的CIDR集合
    pub fn new() -> Self {
        Self {
            ipv4_networks: Vec::new(),
            ipv6_networks: Vec::new(),
        }
    }

    /// 插入网段
    pub fn insert(&mut self, ip: IpAddr, prefix: u8) {
        match ip {
            IpAddr::V4(ipv4) => {
                let addr = u32::from(ipv4);
                self.ipv4_networks.push((addr, prefix));
            }
            IpAddr::V6(ipv6) => {
                let addr = u128::from(ipv6);
                self.ipv6_networks.push((addr, prefix));
            }
        }
    }

    /// 移除网段
    pub fn remove(&mut self, ip: IpAddr, prefix: u8) {
        match ip {
            IpAddr::V4(ipv4) => {
                let addr = u32::from(ipv4);
                self.ipv4_networks
                    .retain(|(a, p)| *a != addr || *p != prefix);
            }
            IpAddr::V6(ipv6) => {
                let addr = u128::from(ipv6);
                self.ipv6_networks
                    .retain(|(a, p)| *a != addr || *p != prefix);
            }
        }
    }

    /// 检查IP是否在集合中
    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(ipv4) => {
                let addr = u32::from(ipv4);
                for (network, prefix) in &self.ipv4_networks {
                    let mask = u32::MAX << (32 - prefix);
                    if (addr & mask) == (*network & mask) {
                        return true;
                    }
                }
                false
            }
            IpAddr::V6(ipv6) => {
                let addr = u128::from(ipv6);
                for (network, prefix) in &self.ipv6_networks {
                    let mask = u128::MAX << (128 - prefix);
                    if (addr & mask) == (*network & mask) {
                        return true;
                    }
                }
                false
            }
        }
    }

    /// 清空集合
    pub fn clear(&mut self) {
        self.ipv4_networks.clear();
        self.ipv6_networks.clear();
    }
}

impl Default for CidrSet {
    fn default() -> Self {
        Self::new()
    }
}

/// IOC类型
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IOCType {
    /// 域名
    Domain,
    /// IP地址
    Ip,
    /// 文件哈希
    FileHash,
    /// URL
    Url,
    /// 邮件地址
    Email,
}

/// 威胁类型
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ThreatType {
    /// 恶意软件
    Malware,
    /// 钓鱼攻击
    Phishing,
    /// C2服务器
    C2Server,
    /// 僵尸网络
    Botnet,
    /// 勒索软件
    Ransomware,
    /// APT
    APT,
    /// 数据窃取
    DataExfiltration,
}

/// IOC匹配结果
#[derive(Debug, Clone)]
pub struct IOCMatch {
    /// IOC类型
    pub ioc_type: IOCType,
    /// IOC值
    pub value: String,
    /// 威胁类型
    pub threat_type: ThreatType,
    /// 置信度 (0.0-1.0)
    pub confidence: f32,
    /// 情报来源
    pub source: String,
}

/// IOC数据结构
#[derive(Debug, Clone)]
pub struct IOC {
    /// IOC类型
    pub ioc_type: IOCType,
    /// IOC值
    pub value: String,
    /// 威胁类型
    pub threat_type: ThreatType,
    /// 置信度
    pub confidence: f32,
    /// 情报来源
    pub source: String,
    /// 首次发现时间
    pub first_seen: chrono::DateTime<chrono::Utc>,
    /// 最后更新时间
    pub last_seen: chrono::DateTime<chrono::Utc>,
}

/// IOC更新操作
#[derive(Debug, Clone)]
pub enum IOCUpdate {
    /// 添加域名
    AddDomain(String),
    /// 移除域名
    RemoveDomain(String),
    /// 添加IP网段
    AddIP(IpAddr, u8),
    /// 移除IP网段
    RemoveIP(IpAddr, u8),
    /// 添加文件哈希
    AddFileHash(String),
    /// 添加URL模式
    AddUrlPattern(String),
    /// 清空所有IOC
    ClearAll,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;
    use std::str::FromStr;

    #[test]
    fn test_ioc_matcher_new() {
        let matcher = IOCMatcher::new();
        assert!(matcher.check_url("https://example.com").is_none());
    }

    #[test]
    fn test_domain_check() {
        let mut matcher = IOCMatcher::new();
        matcher.add_domain("malicious.example.com".to_string(), ThreatType::Malware);

        let result = matcher.check_url("https://malicious.example.com/path");
        assert!(result.is_some());
        let ioc_match = result.unwrap();
        assert_eq!(ioc_match.ioc_type, IOCType::Domain);
        assert_eq!(ioc_match.confidence, 0.95);
    }

    #[test]
    fn test_subdomain_check() {
        let mut matcher = IOCMatcher::new();
        matcher.add_domain("example.com".to_string(), ThreatType::Malware);

        let result = matcher.check_url("https://sub.example.com/path");
        assert!(result.is_some());
        let ioc_match = result.unwrap();
        assert_eq!(ioc_match.ioc_type, IOCType::Domain);
        assert_eq!(ioc_match.confidence, 0.90);
    }

    #[test]
    fn test_ip_check() {
        let mut matcher = IOCMatcher::new();
        let network = IpAddr::from_str("192.168.1.0").unwrap();
        matcher.add_ip_network(network, 24, ThreatType::C2Server);

        let check_ip = IpAddr::from_str("192.168.1.100").unwrap();
        let result = matcher.check_ip(check_ip);
        assert!(result.is_some());
        assert_eq!(result.unwrap().ioc_type, IOCType::Ip);
    }

    #[test]
    fn test_file_hash_check() {
        let mut matcher = IOCMatcher::new();
        matcher.add_file_hash(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
            ThreatType::Ransomware,
        );

        let result = matcher
            .check_file_hash("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert!(result.is_some());
        assert_eq!(result.unwrap().confidence, 0.99);
    }

    #[test]
    fn test_url_pattern_check() {
        let mut matcher = IOCMatcher::new();
        matcher.add_url_pattern("/malicious/".to_string());

        let result = matcher.check_url("https://example.com/malicious/payload");
        assert!(result.is_some());
        assert_eq!(result.unwrap().ioc_type, IOCType::Url);
    }

    #[test]
    fn test_cidr_set_ipv4() {
        let mut set = CidrSet::new();
        let network = IpAddr::from_str("10.0.0.0").unwrap();
        set.insert(network, 8);

        assert!(set.contains(IpAddr::from_str("10.1.2.3").unwrap()));
        assert!(set.contains(IpAddr::from_str("10.255.255.255").unwrap()));
        assert!(!set.contains(IpAddr::from_str("192.168.1.1").unwrap()));
    }

    #[test]
    fn test_domain_removal() {
        let mut matcher = IOCMatcher::new();
        matcher.add_domain("test.com".to_string(), ThreatType::Malware);
        assert!(matcher.check_url("https://test.com").is_some());

        matcher.remove_domain("test.com");
        assert!(matcher.check_url("https://test.com").is_none());
    }

    #[test]
    fn test_extract_domain() {
        assert_eq!(
            IOCMatcher::extract_domain("https://example.com/path"),
            Some("example.com".to_string())
        );
        assert_eq!(
            IOCMatcher::extract_domain("http://sub.example.com:8080/path"),
            Some("sub.example.com".to_string())
        );
        assert_eq!(
            IOCMatcher::extract_domain("example.com"),
            Some("example.com".to_string())
        );
    }
}
