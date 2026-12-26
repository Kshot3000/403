//! Outbound firewall isolation using the canonical `403-Block-` prefix.
//!
//! Rule names are a closed grammar:
//! `403-Block-<PID>` or `403-Block-<PID>-<canonical_ip>`.
//! Removal, cleanup, and 1-click rollback refuse every other string so a
//! tampered ledger cannot delete an unrelated Windows Firewall rule.

use crate::allowlist::enforce_process_allowlist;
use crate::error::{ContainmentError, Result};
use common::{is_protected_os_pid, FIREWALL_RULE_PREFIX};
use std::collections::HashMap;
use std::net::IpAddr;
use std::str::FromStr;

/// Windows Firewall display names are short; reject anything longer.
const MAX_RULE_NAME_LEN: usize = 128;

/// Parsed canonical `403-Block-` rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedFirewallRule {
    pub name: String,
    pub pid: u32,
    /// Canonical remote IP when the rule is scoped to one destination.
    pub ip: Option<String>,
}

/// Add and remove per-PID outbound block rules.
pub trait FirewallController {
    fn block_outbound_ip(&mut self, pid: u32, ip: &str) -> Result<String>;
    fn remove_rule(&mut self, rule_name: &str) -> Result<()>;

    /// Names currently tracked by this controller.
    fn list_rule_names(&self) -> Vec<String> {
        Vec::new()
    }

    /// Remove every tracked `403-Block-<PID>` rule for `pid`.
    fn remove_rules_for_pid(&mut self, pid: u32) -> Result<Vec<String>> {
        enforce_process_allowlist(Some(pid), None, None)?;
        let mut names: Vec<String> = self
            .list_rule_names()
            .into_iter()
            .filter(|name| {
                parse_rule_name(name)
                    .map(|parsed| parsed.pid == pid)
                    .unwrap_or(false)
            })
            .collect();
        names.sort();
        for name in &names {
            self.remove_rule(name)?;
        }
        Ok(names)
    }
}

/// Sanitize an IP so it can appear in a Windows firewall rule name.
pub fn sanitize_ip_for_rule(ip: &str) -> Result<String> {
    let parsed = IpAddr::from_str(ip.trim()).map_err(|_| ContainmentError::InvalidIp(ip.into()))?;
    Ok(canonical_ip_token(parsed))
}

fn canonical_ip_token(addr: IpAddr) -> String {
    match addr {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => v6.to_string().replace(':', "-"),
    }
}

fn canonical_ip_string(addr: IpAddr) -> String {
    addr.to_string()
}

/// Canonical rule name: `403-Block-<PID>` or `403-Block-<PID>-<sanitized_ip>`.
pub fn firewall_rule_name(pid: u32, ip: Option<&str>) -> Result<String> {
    if is_protected_os_pid(pid) {
        return Err(ContainmentError::ProtectedTarget {
            pid: Some(pid),
            image: String::new(),
        });
    }
    let name = match ip {
        None => format!("{FIREWALL_RULE_PREFIX}{pid}"),
        Some(ip) => format!("{FIREWALL_RULE_PREFIX}{pid}-{}", sanitize_ip_for_rule(ip)?),
    };
    validate_rule_name(&name)?;
    Ok(name)
}

/// Parse a managed rule name. Rejects foreign, padded, or non-canonical names.
pub fn parse_rule_name(rule_name: &str) -> Result<ParsedFirewallRule> {
    if !is_safe_rule_token(rule_name) {
        return Err(ContainmentError::InvalidRuleName(rule_name.to_string()));
    }
    if !rule_name.starts_with(FIREWALL_RULE_PREFIX) {
        return Err(ContainmentError::InvalidRuleName(rule_name.to_string()));
    }
    let rest = &rule_name[FIREWALL_RULE_PREFIX.len()..];
    if rest.is_empty() {
        return Err(ContainmentError::InvalidRuleName(rule_name.to_string()));
    }

    let pid_len = rest.bytes().take_while(u8::is_ascii_digit).count();
    if pid_len == 0 {
        return Err(ContainmentError::InvalidRuleName(rule_name.to_string()));
    }
    let pid_part = &rest[..pid_len];
    if pid_part.len() > 1 && pid_part.starts_with('0') {
        return Err(ContainmentError::InvalidRuleName(rule_name.to_string()));
    }
    let pid: u32 = pid_part
        .parse()
        .map_err(|_| ContainmentError::InvalidRuleName(rule_name.to_string()))?;

    let remainder = &rest[pid_len..];
    let ip = if remainder.is_empty() {
        None
    } else {
        let Some(token) = remainder.strip_prefix('-') else {
            return Err(ContainmentError::InvalidRuleName(rule_name.to_string()));
        };
        if token.is_empty() {
            return Err(ContainmentError::InvalidRuleName(rule_name.to_string()));
        }
        Some(canonical_ip_from_token(token, rule_name)?)
    };

    Ok(ParsedFirewallRule {
        name: rule_name.to_string(),
        pid,
        ip,
    })
}

/// Accept only the closed `403-Block-` grammar.
pub fn validate_rule_name(rule_name: &str) -> Result<()> {
    parse_rule_name(rule_name).map(|_| ())
}

fn is_safe_rule_token(rule_name: &str) -> bool {
    if rule_name.is_empty() || rule_name.len() > MAX_RULE_NAME_LEN || rule_name != rule_name.trim()
    {
        return false;
    }
    rule_name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.'))
}

fn canonical_ip_from_token(token: &str, rule_name: &str) -> Result<String> {
    let candidate = if token.contains('.') {
        if token.contains('-') {
            return Err(ContainmentError::InvalidRuleName(rule_name.to_string()));
        }
        token.to_string()
    } else if token
        .bytes()
        .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
    {
        token.replace('-', ":")
    } else {
        return Err(ContainmentError::InvalidRuleName(rule_name.to_string()));
    };

    let parsed = IpAddr::from_str(&candidate)
        .map_err(|_| ContainmentError::InvalidRuleName(rule_name.to_string()))?;
    if canonical_ip_token(parsed) != token {
        return Err(ContainmentError::InvalidRuleName(rule_name.to_string()));
    }
    Ok(canonical_ip_string(parsed))
}

/// One recorded outbound block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedFirewallRule {
    pub name: String,
    pub pid: u32,
    pub ip: String,
}

/// Cross-platform recording backend used by Linux tests.
#[derive(Debug, Default)]
pub struct RecordingFirewallController {
    pub rules: HashMap<String, RecordedFirewallRule>,
    pub operations: Vec<String>,
}

impl RecordingFirewallController {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn rules_for_pid(&self, pid: u32) -> Vec<RecordedFirewallRule> {
        let mut rules: Vec<_> = self
            .rules
            .values()
            .filter(|rule| rule.pid == pid)
            .cloned()
            .collect();
        rules.sort_by(|left, right| left.name.cmp(&right.name));
        rules
    }
}

impl FirewallController for RecordingFirewallController {
    fn block_outbound_ip(&mut self, pid: u32, ip: &str) -> Result<String> {
        enforce_process_allowlist(Some(pid), None, None)?;
        let name = firewall_rule_name(pid, Some(ip))?;
        if self.rules.contains_key(&name) {
            self.operations.push(format!("block_exists:{name}"));
            return Ok(name);
        }
        let parsed = parse_rule_name(&name)?;
        self.rules.insert(
            name.clone(),
            RecordedFirewallRule {
                name: name.clone(),
                pid,
                ip: parsed.ip.unwrap_or_else(|| ip.trim().to_string()),
            },
        );
        self.operations.push(format!("block:{name}"));
        Ok(name)
    }

    fn remove_rule(&mut self, rule_name: &str) -> Result<()> {
        validate_rule_name(rule_name)?;
        self.rules.remove(rule_name);
        self.operations.push(format!("remove:{rule_name}"));
        Ok(())
    }

    fn list_rule_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.rules.keys().cloned().collect();
        names.sort();
        names
    }
}

/// Windows `INetFwPolicy2` COM backend.
#[cfg(windows)]
#[derive(Debug, Default)]
pub struct WindowsFirewallController {
    rules: HashMap<String, RecordedFirewallRule>,
}

#[cfg(windows)]
impl WindowsFirewallController {
    pub fn new() -> Self {
        Self::default()
    }
}

#[cfg(windows)]
impl FirewallController for WindowsFirewallController {
    fn block_outbound_ip(&mut self, pid: u32, ip: &str) -> Result<String> {
        enforce_process_allowlist(Some(pid), None, None)?;
        let name = firewall_rule_name(pid, Some(ip))?;
        if windows_imp::rule_exists(&name)? {
            self.remember(pid, ip, &name);
            return Ok(name);
        }
        windows_imp::add_block_rule(pid, ip, &name)?;
        self.remember(pid, ip, &name);
        Ok(name)
    }

    fn remove_rule(&mut self, rule_name: &str) -> Result<()> {
        validate_rule_name(rule_name)?;
        if windows_imp::rule_exists(rule_name)? {
            windows_imp::remove_block_rule(rule_name)?;
        }
        self.rules.remove(rule_name);
        Ok(())
    }

    fn list_rule_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.rules.keys().cloned().collect();
        names.sort();
        names
    }
}

#[cfg(windows)]
impl WindowsFirewallController {
    fn remember(&mut self, pid: u32, ip: &str, name: &str) {
        self.rules.insert(
            name.to_string(),
            RecordedFirewallRule {
                name: name.to_string(),
                pid,
                ip: ip.trim().to_string(),
            },
        );
    }
}

#[cfg(windows)]
mod windows_imp {
    use super::*;
    use windows::core::BSTR;
    use windows::Win32::Foundation::VARIANT_TRUE;
    use windows::Win32::NetworkManagement::WindowsFirewall::{
        INetFwPolicy2, INetFwRule, NetFwPolicy2, NetFwRule, NET_FW_ACTION_BLOCK,
        NET_FW_IP_PROTOCOL_ANY, NET_FW_PROFILE2_ALL, NET_FW_RULE_DIR_OUT,
    };
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED,
    };

    pub fn add_block_rule(pid: u32, ip: &str, rule_name: &str) -> Result<()> {
        validate_rule_name(rule_name)?;
        let parsed =
            IpAddr::from_str(ip.trim()).map_err(|_| ContainmentError::InvalidIp(ip.into()))?;
        with_rules(|rules| unsafe {
            let rule: INetFwRule = CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER)
                .map_err(|err| ContainmentError::Platform(format!("NetFwRule: {err}")))?;
            rule.SetName(&BSTR::from(rule_name))
                .map_err(|err| ContainmentError::Platform(format!("SetName: {err}")))?;
            rule.SetDescription(&BSTR::from(format!(
                "403 outbound block for pid {pid} to {parsed}"
            )))
            .map_err(|err| ContainmentError::Platform(format!("SetDescription: {err}")))?;
            rule.SetDirection(NET_FW_RULE_DIR_OUT)
                .map_err(|err| ContainmentError::Platform(format!("SetDirection: {err}")))?;
            rule.SetAction(NET_FW_ACTION_BLOCK)
                .map_err(|err| ContainmentError::Platform(format!("SetAction: {err}")))?;
            rule.SetProtocol(NET_FW_IP_PROTOCOL_ANY.0)
                .map_err(|err| ContainmentError::Platform(format!("SetProtocol: {err}")))?;
            rule.SetRemoteAddresses(&BSTR::from(parsed.to_string()))
                .map_err(|err| ContainmentError::Platform(format!("SetRemoteAddresses: {err}")))?;
            rule.SetProfiles(NET_FW_PROFILE2_ALL.0)
                .map_err(|err| ContainmentError::Platform(format!("SetProfiles: {err}")))?;
            rule.SetEnabled(VARIANT_TRUE)
                .map_err(|err| ContainmentError::Platform(format!("SetEnabled: {err}")))?;
            if let Some(image) = process_image_path(pid) {
                let _ = rule.SetApplicationName(&BSTR::from(image));
            }
            rules
                .Add(&rule)
                .map_err(|err| ContainmentError::Platform(format!("Rules.Add: {err}")))?;
            Ok(())
        })
    }

    pub fn remove_block_rule(rule_name: &str) -> Result<()> {
        validate_rule_name(rule_name)?;
        with_rules(|rules| unsafe {
            rules
                .Remove(&BSTR::from(rule_name))
                .map_err(|err| ContainmentError::Platform(format!("Rules.Remove: {err}")))
        })
    }

    pub fn rule_exists(rule_name: &str) -> Result<bool> {
        validate_rule_name(rule_name)?;
        with_rules(|rules| unsafe { Ok(rules.Item(&BSTR::from(rule_name)).is_ok()) })
    }

    fn with_rules<T>(
        op: impl FnOnce(&windows::Win32::NetworkManagement::WindowsFirewall::INetFwRules) -> Result<T>,
    ) -> Result<T> {
        unsafe {
            let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            let policy: INetFwPolicy2 = CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER)
                .map_err(|err| ContainmentError::Platform(format!("NetFwPolicy2: {err}")))?;
            let rules = policy
                .Rules()
                .map_err(|err| ContainmentError::Platform(format!("INetFwPolicy2.Rules: {err}")))?;
            op(&rules)
        }
    }

    fn process_image_path(pid: u32) -> Option<String> {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::Threading::{
            OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
            PROCESS_QUERY_LIMITED_INFORMATION,
        };

        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
            let mut buf = [0u16; 512];
            let mut size = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_WIN32,
                windows::core::PWSTR(buf.as_mut_ptr()),
                &mut size,
            );
            let _ = CloseHandle(handle);
            if ok.is_err() || size == 0 {
                return None;
            }
            Some(String::from_utf16_lossy(&buf[..size as usize]))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_names_use_canonical_prefix() {
        assert_eq!(firewall_rule_name(4242, None).unwrap(), "403-Block-4242");
        assert_eq!(
            firewall_rule_name(4242, Some("203.0.113.10")).unwrap(),
            "403-Block-4242-203.0.113.10"
        );
        assert_eq!(
            firewall_rule_name(7, Some("2001:db8::1")).unwrap(),
            "403-Block-7-2001-db8--1"
        );
        assert!(firewall_rule_name(1, Some("not-an-ip")).is_err());
        assert!(firewall_rule_name(4, Some("203.0.113.10")).is_err());
        assert!(firewall_rule_name(0, None).is_err());
    }

    #[test]
    fn parse_accepts_only_canonical_403_block_grammar() {
        let pid_only = parse_rule_name("403-Block-4242").unwrap();
        assert_eq!(pid_only.pid, 4242);
        assert_eq!(pid_only.ip, None);

        let ipv4 = parse_rule_name("403-Block-4242-203.0.113.50").unwrap();
        assert_eq!(ipv4.pid, 4242);
        assert_eq!(ipv4.ip.as_deref(), Some("203.0.113.50"));

        let ipv6 = parse_rule_name("403-Block-7-2001-db8--1").unwrap();
        assert_eq!(ipv6.pid, 7);
        assert_eq!(ipv6.ip.as_deref(), Some("2001:db8::1"));
    }

    #[test]
    fn parse_rejects_foreign_padded_and_injected_names() {
        for name in [
            "Windows-Default",
            "403-Block-",
            "403-Block-88-",
            "403-Block-088-198.51.100.9",
            "403-Block-88-not-an-ip",
            "403-Block-88-198.51.100.9;calc",
            "403-Block-88 198.51.100.9",
            "403-Block-88-198.51.100.09",
            "403-Block-7-2001-0db8-0000--1",
            "403-block-88-198.51.100.9",
            " 403-Block-88-198.51.100.9",
            "403-Block-88-198.51.100.9 ",
            "403-Block-88/198.51.100.9",
            "403-Block-99999999999",
        ] {
            assert!(
                validate_rule_name(name).is_err(),
                "expected rejection for {name:?}"
            );
        }
    }

    #[test]
    fn recording_backend_blocks_and_removes() {
        let mut fw = RecordingFirewallController::new();
        let name = fw.block_outbound_ip(88, "198.51.100.9").unwrap();
        assert_eq!(name, "403-Block-88-198.51.100.9");
        assert!(fw.rules.contains_key(&name));
        fw.remove_rule(&name).unwrap();
        assert!(!fw.rules.contains_key(&name));
        assert!(fw.remove_rule("Windows-Default").is_err());
        assert!(fw.block_outbound_ip(4, "198.51.100.9").is_err());
        assert!(fw.remove_rule("403-Block-88-198.51.100.9;drop").is_err());
    }

    #[test]
    fn recording_backend_is_idempotent_and_cleans_one_pid() {
        let mut fw = RecordingFirewallController::new();
        let first = fw.block_outbound_ip(88, "198.51.100.9").unwrap();
        let again = fw.block_outbound_ip(88, "198.51.100.9").unwrap();
        assert_eq!(first, again);
        fw.block_outbound_ip(88, "2001:db8::2").unwrap();
        fw.block_outbound_ip(99, "198.51.100.10").unwrap();

        let removed = fw.remove_rules_for_pid(88).unwrap();
        assert_eq!(
            removed,
            vec![
                "403-Block-88-198.51.100.9".to_string(),
                "403-Block-88-2001-db8--2".to_string()
            ]
        );
        assert!(fw.rules_for_pid(88).is_empty());
        assert_eq!(fw.rules_for_pid(99).len(), 1);
        assert!(fw.remove_rules_for_pid(4).is_err());
        fw.remove_rule(&first).unwrap();
    }
}
