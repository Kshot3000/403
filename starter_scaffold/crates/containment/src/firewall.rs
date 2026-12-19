//! Outbound firewall isolation using the canonical `403-Block-` prefix.

use crate::allowlist::enforce_process_allowlist;
use crate::error::{ContainmentError, Result};
use common::FIREWALL_RULE_PREFIX;
use std::collections::HashMap;
use std::net::IpAddr;
use std::str::FromStr;

/// Add and remove per-PID outbound block rules.
pub trait FirewallController {
    fn block_outbound_ip(&mut self, pid: u32, ip: &str) -> Result<String>;
    fn remove_rule(&mut self, rule_name: &str) -> Result<()>;
}

/// Sanitize an IP so it can appear in a Windows firewall rule name.
pub fn sanitize_ip_for_rule(ip: &str) -> Result<String> {
    let parsed = IpAddr::from_str(ip.trim()).map_err(|_| ContainmentError::InvalidIp(ip.into()))?;
    Ok(match parsed {
        IpAddr::V4(addr) => addr.to_string(),
        IpAddr::V6(addr) => addr.to_string().replace(':', "-"),
    })
}

/// Canonical rule name: `403-Block-<PID>` or `403-Block-<PID>-<sanitized_ip>`.
pub fn firewall_rule_name(pid: u32, ip: Option<&str>) -> Result<String> {
    match ip {
        None => Ok(format!("{FIREWALL_RULE_PREFIX}{pid}")),
        Some(ip) => Ok(format!(
            "{FIREWALL_RULE_PREFIX}{pid}-{}",
            sanitize_ip_for_rule(ip)?
        )),
    }
}

pub fn validate_rule_name(rule_name: &str) -> Result<()> {
    if !rule_name.starts_with(FIREWALL_RULE_PREFIX) {
        return Err(ContainmentError::InvalidRuleName(rule_name.to_string()));
    }
    let rest = &rule_name[FIREWALL_RULE_PREFIX.len()..];
    let pid_part = rest.split('-').next().unwrap_or("");
    if pid_part.is_empty() || !pid_part.chars().all(|c| c.is_ascii_digit()) {
        return Err(ContainmentError::InvalidRuleName(rule_name.to_string()));
    }
    Ok(())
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
}

impl FirewallController for RecordingFirewallController {
    fn block_outbound_ip(&mut self, pid: u32, ip: &str) -> Result<String> {
        enforce_process_allowlist(Some(pid), None, None)?;
        let name = firewall_rule_name(pid, Some(ip))?;
        validate_rule_name(&name)?;
        self.rules.insert(
            name.clone(),
            RecordedFirewallRule {
                name: name.clone(),
                pid,
                ip: ip.trim().to_string(),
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
}

/// Windows `INetFwPolicy2` COM backend.
#[cfg(windows)]
#[derive(Debug, Default)]
pub struct WindowsFirewallController;

#[cfg(windows)]
impl WindowsFirewallController {
    pub fn new() -> Self {
        Self
    }
}

#[cfg(windows)]
impl FirewallController for WindowsFirewallController {
    fn block_outbound_ip(&mut self, pid: u32, ip: &str) -> Result<String> {
        enforce_process_allowlist(Some(pid), None, None)?;
        let name = firewall_rule_name(pid, Some(ip))?;
        windows_imp::add_block_rule(pid, ip, &name)?;
        Ok(name)
    }

    fn remove_rule(&mut self, rule_name: &str) -> Result<()> {
        validate_rule_name(rule_name)?;
        windows_imp::remove_block_rule(rule_name)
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
        with_rules(|rules| unsafe {
            rules
                .Remove(&BSTR::from(rule_name))
                .map_err(|err| ContainmentError::Platform(format!("Rules.Remove: {err}")))
        })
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
    }
}
