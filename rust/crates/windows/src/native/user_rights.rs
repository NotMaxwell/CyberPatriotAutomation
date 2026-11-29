// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0

//! User rights (privileges and logon rights) through LSA.
//!
//! `secedit /export` lists the holders of a right by localised account name or
//! `*SID`, which is the parsing problem this layer exists to avoid. The LSA
//! calls return SIDs and an NTSTATUS, so a right nobody holds
//! (`STATUS_NO_MORE_ENTRIES`) is told apart from a read that failed.
//!
//! Like `private_dir`, the decisions (status mapping, string lengths, name
//! validation) are plain Rust so Linux CI tests them; only the `win32`
//! submodule calls Windows.

/// NTSTATUS values, as i32 (the windows crate's `NTSTATUS.0`).
pub(crate) const STATUS_SUCCESS: i32 = 0;
pub(crate) const STATUS_NO_MORE_ENTRIES: i32 = 0x8000_001Au32 as i32;
pub(crate) const STATUS_OBJECT_NAME_NOT_FOUND: i32 = 0xC000_0034u32 as i32;
/// Win32 ERROR_NONE_MAPPED: the SID names no account (deleted, orphaned).
pub(crate) const ERROR_NONE_MAPPED: i32 = 1332;

/// `Some(true)` has holders, `Some(false)` nobody holds it (still a readable
/// state), `None` the read failed.
pub(crate) fn enumerate_status(status: i32) -> Option<bool> {
    match status {
        STATUS_SUCCESS => Some(true),
        STATUS_NO_MORE_ENTRIES => Some(false),
        _ => None,
    }
}

/// 0, or OBJECT_NAME_NOT_FOUND (no account object, so nothing to remove).
pub(crate) fn remove_status_ok(status: i32) -> bool {
    status == STATUS_SUCCESS || status == STATUS_OBJECT_NAME_NOT_FOUND
}

/// LSA_UNICODE_STRING (Length, MaximumLength) in bytes for `units` UTF-16 code
/// units without the terminator. Length excludes the terminator, and
/// MaximumLength includes it. None if it doesn't fit in u16.
pub(crate) fn lsa_lengths(units: usize) -> Option<(u16, u16)> {
    let bytes = units.checked_mul(2)?;
    let max = bytes.checked_add(2)?;
    Some((u16::try_from(bytes).ok()?, u16::try_from(max).ok()?))
}

/// `Se` + ASCII alphanumerics + `Privilege` or `Right`, e.g. SeDebugPrivilege.
/// Anything else is refused before reaching LSA.
pub(crate) fn is_right_name(s: &str) -> bool {
    if !s.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return false;
    }
    let Some(rest) = s.strip_prefix("Se") else {
        return false;
    };
    let middle = rest
        .strip_suffix("Privilege")
        .or_else(|| rest.strip_suffix("Right"));
    matches!(middle, Some(m) if m.bytes().next().is_some_and(|b| b.is_ascii_uppercase()))
}

/// LookupAccountSidW's error is ERROR_NONE_MAPPED (in HRESULT or raw form).
pub(crate) fn lookup_error_is_unmapped(hresult: i32) -> bool {
    super::private_dir::win32_code_of(hresult) == ERROR_NONE_MAPPED
}

#[cfg(windows)]
pub(crate) mod win32 {
    use std::ffi::c_void;

    use windows::Win32::Foundation::NTSTATUS;
    use windows::Win32::Security::Authentication::Identity::{
        LSA_ENUMERATION_INFORMATION, LSA_HANDLE, LSA_OBJECT_ATTRIBUTES, LSA_UNICODE_STRING,
        LsaAddAccountRights, LsaClose, LsaEnumerateAccountsWithUserRight, LsaFreeMemory,
        LsaNtStatusToWinError, LsaOpenPolicy, LsaQueryInformationPolicy, LsaRemoveAccountRights,
        POLICY_ACCOUNT_DOMAIN_INFO, POLICY_CREATE_ACCOUNT, POLICY_LOOKUP_NAMES,
        POLICY_VIEW_LOCAL_INFORMATION, PolicyAccountDomainInformation,
    };
    use windows::Win32::Security::Authorization::ConvertStringSidToSidW;
    use windows::Win32::Security::{LookupAccountSidW, PSID, SID_NAME_USE};
    use windows::core::{PCWSTR, PWSTR};

    use crate::native::private_dir::win32::{LocalBox, sid_string, token_user_sid};
    use crate::native::to_wide;

    struct Policy(LSA_HANDLE);
    impl Drop for Policy {
        fn drop(&mut self) {
            // SAFETY: the handle came from a successful LsaOpenPolicy and is closed once.
            unsafe {
                let _ = LsaClose(self.0);
            }
        }
    }

    /// Memory allocated by LSA, freed with LsaFreeMemory.
    struct LsaBuffer(*mut c_void);
    impl Drop for LsaBuffer {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: the pointer was allocated by LSA for us and is freed once.
                unsafe {
                    let _ = LsaFreeMemory(Some(self.0 as *const c_void));
                }
            }
        }
    }

    fn nt_error(what: &str, status: NTSTATUS) -> String {
        // SAFETY: a pure status conversion.
        let code = unsafe { LsaNtStatusToWinError(status) };
        format!("{what}: {}", std::io::Error::from_raw_os_error(code as i32))
    }

    fn open(access: i32) -> Result<Policy, String> {
        let mut handle = LSA_HANDLE::default();
        let attrs = LSA_OBJECT_ATTRIBUTES::default();
        // SAFETY: `attrs` is zeroed as MSDN requires and `handle` is a valid out pointer.
        let status = unsafe { LsaOpenPolicy(None, &attrs, access as u32, &mut handle) };
        if status.0 != super::STATUS_SUCCESS {
            return Err(nt_error("LsaOpenPolicy", status));
        }
        Ok(Policy(handle))
    }

    /// Owns the UTF-16 buffer an LSA_UNICODE_STRING points at.
    struct LsaStr {
        wide: Vec<u16>,
        len: u16,
        max: u16,
    }
    impl LsaStr {
        fn new(s: &str) -> Result<LsaStr, String> {
            let wide = to_wide(s);
            let (len, max) = super::lsa_lengths(wide.len() - 1)
                .ok_or_else(|| format!("{s} is too long for an LSA string"))?;
            Ok(LsaStr { wide, len, max })
        }
        fn get(&self) -> LSA_UNICODE_STRING {
            LSA_UNICODE_STRING {
                Length: self.len,
                MaximumLength: self.max,
                Buffer: PWSTR(self.wide.as_ptr() as *mut u16),
            }
        }
    }

    fn sid_from_string(sid: &str) -> Result<(PSID, LocalBox), String> {
        if !crate::native::private_dir::is_sid_string(sid) {
            return Err(format!("{sid} is not a SID string"));
        }
        let wide = to_wide(sid);
        let mut psid = PSID::default();
        // SAFETY: `wide` is NUL-terminated and `psid` is a valid out pointer.
        unsafe { ConvertStringSidToSidW(PCWSTR(wide.as_ptr()), &mut psid) }
            .map_err(|e| format!("ConvertStringSidToSidW({sid}): {e}"))?;
        let guard = LocalBox(psid.0);
        Ok((psid, guard))
    }

    pub(crate) fn holders(right: &str) -> Option<Vec<String>> {
        if !super::is_right_name(right) {
            return None;
        }
        let name = LsaStr::new(right).ok()?;
        let policy = open(POLICY_LOOKUP_NAMES | POLICY_VIEW_LOCAL_INFORMATION).ok()?;
        let us = name.get();
        let mut buf: *mut c_void = std::ptr::null_mut();
        let mut count = 0u32;
        // SAFETY: `us` points into `name`, alive for the call; the out pointers are valid.
        let status =
            unsafe { LsaEnumerateAccountsWithUserRight(policy.0, Some(&us), &mut buf, &mut count) };
        // Before looking at the status, so the buffer is freed on every path.
        let _buf = LsaBuffer(buf);
        if !super::enumerate_status(status.0)? || count == 0 {
            return Some(Vec::new());
        }
        if buf.is_null() {
            return None;
        }
        // SAFETY: on success `buf` holds `count` LSA_ENUMERATION_INFORMATION entries.
        let entries = unsafe {
            std::slice::from_raw_parts(buf as *const LSA_ENUMERATION_INFORMATION, count as usize)
        };
        let mut out = Vec::with_capacity(entries.len());
        for e in entries {
            // A partial list must not pass for the full one.
            out.push(sid_string(e.Sid).ok()?);
        }
        Some(out)
    }

    pub(crate) fn lookup(sid: &str) -> Result<Option<(String, i32)>, String> {
        let (psid, _guard) = sid_from_string(sid)?;
        let (mut n, mut d) = (0u32, 0u32);
        let mut use_ = SID_NAME_USE::default();
        // SAFETY: a size query with no buffers; the expected failure is ERROR_INSUFFICIENT_BUFFER.
        let first = unsafe {
            LookupAccountSidW(PCWSTR::null(), psid, None, &mut n, None, &mut d, &mut use_)
        };
        match first {
            Err(e) if super::lookup_error_is_unmapped(e.code().0) => return Ok(None),
            Err(_) if n > 0 => {}
            _ => return Err(format!("could not size the account name for {sid}")),
        }
        let mut name = vec![0u16; n as usize];
        let mut domain = vec![0u16; d.max(1) as usize];
        // Pass sizes that always match the buffers.
        n = name.len() as u32;
        d = domain.len() as u32;
        // SAFETY: both buffers are at least as long as the sizes the first call reported.
        let second = unsafe {
            LookupAccountSidW(
                PCWSTR::null(),
                psid,
                Some(PWSTR(name.as_mut_ptr())),
                &mut n,
                Some(PWSTR(domain.as_mut_ptr())),
                &mut d,
                &mut use_,
            )
        };
        match second {
            Err(e) if super::lookup_error_is_unmapped(e.code().0) => return Ok(None),
            Err(e) => return Err(e.to_string()),
            Ok(()) => {}
        }
        // Cut at the first NUL: MSDN documents the returned lengths only on failure.
        let cut = |b: &[u16]| {
            String::from_utf16_lossy(&b[..b.iter().position(|&c| c == 0).unwrap_or(b.len())])
        };
        let name = cut(&name);
        let domain = cut(&domain);
        let account = if domain.is_empty() {
            name
        } else {
            format!("{domain}\\{name}")
        };
        Ok(Some((account, use_.0)))
    }

    pub(crate) fn add(right: &str, sid: &str) -> Result<(), String> {
        if !super::is_right_name(right) {
            return Err(format!("{right} is not a user right name"));
        }
        let (psid, _guard) = sid_from_string(sid)?;
        let name = LsaStr::new(right)?;
        let us = name.get();
        let policy = open(POLICY_LOOKUP_NAMES | POLICY_CREATE_ACCOUNT)?;
        // SAFETY: `psid` is held alive by `_guard` and `us` points into `name`.
        let status = unsafe { LsaAddAccountRights(policy.0, psid, std::slice::from_ref(&us)) };
        if status.0 == super::STATUS_SUCCESS {
            Ok(())
        } else {
            Err(nt_error(
                &format!("LsaAddAccountRights({right}, {sid})"),
                status,
            ))
        }
    }

    pub(crate) fn remove(right: &str, sid: &str) -> Result<(), String> {
        if !super::is_right_name(right) {
            return Err(format!("{right} is not a user right name"));
        }
        let (psid, _guard) = sid_from_string(sid)?;
        let name = LsaStr::new(right)?;
        let us = name.get();
        let policy = open(POLICY_LOOKUP_NAMES)?;
        // SAFETY: as in `add`. `allrights` stays false: true would delete the account object.
        let status = unsafe {
            LsaRemoveAccountRights(policy.0, psid, false, Some(std::slice::from_ref(&us)))
        };
        if super::remove_status_ok(status.0) {
            Ok(())
        } else {
            Err(nt_error(
                &format!("LsaRemoveAccountRights({right}, {sid})"),
                status,
            ))
        }
    }

    /// This machine's account-domain SID (the machine SID, or the AD domain's
    /// on a domain controller). `None` on any failure, which callers treat as
    /// "unknown", never as a match.
    pub(crate) fn account_domain_sid() -> Option<String> {
        let policy = open(POLICY_VIEW_LOCAL_INFORMATION).ok()?;
        let mut buf: *mut c_void = std::ptr::null_mut();
        // SAFETY: `buf` is a valid out pointer; LSA allocates the result.
        let status = unsafe {
            LsaQueryInformationPolicy(policy.0, PolicyAccountDomainInformation, &mut buf)
        };
        let _buf = LsaBuffer(buf);
        if status.0 != super::STATUS_SUCCESS || buf.is_null() {
            return None;
        }
        // SAFETY: on success `buf` is a POLICY_ACCOUNT_DOMAIN_INFO, alive until `_buf` drops.
        let sid = unsafe { (*(buf as *const POLICY_ACCOUNT_DOMAIN_INFO)).DomainSid };
        if sid.0.is_null() {
            return None;
        }
        sid_string(sid).ok()
    }

    pub(crate) fn running_account_sid() -> Option<String> {
        token_user_sid().ok()
    }
}

#[cfg(windows)]
pub(crate) use win32::{account_domain_sid, add, holders, lookup, remove, running_account_sid};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_more_entries_means_an_empty_right_not_a_failure() {
        assert_eq!(enumerate_status(0x8000_001Au32 as i32), Some(false));
        assert_eq!(enumerate_status(0), Some(true));
    }

    #[test]
    fn any_other_enumerate_status_is_a_failed_read() {
        for s in [0xC000_0022u32, 0xC000_0060, 0xC000_0034] {
            assert_eq!(enumerate_status(s as i32), None);
        }
    }

    #[test]
    fn removing_from_an_account_with_no_rights_object_is_success() {
        assert!(remove_status_ok(0));
        assert!(remove_status_ok(0xC000_0034u32 as i32));
    }

    #[test]
    fn other_remove_statuses_are_failures() {
        assert!(!remove_status_ok(0xC000_0022u32 as i32));
        assert!(!remove_status_ok(0xC000_0060u32 as i32));
    }

    #[test]
    fn lsa_lengths_count_bytes_without_the_terminator() {
        assert_eq!(lsa_lengths(16), Some((32, 34)));
        assert_eq!(lsa_lengths(0), Some((0, 2)));
    }

    #[test]
    fn a_string_too_long_for_an_lsa_string_is_refused() {
        assert_eq!(lsa_lengths(32767), None);
        assert_eq!(lsa_lengths(32766), Some((65532, 65534)));
    }

    #[test]
    fn only_privilege_and_logon_right_constants_are_accepted() {
        for ok in [
            "SeDebugPrivilege",
            "SeInteractiveLogonRight",
            "SeDenyRemoteInteractiveLogonRight",
        ] {
            assert!(is_right_name(ok), "{ok}");
        }
        for bad in [
            "",
            "Se",
            "SePrivilege",
            "seDebugPrivilege",
            "SeDebug Privilege",
            "SeDebugPrivilege\0",
            "DebugPrivilege",
            "SeDebug",
        ] {
            assert!(!is_right_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn an_unmapped_sid_lookup_is_an_orphan_and_other_errors_are_not() {
        assert!(lookup_error_is_unmapped(0x8007_0534u32 as i32));
        assert!(lookup_error_is_unmapped(1332));
        assert!(!lookup_error_is_unmapped(0x8007_0005u32 as i32));
        assert!(!lookup_error_is_unmapped(0x8007_007Au32 as i32));
    }
}
