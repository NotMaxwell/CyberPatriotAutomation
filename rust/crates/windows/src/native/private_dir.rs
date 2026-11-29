// =============================================================================
// PinnacleCyPat - Owner-only private temp directory (Windows guard)
// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0
// =============================================================================
//! The Windows half of `pinnacle_core::private_temp`: create the run's temp
//! directory with an owner-only, protected access list, and prove it still has
//! one before each use.
//!
//! `%TEMP%` is `C:\Windows\Temp` under SYSTEM, where ordinary users can create
//! entries in subfolders, and an unpredictable name alone is not access
//! control. This is the owner-only DACL that C3 and P5 deferred.
//!
//! The decisions (which SID, which access list counts as private, how an
//! HRESULT maps to an OS error) are plain Rust so Linux CI tests them. Only the
//! `win32` submodule calls Windows.

pub(crate) const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
#[cfg(test)]
pub(crate) const OBJECT_INHERIT_ACE: u8 = 0x01;
#[cfg(test)]
pub(crate) const CONTAINER_INHERIT_ACE: u8 = 0x02;
pub(crate) const INHERIT_ONLY_ACE: u8 = 0x08;
/// What SDDL `FA` stores.
pub(crate) const FILE_ALL_ACCESS: u32 = 0x001F_01FF;

/// One access-control entry as `verify` read it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Ace {
    pub kind: u8,
    pub flags: u8,
    pub mask: u32,
    /// Only read for ACCESS_ALLOWED; `None` otherwise.
    pub sid: Option<String>,
}

/// A directory's owner and DACL as string SIDs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DirSecurity {
    /// `None`: the descriptor names no owner.
    pub owner: Option<String>,
    /// `None`: no DACL at all, which grants every account full access.
    pub dacl: Option<Vec<Ace>>,
    pub dacl_protected: bool,
}

/// `S-1-` then dash-separated decimal groups, nothing else, so the SID can be
/// pasted into SDDL without injecting entries.
pub(crate) fn is_sid_string(s: &str) -> bool {
    match s.strip_prefix("S-1-") {
        Some(rest) => {
            !rest.is_empty()
                && rest
                    .split('-')
                    .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        }
        None => false,
    }
}

/// Owner = the account, DACL protected (nothing inherited from the temp
/// folder), full access for the account only, inherited by the files in it.
pub(crate) fn owner_only_sddl(user_sid: &str) -> Option<String> {
    is_sid_string(user_sid).then(|| format!("O:{user_sid}D:P(A;OICI;FA;;;{user_sid})"))
}

/// `Ok` only if nobody but `user_sid` can use the directory, and it can.
pub(crate) fn check_owner_only(user_sid: &str, sec: &DirSecurity) -> Result<(), String> {
    if sec.owner.as_deref() != Some(user_sid) {
        return Err(format!(
            "it is owned by {}, not by this account ({user_sid})",
            sec.owner.as_deref().unwrap_or("nobody")
        ));
    }
    let Some(dacl) = &sec.dacl else {
        return Err("it has no access list, so every account has full access".to_string());
    };
    if !sec.dacl_protected {
        return Err("it inherits entries from its parent folder".to_string());
    }
    for ace in dacl {
        if ace.kind != ACCESS_ALLOWED_ACE_TYPE {
            return Err(format!(
                "it has an access entry of type {}, which this run never writes",
                ace.kind
            ));
        }
        if ace.sid.as_deref() != Some(user_sid) {
            return Err(format!(
                "it grants access to {}",
                ace.sid.as_deref().unwrap_or("an unreadable SID")
            ));
        }
    }
    let full = dacl
        .iter()
        .any(|a| a.flags & INHERIT_ONLY_ACE == 0 && a.mask & FILE_ALL_ACCESS == FILE_ALL_ACCESS);
    if !full {
        return Err("it does not give this account full access to the folder itself".to_string());
    }
    Ok(())
}

/// A `windows::core::Error` code as the OS error it wraps.
pub(crate) fn win32_code_of(hresult: i32) -> i32 {
    if (hresult as u32) & 0xFFFF_0000 == 0x8007_0000 {
        hresult & 0xFFFF
    } else {
        hresult
    }
}

#[cfg(windows)]
pub(crate) mod win32 {
    use std::ffi::c_void;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    use windows::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, HANDLE, HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
        DACL_SECURITY_INFORMATION, GetAce, GetAclInformation, GetSecurityDescriptorControl,
        GetTokenInformation, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
        SE_DACL_PRESENT, SE_DACL_PROTECTED, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
        TokenUser,
    };
    use windows::Win32::Storage::FileSystem::CreateDirectoryW;
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    use windows::core::{PCWSTR, PWSTR};

    use super::{Ace, DirSecurity};

    /// Keep the code Windows reported, so `ERROR_ALREADY_EXISTS` stays
    /// `ErrorKind::AlreadyExists` (the HRESULT form would not).
    fn io_error(e: windows::core::Error) -> io::Error {
        io::Error::from_raw_os_error(super::win32_code_of(e.code().0))
    }

    struct Token(HANDLE);
    impl Drop for Token {
        fn drop(&mut self) {
            // SAFETY: the handle came from OpenProcessToken and is closed once.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }

    /// Memory Windows allocated with LocalAlloc. Also used by `native::user_rights`.
    pub(crate) struct LocalBox(pub(crate) *mut c_void);
    impl Drop for LocalBox {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: the pointer was allocated by Windows for us and is freed once.
                unsafe {
                    LocalFree(Some(HLOCAL(self.0)));
                }
            }
        }
    }

    fn wide_path(p: &Path) -> Vec<u16> {
        p.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    /// Also used by `native::user_rights`.
    pub(crate) fn sid_string(sid: PSID) -> io::Result<String> {
        let mut s = PWSTR::null();
        // SAFETY: `sid` points at a valid SID owned by a live buffer in the caller.
        unsafe { ConvertSidToStringSidW(sid, &mut s) }.map_err(io_error)?;
        let _free = LocalBox(s.0.cast());
        // SAFETY: on success `s` is a null-terminated UTF-16 string, freed by `_free` after this.
        unsafe { crate::native::from_wide(s.0) }
            .ok_or_else(|| io::Error::other("a SID had no string form"))
    }

    /// Also used by `native::user_rights`.
    pub(crate) fn token_user_sid() -> io::Result<String> {
        let mut raw = HANDLE::default();
        // SAFETY: `raw` is a valid out pointer; the pseudo-handle needs no closing.
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) }
            .map_err(io_error)?;
        let token = Token(raw);
        let mut len = 0u32;
        // SAFETY: a size query with no buffer; the expected failure is ERROR_INSUFFICIENT_BUFFER.
        let _ = unsafe { GetTokenInformation(token.0, TokenUser, None, 0, &mut len) };
        if len == 0 {
            return Err(io::Error::other("could not size the process token's user"));
        }
        // u64 elements keep the buffer 8-byte aligned for TOKEN_USER.
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        // SAFETY: `buf` is at least `len` bytes, as the size query reported.
        unsafe {
            GetTokenInformation(
                token.0,
                TokenUser,
                Some(buf.as_mut_ptr().cast()),
                len,
                &mut len,
            )
        }
        .map_err(io_error)?;
        // SAFETY: the buffer now holds a TOKEN_USER whose SID points inside it.
        sid_string(unsafe { (*(buf.as_ptr() as *const TOKEN_USER)).User.Sid })
    }

    /// Makes only the last component; CreateDirectoryW is non-recursive and
    /// fails on any existing entry, links included, which is the same contract
    /// as `DirGuard::STD.create`.
    pub(crate) fn create(path: &Path) -> io::Result<()> {
        let user = token_user_sid()?;
        let sddl = super::owner_only_sddl(&user)
            .ok_or_else(|| io::Error::other("the process token's SID is not a SID string"))?;
        let wide_sddl: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: `wide_sddl` is null-terminated and outlives the call.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(wide_sddl.as_ptr()),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
        }
        .map_err(io_error)?;
        let sd = LocalBox(sd.0);
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: false.into(),
        };
        let wide = wide_path(path);
        // SAFETY: `wide` is null-terminated; `sa` and the descriptor it points at outlive the call.
        unsafe { CreateDirectoryW(PCWSTR(wide.as_ptr()), Some(&sa)) }.map_err(io_error)
    }

    pub(crate) fn verify(path: &Path) -> io::Result<()> {
        let user = token_user_sid()?;
        let sec = read_security(path)?;
        super::check_owner_only(&user, &sec).map_err(io::Error::other)
    }

    fn read_security(path: &Path) -> io::Result<DirSecurity> {
        let wide = wide_path(path);
        let mut owner = PSID::default();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: `wide` is null-terminated; the out pointers are valid locals.
        let err = unsafe {
            GetNamedSecurityInfoW(
                PCWSTR(wide.as_ptr()),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                Some(&mut owner),
                None,
                Some(&mut dacl),
                None,
                &mut sd,
            )
        };
        if err != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(err.0 as i32));
        }
        // `owner` and `dacl` point into this allocation, so it must outlive them.
        let _sd_box = LocalBox(sd.0);

        let mut control = 0u16;
        let mut rev = 0u32;
        // SAFETY: `sd` is the live descriptor just returned.
        unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut rev) }.map_err(io_error)?;
        let owner = if owner.0.is_null() {
            None
        } else {
            Some(sid_string(owner)?)
        };
        let dacl_protected = control & SE_DACL_PROTECTED.0 != 0;
        if control & SE_DACL_PRESENT.0 == 0 || dacl.is_null() {
            return Ok(DirSecurity {
                owner,
                dacl: None,
                dacl_protected,
            });
        }
        let mut info = ACL_SIZE_INFORMATION::default();
        // SAFETY: `dacl` points into `_sd_box`; `info` is the size the call is told.
        unsafe {
            GetAclInformation(
                dacl,
                (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
                size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
        }
        .map_err(io_error)?;
        let mut aces = Vec::new();
        for i in 0..info.AceCount {
            let mut p: *mut c_void = std::ptr::null_mut();
            // SAFETY: `i` is below the ACE count; `p` receives a pointer into the ACL.
            unsafe { GetAce(dacl, i, &mut p) }.map_err(io_error)?;
            // SAFETY: every ACE starts with an ACE_HEADER.
            let header = unsafe { &*(p as *const ACE_HEADER) };
            if header.AceType == super::ACCESS_ALLOWED_ACE_TYPE {
                let ace = p as *const ACCESS_ALLOWED_ACE;
                // SAFETY: type 0 is an ACCESS_ALLOWED_ACE, whose SID starts at SidStart.
                let (mask, sid) = unsafe {
                    (
                        (*ace).Mask,
                        sid_string(PSID((&raw const (*ace).SidStart) as *mut c_void))?,
                    )
                };
                aces.push(Ace {
                    kind: header.AceType,
                    flags: header.AceFlags,
                    mask,
                    sid: Some(sid),
                });
            } else {
                aces.push(Ace {
                    kind: header.AceType,
                    flags: header.AceFlags,
                    mask: 0,
                    sid: None,
                });
            }
        }
        Ok(DirSecurity {
            owner,
            dacl: Some(aces),
            dacl_protected,
        })
    }
}

#[cfg(windows)]
pub(crate) use win32::{create, verify};

#[cfg(test)]
mod tests {
    use super::*;

    fn ours(sid: &str) -> DirSecurity {
        DirSecurity {
            owner: Some(sid.to_string()),
            dacl: Some(vec![Ace {
                kind: ACCESS_ALLOWED_ACE_TYPE,
                flags: OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
                mask: FILE_ALL_ACCESS,
                sid: Some(sid.to_string()),
            }]),
            dacl_protected: true,
        }
    }

    const ADMIN: &str = "S-1-5-21-1-2-3-1001";

    #[test]
    fn the_sddl_makes_the_account_owner_and_sole_grantee() {
        assert_eq!(
            owner_only_sddl("S-1-5-18").as_deref(),
            Some("O:S-1-5-18D:P(A;OICI;FA;;;S-1-5-18)")
        );
        assert_eq!(
            owner_only_sddl(ADMIN).as_deref(),
            Some("O:S-1-5-21-1-2-3-1001D:P(A;OICI;FA;;;S-1-5-21-1-2-3-1001)")
        );
    }

    #[test]
    fn the_sddl_refuses_anything_that_is_not_a_sid() {
        for bad in [
            "",
            "S-1-",
            "WD",
            "s-1-5-18",
            "S-1-5--18",
            "S-1-5-18-",
            "S-1-5-18)(A;;FA;;;WD",
            "S-1-5-18 ",
        ] {
            assert_eq!(owner_only_sddl(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_access_list_the_sddl_describes_passes() {
        for sid in ["S-1-5-18", ADMIN] {
            assert_eq!(check_owner_only(sid, &ours(sid)), Ok(()));
        }
    }

    #[test]
    fn a_dir_owned_by_administrators_or_nobody_is_refused() {
        let mut sec = ours(ADMIN);
        sec.owner = Some("S-1-5-32-544".to_string());
        let e = check_owner_only(ADMIN, &sec).unwrap_err();
        assert!(e.contains("S-1-5-32-544"), "{e}");
        sec.owner = None;
        let e = check_owner_only(ADMIN, &sec).unwrap_err();
        assert!(e.contains("nobody"), "{e}");
    }

    #[test]
    fn a_dir_with_no_access_list_is_refused() {
        let mut sec = ours(ADMIN);
        sec.dacl = None;
        assert!(check_owner_only(ADMIN, &sec).is_err());
    }

    #[test]
    fn a_dir_that_inherits_from_its_parent_is_refused() {
        let mut sec = ours(ADMIN);
        sec.dacl_protected = false;
        assert!(check_owner_only(ADMIN, &sec).is_err());
    }

    #[test]
    fn an_entry_for_another_account_is_refused() {
        let mut sec = ours(ADMIN);
        let mut users = sec.dacl.as_ref().unwrap()[0].clone();
        users.sid = Some("S-1-5-32-545".to_string());
        sec.dacl.as_mut().unwrap().push(users);
        let e = check_owner_only(ADMIN, &sec).unwrap_err();
        assert!(e.contains("S-1-5-32-545"), "{e}");
    }

    #[test]
    fn an_entry_of_another_type_is_refused() {
        for kind in [1u8, 5u8] {
            let mut sec = ours(ADMIN);
            sec.dacl.as_mut().unwrap().push(Ace {
                kind,
                flags: 0,
                mask: 0,
                sid: None,
            });
            assert!(check_owner_only(ADMIN, &sec).is_err(), "type {kind}");
        }
    }

    #[test]
    fn an_access_list_that_does_not_let_the_account_use_the_dir_is_refused() {
        let mut empty = ours(ADMIN);
        empty.dacl = Some(vec![]);
        let mut inherit_only = ours(ADMIN);
        inherit_only.dacl.as_mut().unwrap()[0].flags |= INHERIT_ONLY_ACE;
        let mut read_only = ours(ADMIN);
        read_only.dacl.as_mut().unwrap()[0].mask = 0x0012_0089;
        for sec in [empty, inherit_only, read_only] {
            assert!(check_owner_only(ADMIN, &sec).is_err());
        }
    }

    #[test]
    fn a_win32_error_inside_an_hresult_keeps_its_os_code() {
        assert_eq!(win32_code_of(0x8007_00B7u32 as i32), 183);
        assert_eq!(win32_code_of(0x8007_0005u32 as i32), 5);
        assert_eq!(win32_code_of(0x8000_4005u32 as i32), 0x8000_4005u32 as i32);
    }
}
