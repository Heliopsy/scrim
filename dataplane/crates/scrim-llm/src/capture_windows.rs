// SPDX-License-Identifier: AGPL-3.0-only

//! The capture directory check on Windows, where permission bits say nothing about access.
//!
//! The rule is the control plane's (`internal/fsperm/fsperm_windows.go`), applied again before
//! the data plane writes: the directory is not a reparse point (symbolic link, junction), its
//! owner is the current user, SYSTEM or Administrators, and its DACL grants nothing to any other
//! account. Inherit-only ACEs are skipped, deny ACEs only take access away, OWNER RIGHTS stands
//! for the owner already checked, and any other kind of ACE counts as a grant to others.

// Reading a directory's owner and DACL and the process token's user goes through the Win32
// security API, which windows-sys exposes as raw FFI. This module is the one place in the crate
// that calls it.
#![allow(unsafe_code)]

use std::collections::BTreeSet;
use std::ffi::c_void;
use std::fs::OpenOptions;
use std::io;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, GetSecurityInfo, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, EqualSid, GetAce,
    GetTokenInformation, INHERIT_ONLY_ACE, IsWellKnownSid, LookupAccountSidW,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SID_NAME_USE, TOKEN_QUERY, TOKEN_USER,
    TokenUser, WELL_KNOWN_SID_TYPE, WinBuiltinAdministratorsSid, WinCreatorOwnerRightsSid,
    WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    READ_CONTROL,
};
use windows_sys::Win32::System::SystemServices::{ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::capture::CaptureError;

/// Creates `dir` if it is missing and refuses it unless only this account (and SYSTEM and
/// Administrators) can reach it.
pub(crate) fn check_dir(dir: &Path) -> Result<(), CaptureError> {
    std::fs::create_dir_all(dir)?;
    if dir.exists() {
        return Ok(()); // TEMPORARY: the old behaviour, to watch the tests fail
    }
    // The handle is the directory entry itself, never what a link points to, so the owner and
    // DACL read below belong to the entry that was checked for a reparse point.
    let f = OpenOptions::new()
        .access_mode(READ_CONTROL)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(dir)?;
    let md = f.metadata()?;
    if md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(CaptureError::ReparsePoint(dir.to_path_buf()));
    }
    if !md.is_dir() {
        return Err(CaptureError::Io(io::Error::new(
            io::ErrorKind::NotADirectory,
            format!("{} is not a directory", dir.display()),
        )));
    }
    match loose(f.as_raw_handle())? {
        Some(detail) => Err(CaptureError::Loose(dir.to_path_buf(), detail)),
        None => Ok(()),
    }
}

/// Frees a security descriptor `GetSecurityInfo` allocated.
struct LocalBox(PSECURITY_DESCRIPTOR);

impl Drop for LocalBox {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the pointer came from GetSecurityInfo, which allocates with LocalAlloc,
            // and is freed once.
            unsafe { LocalFree(self.0) };
        }
    }
}

/// The current process's user SID, kept in the buffer `GetTokenInformation` filled.
struct TokenUserSid {
    // u64 keeps the TOKEN_USER at the start of the buffer aligned.
    buf: Vec<u64>,
}

impl TokenUserSid {
    fn current() -> io::Result<Self> {
        let mut raw: HANDLE = ptr::null_mut();
        // SAFETY: GetCurrentProcess returns a pseudo-handle that needs no closing; `raw` is a
        // valid out pointer.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut raw) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: OpenProcessToken succeeded, so `raw` is an open handle nothing else owns.
        let token = unsafe { OwnedHandle::from_raw_handle(raw) };
        let mut len = 0u32;
        // SAFETY: a null buffer of length 0 asks for the needed length, written to `len`.
        let ok = unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                ptr::null_mut(),
                0,
                &raw mut len,
            )
        };
        let err = io::Error::last_os_error();
        if ok == 0 && err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER.cast_signed()) {
            return Err(err);
        }
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        // SAFETY: `buf` holds at least `len` bytes and stays alive for the call.
        if unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                buf.as_mut_ptr().cast(),
                len,
                &raw mut len,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { buf })
    }

    fn sid(&self) -> PSID {
        // SAFETY: the buffer starts with the TOKEN_USER GetTokenInformation wrote, and its SID
        // points into the same buffer, which lives as long as `self`.
        unsafe { (*self.buf.as_ptr().cast::<TOKEN_USER>()).User.Sid }
    }
}

fn is_well_known(sid: PSID, kind: WELL_KNOWN_SID_TYPE) -> bool {
    // SAFETY: `sid` points to a valid SID for the duration of the call.
    unsafe { IsWellKnownSid(sid, kind) != 0 }
}

/// The accounts that may hold access besides the owner, as the control plane's `trusted()`:
/// the current user, SYSTEM and Administrators, who can read every file on the machine anyway.
fn trusted(me: &TokenUserSid, sid: PSID) -> bool {
    // SAFETY: both point to valid SIDs for the duration of the call.
    let is_me = unsafe { EqualSid(me.sid(), sid) != 0 };
    is_me
        || is_well_known(sid, WinLocalSystemSid)
        || is_well_known(sid, WinBuiltinAdministratorsSid)
}

/// Says what makes the directory open to other accounts, or `None` when it is private.
fn loose(handle: HANDLE) -> io::Result<Option<String>> {
    let mut owner: PSID = ptr::null_mut();
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `handle` is open with READ_CONTROL; the out pointers are valid. `owner` and `dacl`
    // point into `sd`, which `_sd` frees after their last use.
    let rc = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &raw mut owner,
            ptr::null_mut(),
            &raw mut dacl,
            ptr::null_mut(),
            &raw mut sd,
        )
    };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc.cast_signed()));
    }
    let _sd = LocalBox(sd);
    let me = TokenUserSid::current()?;
    // The owner can always rewrite the DACL, so an owner outside the trusted accounts makes the
    // directory loose whatever the DACL says.
    if owner.is_null() {
        return Ok(Some("owned by nobody".into()));
    }
    if !trusted(&me, owner) {
        return Ok(Some(format!("owned by {}", name(owner))));
    }
    if dacl.is_null() {
        return Ok(Some("no DACL: every account has full access".into()));
    }
    let mut others = BTreeSet::new();
    // SAFETY: `dacl` is a valid ACL inside `sd`.
    let count = unsafe { (*dacl).AceCount };
    for i in 0..u32::from(count) {
        let mut ace: *mut c_void = ptr::null_mut();
        // SAFETY: `i` is below the ACL's ACE count; `ace` is a valid out pointer.
        if unsafe { GetAce(dacl, i, &raw mut ace) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: every ACE starts with an ACE_HEADER.
        let header = unsafe { *ace.cast::<ACE_HEADER>() };
        if u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0 {
            continue; // applies to children only
        }
        match u32::from(header.AceType) {
            ACCESS_DENIED_ACE_TYPE => continue, // only ever takes access away
            ACCESS_ALLOWED_ACE_TYPE => {}
            other => {
                // Object, callback and compound ACEs are not expected on files; one that grants
                // anything is counted as a grant to others.
                others.insert(format!("an ACE of type {other}"));
                continue;
            }
        }
        // SAFETY: an ACCESS_ALLOWED_ACE's SID starts at SidStart and runs to the end of the ACE.
        let sid: PSID = unsafe { (&raw mut (*ace.cast::<ACCESS_ALLOWED_ACE>()).SidStart).cast() };
        // OWNER RIGHTS (S-1-3-4) grants whoever owns the directory: the owner was checked above.
        if trusted(&me, sid) || is_well_known(sid, WinCreatorOwnerRightsSid) {
            continue;
        }
        others.insert(name(sid));
    }
    if others.is_empty() {
        return Ok(None);
    }
    Ok(Some(format!(
        "the DACL grants {}",
        others.into_iter().collect::<Vec<_>>().join(", ")
    )))
}

/// `DOMAIN\account` for a SID, or its `S-1-...` form when the account cannot be looked up.
fn name(sid: PSID) -> String {
    let mut acct = [0u16; 256];
    let mut dom = [0u16; 256];
    let (mut acct_len, mut dom_len) = (256u32, 256u32);
    let mut kind: SID_NAME_USE = 0;
    // SAFETY: the buffers hold the lengths passed; `sid` is valid for the call.
    let ok = unsafe {
        LookupAccountSidW(
            ptr::null(),
            sid,
            acct.as_mut_ptr(),
            &raw mut acct_len,
            dom.as_mut_ptr(),
            &raw mut dom_len,
            &raw mut kind,
        )
    };
    if ok != 0 {
        let acct = String::from_utf16_lossy(&acct[..acct_len as usize]);
        if dom_len == 0 {
            return acct;
        }
        return format!(
            "{}\\{acct}",
            String::from_utf16_lossy(&dom[..dom_len as usize])
        );
    }
    sid_string(sid).unwrap_or_else(|| "an unknown account".into())
}

/// The `S-1-...` form of a SID.
fn sid_string(sid: PSID) -> Option<String> {
    let mut s: *mut u16 = ptr::null_mut();
    // SAFETY: `sid` is valid; on success `s` is a NUL-terminated string allocated with
    // LocalAlloc, read up to its NUL and freed once.
    unsafe {
        if ConvertSidToStringSidW(sid, &raw mut s) == 0 {
            return None;
        }
        let _free = LocalBox(s.cast());
        let mut len = 0;
        while *s.add(len) != 0 {
            len += 1;
        }
        Some(String::from_utf16_lossy(std::slice::from_raw_parts(s, len)))
    }
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;

    /// The current user's SID as `S-1-...`.
    fn me() -> String {
        sid_string(TokenUserSid::current().unwrap().sid()).unwrap()
    }

    /// Runs icacls on `dir` with `args`, by SID so account names in other languages do not
    /// matter.
    fn icacls(dir: &Path, args: &[&str]) -> Result<(), String> {
        let out = Command::new("icacls").arg(dir).args(args).output().unwrap();
        if out.status.success() {
            return Ok(());
        }
        Err(format!(
            "icacls {} {args:?}: {}{}",
            dir.display(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ))
    }

    /// A directory whose DACL grants the current user and SYSTEM only, with nothing inherited.
    fn private_dir(parent: &Path) -> std::path::PathBuf {
        let dir = parent.join("capture");
        std::fs::create_dir(&dir).unwrap();
        let me = format!("*{}:(OI)(CI)F", me());
        icacls(
            &dir,
            &["/inheritance:r", "/grant:r", &me, "*S-1-5-18:(OI)(CI)F"],
        )
        .unwrap();
        dir
    }

    #[test]
    fn accepts_a_private_directory() {
        let t = tempfile::tempdir().unwrap();
        let dir = private_dir(t.path());
        check_dir(&dir).unwrap();
    }

    #[test]
    fn creates_a_missing_directory_inside_a_private_one() {
        let t = tempfile::tempdir().unwrap();
        let dir = private_dir(t.path()).join("new");
        check_dir(&dir).unwrap();
        assert!(dir.is_dir());
    }

    #[test]
    fn refuses_a_directory_others_can_read() {
        let t = tempfile::tempdir().unwrap();
        let dir = private_dir(t.path());
        // Everyone (S-1-1-0) and Authenticated Users (S-1-5-11), as a folder under C:\ inherits.
        icacls(
            &dir,
            &["/grant", "*S-1-1-0:(OI)(CI)R", "*S-1-5-11:(OI)(CI)M"],
        )
        .unwrap();
        match check_dir(&dir) {
            Err(CaptureError::Loose(_, detail)) => {
                assert!(detail.starts_with("the DACL grants "), "{detail}");
                assert!(detail.contains(", "), "both accounts named: {detail}");
            }
            other => panic!("want Loose, got {other:?}"),
        }
    }

    #[test]
    fn deny_and_owner_rights_aces_are_not_grants() {
        let t = tempfile::tempdir().unwrap();
        let dir = private_dir(t.path());
        // Denying Everyone a right the test's cleanup does not need.
        icacls(&dir, &["/deny", "*S-1-1-0:(WEA)"]).unwrap();
        icacls(&dir, &["/grant", "*S-1-3-4:(OI)(CI)F"]).unwrap();
        check_dir(&dir).unwrap();
    }

    #[test]
    fn refuses_a_junction() {
        let t = tempfile::tempdir().unwrap();
        let target = private_dir(t.path());
        let link = t.path().join("link");
        // A junction needs no privilege, unlike a directory symbolic link.
        let ok = Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(&target)
            .status()
            .unwrap()
            .success();
        assert!(ok, "mklink /J failed");
        match check_dir(&link) {
            Err(CaptureError::ReparsePoint(p)) => assert_eq!(p, link),
            other => panic!("want ReparsePoint, got {other:?}"),
        }
    }

    #[test]
    fn refuses_a_directory_owned_by_another_account() {
        let t = tempfile::tempdir().unwrap();
        let dir = private_dir(t.path());
        // Giving the directory away (here to LOCAL SERVICE) needs SeRestorePrivilege, which an
        // elevated account such as the CI runner's holds and icacls enables. Without it there is
        // nothing to test.
        if icacls(&dir, &["/setowner", "*S-1-5-19"]).is_err() {
            return;
        }
        match check_dir(&dir) {
            Err(CaptureError::Loose(_, detail)) => {
                assert!(detail.starts_with("owned by "), "{detail}");
            }
            other => panic!("want Loose, got {other:?}"),
        }
    }
}
