//! Single-threaded Worker binding. Default reader imports only a bounded, synchronous
//! read from the selected File. The creator explicitly returns a one-time recovery key to the local UI.
#![cfg(target_arch = "wasm32")]
use apate_core::*;
use std::{cell::RefCell, sync::Arc};
use zeroize::{Zeroize, Zeroizing};

// Read-only build: any attempt to create an archive must fail closed.
#[cfg(not(feature="web-create"))]
fn no_random(_: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}
#[cfg(not(feature="web-create"))]
getrandom::register_custom_getrandom!(no_random);
#[cfg(feature="web-create")]
mod writer;
#[cfg(feature="web-create")]
mod cover;
#[link(wasm_import_module = "host")]
extern "C" {
    fn file_read(offset: u64, ptr: *mut u8, length: u32) -> i32;
}
struct BrowserFile(u64);
impl RandomReadAt for BrowserFile {
    fn len(&self) -> u64 {
        self.0
    }
    fn read_exact_at(&self, offset: u64, out: &mut [u8]) -> Result<(), ApateError> {
        if offset
            .checked_add(out.len() as u64)
            .map_or(true, |end| end > self.0)
        {
            return Err(ApateError::corrupt("read_range", "read exceeds input"));
        }
        // The import writes synchronously into this exact slice and never retains it.
        if unsafe { file_read(offset, out.as_mut_ptr(), out.len() as u32) } != 0 {
            out.zeroize();
            return Err(ApateError::io("file_read", "could not read this file"));
        }
        Ok(())
    }
}
fn payload(len: u64, cancel: &CancelToken) -> Result<Arc<dyn RandomReadAt>, ApateError> {
    let source = Arc::new(BrowserFile(len));
    #[cfg(feature = "covers")]
    return apate_mp4::lf::payload(source, &budget(), cancel);
    #[cfg(not(feature = "covers"))]
    {
        cancel.check()?;
        Ok(source)
    }
}
#[derive(Default)]
struct State {
    secret: Zeroizing<Vec<u8>>,
    session: Option<SessionHandle>,
    result: Zeroizing<Vec<u8>>,
}
thread_local! {static STATE: RefCell<State> = RefCell::new(State::default());}
type Answer = Result<(), ApateError>;
fn run(f: impl FnOnce(&mut State) -> Answer) -> i32 {
    STATE.with(|cell| {
        let mut s = cell.borrow_mut();
        s.result.zeroize();
        let r = f(&mut s);
        s.secret.zeroize();
        if let Err(e) = r {
            s.result.zeroize();
            e.code.as_exit_code()
        } else {
            0
        }
    })
}
#[no_mangle]
pub extern "C" fn input(n: u32) -> *mut u8 {
    STATE.with(|cell| {
        let mut s = cell.borrow_mut();
        s.secret.zeroize();
        if n == 0 || n > 4096 {
            return std::ptr::null_mut();
        }
        s.secret.resize(n as usize, 0);
        s.secret.as_mut_ptr()
    })
}
#[no_mangle]
pub extern "C" fn output() -> *const u8 {
    STATE.with(|s| s.borrow().result.as_ptr())
}
#[no_mangle]
pub extern "C" fn size() -> usize {
    STATE.with(|s| s.borrow().result.len())
}
#[no_mangle]
pub extern "C" fn forget_output() {
    STATE.with(|s| s.borrow_mut().result.zeroize())
}
fn budget() -> Budget {
    Budget {
        max_manifest_entries: 50_000,
        max_manifest_bytes: 16 * 1024 * 1024,
        ..Budget::standard()
    }
}
#[no_mangle]
pub extern "C" fn derive(len: u64) -> i32 {
    run(|s| {
        let b = budget();
        let h =
            PublicHeader::parse_and_validate(payload(len, &CancelToken::new())?.as_ref(), &b, &CancelToken::new(), false)?;
        if h.manifest_ciphertext_len() > b.max_manifest_bytes {
            return Err(ApateError::resource_limit(
                "manifest",
                "directory exceeds limit",
                None,
            ));
        }
        let p = h.passphrase_slot();
        if s.secret.is_empty() {
            return Err(ApateError::auth_failed("empty", "empty passphrase"));
        }
        let raw = derive_argon2id_raw_key(&s.secret, p.kdf_salt(), p.profile(), b.max_kdf_mem_kib)?;
        s.result.extend_from_slice(&*raw);
        Ok(())
    })
}
#[no_mangle]
pub extern "C" fn open_archive(len: u64, recovery: u32) -> i32 {
    run(|s| {
        if let Some(old) = s.session.take() {
            old.lock()?;
        }
        let cred = if recovery == 1 {
            let key = std::str::from_utf8(&s.secret)
                .map_err(|_| ApateError::auth_failed("key", "invalid key"))?;
            UnlockCredential::RecoveryKey(Zeroizing::new(key.to_owned()))
        } else {
            let data: [u8; 32] = s
                .secret
                .as_slice()
                .try_into()
                .map_err(|_| ApateError::auth_failed("size", "invalid key"))?;
            UnlockCredential::WorkerDerived(Zeroizing::new(data))
        };
        let cancel = CancelToken::new();
        let handle = unlock(payload(len, &cancel)?, cred, &budget(), &cancel)?;
        let plan = plan_export(
            &handle,
            &ExportSelection::All,
            &TargetFsProfile::windows(),
            &ExportPolicy::default(),
            &cancel,
        )?;
        if plan.has_blocking_conflicts {
            return Err(ApateError::invalid_path("conflict", "unresolvable export path"));
        }
        // Length-prefixed UTF-8. No parsing of delimiters embedded in untrusted names.
        for i in plan.items {
            s.result.extend_from_slice(&i.object_id.to_le_bytes());
            s.result.extend_from_slice(&i.plain_len.to_le_bytes());
            s.result.push(u8::from(i.kind == DirOrFile::Dir));
            s.result.push(u8::from(i.has_bidi_control));
            for path in [i.original_rel_path, i.mapped_rel_path] {
                if s.result.len() + path.len() > 32 * 1024 * 1024 {
                    return Err(ApateError::resource_limit(
                        "list",
                        "directory too large",
                        None,
                    ));
                }
                s.result
                    .extend_from_slice(&(path.len() as u32).to_le_bytes());
                s.result.extend_from_slice(path.as_bytes());
            }
        }
        s.session = Some(handle);
        Ok(())
    })
}
#[no_mangle]
pub extern "C" fn verify() -> i32 {
    run(|s| {
        session::verify_session(
            s.session
                .as_ref()
                .ok_or_else(|| ApateError::session_locked("closed"))?,
            &CancelToken::new(),
        )
    })
}
#[no_mangle]
pub extern "C" fn read_part(id: u64, offset: u64, n: u32) -> i32 {
    run(|s| {
        if n > 1024 * 1024 {
            return Err(ApateError::resource_limit("read", "read too large", None));
        }
        let h = s
            .session
            .as_ref()
            .ok_or_else(|| ApateError::session_locked("closed"))?;
        s.result.resize(n as usize, 0);
        let actual = read_at(h, id, offset, &mut s.result, &CancelToken::new())?;
        if actual != n as usize {
            return Err(ApateError::corrupt("short", "unexpected length"));
        }
        Ok(())
    })
}
#[no_mangle]
pub extern "C" fn close_archive() {
    let _ = run(|s| {
        if let Some(h) = s.session.take() {
            h.lock()?;
        }
        Ok(())
    });
}
