//! Opt-in single-use creator. The same core and wire format are used by CLI and Android.
//! File objects remain in the dedicated worker. No path-based filesystem access.
use super::*;
use std::io::{self, Read};

#[link(wasm_import_module = "host")]
extern "C" {
    fn random_fill(p: *mut u8, len: u32) -> i32;
    fn part_read(slot: u32, off: u64, p: *mut u8, len: u32) -> i32;
    fn append(slot: u32, p: *const u8, len: u32) -> i32;
    fn seal(slot: u32, len: u64) -> i32;
    fn discard(slot: u32);
    fn report(done: u64, total: u64);
}
fn secure_random(out: &mut [u8]) -> Result<(), getrandom::Error> {
    // Synchronous host only writes the exact supplied slice with crypto.getRandomValues.
    if unsafe { random_fill(out.as_mut_ptr(), out.len() as u32) } != 0 {
        out.zeroize();
        return Err(getrandom::Error::UNSUPPORTED);
    }
    Ok(())
}
getrandom::register_custom_getrandom!(secure_random);
const LIMIT: u64 = 128 << 20;
const BASE: u32 = 10;
fn invalid() -> ApateError {
    ApateError::invalid_argument("input", "invalid selection")
}
fn limit() -> ApateError {
    ApateError::resource_limit("web_limit", "choose fewer files", None)
}
fn failed() -> ApateError {
    ApateError::io("web_io", "local operation failed")
}

#[derive(Clone, Copy)]
struct Part(u32, u64);
impl RandomReadAt for Part {
    fn len(&self) -> u64 {
        self.1
    }
    fn read_exact_at(&self, off: u64, buf: &mut [u8]) -> Answer {
        if off > self.1 || buf.len() as u64 > self.1 - off {
            return Err(failed());
        }
        // Host validates position again and never retains the pointer.
        if unsafe { part_read(self.0, off, buf.as_mut_ptr(), buf.len() as u32) } != 0 {
            buf.zeroize();
            return Err(failed());
        }
        Ok(())
    }
}
struct Cursor(Part, u64);
impl Read for Cursor {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = (self.0.len() - self.1).min(out.len() as u64).min(1 << 20) as usize;
        if n > 0 {
            self.0
                .read_exact_at(self.1, &mut out[..n])
                .map_err(|_| io::Error::from(io::ErrorKind::UnexpectedEof))?;
            self.1 += n as u64;
        }
        Ok(n)
    }
}
impl ReopenableDataSource for Part {
    fn open_stream(&self) -> Result<Box<dyn Read + Send>, ApateError> {
        Ok(Box::new(Cursor(*self, 0)))
    }
}

struct Target {
    slot: u32,
    len: u64,
    sealed: bool,
    committed: bool,
}
impl Target {
    fn new(slot: u32) -> Self {
        Self {
            slot,
            len: 0,
            sealed: false,
            committed: false,
        }
    }
}
impl ArchiveTargetSink for Target {
    fn supports_readback(&self) -> bool {
        true
    }
    fn write_all(&mut self, data: &[u8]) -> Answer {
        if self.sealed || self.len + data.len() as u64 > LIMIT + cover::MAX_VIDEO_BYTES + (2 << 20)
        {
            return Err(limit());
        }
        // Host copies synchronously to immutable Blob parts, never retains the pointer.
        if unsafe { append(self.slot, data.as_ptr(), data.len() as u32) } != 0 {
            return Err(failed());
        }
        self.len += data.len() as u64;
        Ok(())
    }
    fn flush(&mut self) -> Answer {
        Ok(())
    }
    fn finish(&mut self) -> Result<Option<Arc<dyn RandomReadAt>>, ApateError> {
        if self.sealed || unsafe { seal(self.slot, self.len) } != 0 {
            return Err(failed());
        }
        self.sealed = true;
        Ok(Some(Arc::new(Part(self.slot, self.len))))
    }
    fn commit(&mut self) -> Answer {
        if !self.sealed {
            return Err(failed());
        }
        self.committed = true;
        Ok(())
    }
    fn abort_and_cleanup(&mut self) -> CleanupReport {
        unsafe { discard(self.slot) };
        self.committed = false;
        CleanupReport::deleted()
    }
}
struct Progress;
impl ProgressSink for Progress {
    fn on_progress(&mut self, e: ProgressEvent) {
        unsafe { report(e.bytes_done, e.bytes_total) }
    }
}
thread_local! {static INPUTS: RefCell<Vec<SourceInput>> = const { RefCell::new(Vec::new()) };}

#[no_mangle]
pub extern "C" fn add_item(index: u32, len: u64, dir: u32) -> i32 {
    run(|s| {
        INPUTS.with(|cell| {
            let mut v = cell.borrow_mut();
            if v.len() >= 10000 || len > LIMIT {
                return Err(limit());
            }
            if index as usize != v.len() || dir > 1 || (dir == 1 && len != 0) {
                return Err(invalid());
            }
            let name = std::str::from_utf8(&s.secret)
                .map_err(|_| invalid())?
                .to_owned();
            let kind = if dir == 1 {
                SourceInputKind::Dir
            } else {
                SourceInputKind::File {
                    data: Arc::new(Part(index + BASE, len)),
                    mime: None,
                    mtime_unix_ms: None,
                    capture_unix_ms: None,
                    thumbnail: None,
                }
            };
            v.push(SourceInput {
                rel_path: name,
                kind,
                entity_id: None,
            });
            Ok(())
        })
    })
}

#[no_mangle]
pub extern "C" fn create_archive(recovery: u32) -> i32 {
    run(|s| {
        let sources = INPUTS.with(|v| v.take());
        if sources.is_empty() || recovery > 1 {
            return Err(invalid());
        }
        let b = budget();
        let cancel = CancelToken::new();
        let options = CreateOptions {
            enable_recovery_key: recovery == 1,
            ..Default::default()
        };
        let creds = CreateCredentials {
            passphrase: std::mem::take(&mut s.secret),
            kdf_profile: options.kdf_profile,
            enable_recovery_key: options.enable_recovery_key,
        };
        let appearance = AppearanceSpec::StandaloneApate;
        let plan = plan_create(
            &sources,
            &appearance,
            &TargetCapabilities {
                target_entity_id: None,
                supports_readback: true,
            },
            &options,
            &b,
            &cancel,
        )?;
        if !plan.excluded_items.is_empty() {
            return Err(invalid());
        }
        if plan.estimated_archive_bytes > LIMIT {
            return Err(limit());
        }
        let mut sink = Target::new(0);
        let res = create(
            &plan,
            &creds,
            &appearance,
            &mut sink,
            &mut Progress,
            &cancel,
        )?;
        if !sink.committed
            || sink.len != plan.estimated_archive_bytes
            || res.verification_status != VerificationStatus::VerifiedAll
        {
            return Err(failed());
        }
        if let Some(key) = res.recovery_key {
            s.result.extend_from_slice(key.as_bytes())
        }
        Ok(())
    })
}

#[no_mangle]
pub extern "C" fn wrap_archive(kind: u32, len: u64, public_len: u64) -> i32 {
    run(|_| {
        if len > LIMIT || public_len > cover::MAX_VIDEO_BYTES {
            return Err(limit());
        }
        let mut sink = Target::new(1);
        cover::wrap(
            kind,
            Arc::new(Part(0, len)),
            Arc::new(Part(2, public_len)),
            &mut sink,
            &budget(),
            &CancelToken::new(),
        )?;
        if !sink.committed {
            return Err(failed());
        }
        Ok(())
    })
}
