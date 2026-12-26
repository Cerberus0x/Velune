//! Android adapter. JNI never receives a native pointer. Descriptor reads are
//! positional, callbacks check URI grants and transfer freshly opened input streams.
use apate_core::*;
use jni::{
    objects::{GlobalRef, JByteArray, JObject, JObjectArray, JString, JValue},
    sys::{jint, jlong},
    JNIEnv, JavaVM,
};
use std::{
    collections::HashMap,
    fs::File,
    io::{Read, Write},
    os::{
        fd::FromRawFd,
        unix::{fs::FileExt, fs::MetadataExt},
    },
    panic::{catch_unwind, AssertUnwindSafe},
    sync::{Arc, LazyLock, Mutex, MutexGuard, OnceLock},
};
use zeroize::{Zeroize, Zeroizing};
type Result<T> = std::result::Result<T, ApateError>;

struct Opened {
    session: SessionHandle,
    plan: ExportPlan,
    buffer: Mutex<Zeroizing<Vec<u8>>>,
}
#[derive(Default)]
struct Job {
    cancel: CancelToken,
    opened: OnceLock<Opened>,
    grant: OnceLock<Grant>,
}
static HANDLES: LazyLock<Mutex<HashMap<i64, Arc<Job>>>> = LazyLock::new(Default::default);
static NEXT: Mutex<i64> = Mutex::new(1);
fn guard<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}
fn stale() -> ApateError {
    ApateError::session_locked("closed")
}
fn io() -> ApateError {
    ApateError::io("android", "local I/O error")
}
fn invalid() -> ApateError {
    ApateError::invalid_argument("argument", "invalid input")
}
fn bounds() -> ApateError {
    ApateError::out_of_bounds("bounds", "invalid range")
}
fn limit() -> ApateError {
    ApateError::resource_limit("limit", "device limit", None)
}
fn budget() -> Budget {
    Budget {
        max_manifest_entries: 50_000,
        max_manifest_bytes: 16 << 20,
        ..Budget::standard()
    }
}
fn job(id: i64) -> Result<Arc<Job>> {
    let j = guard(&HANDLES).get(&id).cloned().ok_or_else(stale)?;
    j.cancel.check()?;
    j.check_grant()?;
    Ok(j)
}
fn opened(j: &Job) -> Result<&Opened> {
    j.opened.get().ok_or_else(stale)
}
fn check(env: &mut JNIEnv<'_>) -> Result<()> {
    if env.exception_check().map_err(|_| io())? {
        env.exception_clear().map_err(|_| io())?;
        return Err(io());
    }
    Ok(())
}
fn protect<'a>(mut env: JNIEnv<'a>, f: impl FnOnce(&mut JNIEnv<'a>) -> Result<i32>) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let answer = f(&mut env);
        check(&mut env)
            .and(answer)
            .unwrap_or_else(|e| -e.code.as_exit_code())
    }))
    .unwrap_or(-7)
}
fn secret(env: &mut JNIEnv, bytes: &JByteArray) -> Result<Zeroizing<Vec<u8>>> {
    if !(1..=4096).contains(&env.get_array_length(bytes).map_err(|_| io())?) {
        return Err(invalid());
    }
    Ok(Zeroizing::new(
        env.convert_byte_array(bytes).map_err(|_| io())?,
    ))
}
fn deliver(env: &mut JNIEnv, b: &JByteArray, start: i32, bytes: &[u8]) -> Result<i32> {
    let n = i32::try_from(bytes.len()).map_err(|_| limit())?;
    if start < 0
        || start.checked_add(n).ok_or_else(bounds)? > env.get_array_length(b).map_err(|_| io())?
    {
        return Err(bounds());
    }
    // SAFETY: jbyte is i8. The same valid byte slice is borrowed only for SetByteArrayRegion.
    let signed = unsafe { std::slice::from_raw_parts(bytes.as_ptr().cast::<i8>(), bytes.len()) };
    env.set_byte_array_region(b, start, signed)
        .map_err(|_| io())?;
    Ok(n)
}
// Kotlin retains the original PFD. Duplicate it while the owner keeps it open.
fn dup(fd: i32) -> Result<File> {
    let owned = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if owned < 0 {
        return Err(io());
    }
    // SAFETY: F_DUPFD_CLOEXEC returned a new, exclusively owned descriptor.
    Ok(unsafe { File::from_raw_fd(owned) })
}
struct Grant(JavaVM, GlobalRef);
impl Grant {
    fn valid(&self) -> Result<bool> {
        let mut env = self.0.get_env().map_err(|_| io())?;
        let result = env.call_method(&self.1, "valid", "()Z", &[]);
        check(&mut env)?;
        result.and_then(|v| v.z()).map_err(|_| io())
    }
}
impl Job {
    fn bind_grant(&self, env: &mut JNIEnv, grant: &JObject) -> Result<()> {
        if !grant.is_null() {
            if let Some(bound) = self.grant.get() {
                if !env.is_same_object(&bound.1, grant).map_err(|_| io())? {
                    return Err(invalid());
                }
            } else {
                let gate = Grant(
                    env.get_java_vm().map_err(|_| io())?,
                    env.new_global_ref(grant).map_err(|_| io())?,
                );
                self.grant.set(gate).map_err(|_| invalid())?;
            }
        }
        self.check_grant()
    }
    fn check_grant(&self) -> Result<()> {
        if let Some(grant) = self.grant.get() {
            if !grant.valid().unwrap_or(false) {
                self.cancel.cancel();
                if let Some(o) = self.opened.get() {
                    o.session.lock()?;
                }
                return Err(ApateError::reauth_required("revoked", "access revoked"));
            }
        }
        Ok(())
    }
}
// Weak owner avoids a cycle through SessionHandle -> source -> Job.
struct Archive(File, u64, Option<std::sync::Weak<Job>>);
impl Archive {
    fn open(file: File) -> Result<Self> {
        let m = file.metadata().map_err(|_| io())?;
        if !m.is_file() {
            return Err(ApateError::local_copy_required("seek", "need local copy"));
        }
        Ok(Self(file, m.len(), None))
    }
}
impl RandomReadAt for Archive {
    fn len(&self) -> u64 {
        self.1
    }
    fn read_exact_at(&self, off: u64, out: &mut [u8]) -> Result<()> {
        if let Some(owner) = &self.2 {
            let j = owner.upgrade().ok_or_else(stale)?;
            j.cancel.check()?;
            j.check_grant()?;
        }
        self.0.read_exact_at(out, off).map_err(|_| io())
    }
}

#[no_mangle]
pub extern "system" fn Java_com_apate_android_vault_Bridge_begin(_: JNIEnv, _: JObject) -> jlong {
    catch_unwind(|| {
        let mut next = guard(&NEXT);
        let id = *next;
        let Some(value) = id.checked_add(1) else {
            return 0;
        };
        *next = value;
        guard(&HANDLES).insert(id, Arc::new(Job::default()));
        id
    })
    .unwrap_or(0)
}
#[no_mangle]
pub extern "system" fn Java_com_apate_android_vault_Bridge_close(
    env: JNIEnv,
    _: JObject,
    id: jlong,
) -> jint {
    protect(env, |_| {
        let j = guard(&HANDLES).remove(&id);
        if let Some(j) = j {
            j.cancel.cancel();
            if let Some(o) = j.opened.get() {
                o.session.lock()?;
            }
        }
        Ok(0)
    })
}
#[no_mangle]
pub extern "system" fn Java_com_apate_android_vault_Bridge_unlock(
    env: JNIEnv,
    _: JObject,
    id: jlong,
    fd: jint,
    bytes: JByteArray,
    key: jint,
    grant: JObject,
) -> jint {
    protect(env, |env| {
        let j = job(id)?;
        if j.opened.get().is_some() {
            return Err(invalid());
        }
        let pass = secret(env, &bytes)?;
        let cred = if key == 0 {
            UnlockCredential::Passphrase(pass)
        } else {
            UnlockCredential::RecoveryKey(Zeroizing::new(
                std::str::from_utf8(&pass)
                    .map_err(|_| invalid())?
                    .to_owned(),
            ))
        };
        j.bind_grant(env, &grant)?;
        let mut archive = Archive::open(dup(fd)?)?;
        archive.2 = Some(Arc::downgrade(&j));
        let source = Arc::new(archive);
        #[cfg(feature = "covers")]
        let source = apate_mp4::lf::payload(source, &budget(), &j.cancel)?;
        let session = unlock(source, cred, &budget(), &j.cancel)?;
        let plan = plan_export(
            &session,
            &ExportSelection::All,
            &TargetFsProfile::android_saf(),
            &ExportPolicy::default(),
            &j.cancel,
        )?;
        if plan.has_blocking_conflicts {
            return Err(ApateError::invalid_path("mapped", "invalid export plan"));
        }
        let buffer = Mutex::new(Zeroizing::new(vec![
            0;
            session.header().chunk_size() as usize
        ]));
        let count = plan.items.len() as i32;
        j.opened
            .set(Opened {
                session,
                plan,
                buffer,
            })
            .map_err(|_| invalid())?;
        j.cancel.check()?;
        Ok(count)
    })
}
#[no_mangle]
pub extern "system" fn Java_com_apate_android_vault_Bridge_checkAccess(
    env: JNIEnv,
    _: JObject,
    id: jlong,
) -> jint {
    protect(env, |_| {
        let j = job(id)?;
        j.cancel.check()?;
        Ok(0)
    })
}
#[no_mangle]
pub extern "system" fn Java_com_apate_android_vault_Bridge_verify(
    env: JNIEnv,
    _: JObject,
    id: jlong,
    observer: JObject,
) -> jint {
    protect(env, |env| {
        let j = job(id)?;
        let mut progress = writer::Meter::new(env, observer, &j.cancel, 3)?;
        session::verify_session_with_progress(&opened(&j)?.session, &mut progress, &j.cancel)?;
        j.check_grant()?;
        j.cancel.check()?;
        Ok(0)
    })
}
// Length-prefixed path pairs and file digests. At most 64 rows per call.
#[no_mangle]
pub extern "system" fn Java_com_apate_android_vault_Bridge_page(
    env: JNIEnv,
    _: JObject,
    id: jlong,
    start: jint,
    dst: JByteArray,
) -> jint {
    protect(env, |env| {
        let j = job(id)?;
        let o = opened(&j)?;
        let start = usize::try_from(start).map_err(|_| bounds())?;
        let items = o.plan.items.get(start..).ok_or_else(bounds)?;
        let mut b = Zeroizing::new(Vec::new());
        for e in items.iter().take(64) {
            let entry = o.session.get_entry(e.object_id)?.ok_or_else(bounds)?;
            let needed = 57 + e.original_rel_path.len() + e.mapped_rel_path.len();
            if b.len() + needed > 128 * 1024 {
                if b.is_empty() {
                    return Err(limit());
                }
                break;
            }
            b.extend(e.object_id.to_le_bytes());
            b.extend(e.plain_len.to_le_bytes());
            b.push(u8::from(e.kind == DirOrFile::Dir));
            b.extend(entry.content_sha256());
            for s in [&e.original_rel_path, &e.mapped_rel_path] {
                b.extend((s.len() as u32).to_le_bytes());
                b.extend(s.as_bytes());
            }
        }
        j.check_grant()?;
        j.cancel.check()?;
        deliver(env, &dst, 0, &b)
    })
}
#[no_mangle]
pub extern "system" fn Java_com_apate_android_vault_Bridge_read(
    env: JNIEnv,
    _: JObject,
    id: jlong,
    object: jlong,
    offset: jlong,
    dst: JByteArray,
    start: jint,
    len: jint,
) -> jint {
    protect(env, |env| {
        let j = job(id)?;
        let o = opened(&j)?;
        if offset < 0
            || len < 0
            || start < 0
            || start.checked_add(len).ok_or_else(bounds)?
                > env.get_array_length(&dst).map_err(|_| io())?
        {
            return Err(bounds());
        }
        let mut buf = guard(&o.buffer);
        let off = offset as u64;
        let n = (len as u64).min(buf.len() as u64 - off % buf.len() as u64);
        let slice = &mut buf[..usize::try_from(n).map_err(|_| bounds())?];
        // Short reads stop at a chunk boundary. No per-read array or multi-chunk staging.
        let r = read_at(&o.session, object_id(object)?, off, slice, &j.cancel).and_then(|count| {
            j.cancel.check()?;
            j.check_grant()?;
            deliver(env, &dst, start, &slice[..count])
        });
        slice.zeroize();
        r
    })
}

// IDs are opaque unsigned bit patterns. Only offsets and lengths are signed ranges.
fn object_id(raw: i64) -> Result<u64> {
    if raw == 0 {
        return Err(bounds());
    }
    Ok(u64::from_ne_bytes(raw.to_ne_bytes()))
}
#[test]
fn ids_keep_the_high_bit() {
    for x in [1, i64::MAX, i64::MIN, -1] {
        assert_eq!(object_id(x).unwrap(), x as u64);
    }
    assert!(object_id(0).is_err());
}
mod writer;

#[cfg(feature = "covers")]
mod outer;
