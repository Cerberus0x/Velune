use super::*;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

// JNI only receives phase numbers and byte counts, never item names.
pub(super) struct Meter {
    vm: JavaVM,
    observer: GlobalRef,
    cancel: CancelToken,
    phase: i32,
    last: Option<(i32, u64)>,
    verifying: Arc<AtomicBool>,
}
impl Meter {
    pub(super) fn new(
        env: &JNIEnv,
        observer: JObject,
        cancel: &CancelToken,
        phase: i32,
    ) -> Result<Self> {
        Ok(Self {
            vm: env.get_java_vm().map_err(|_| io())?,
            observer: env.new_global_ref(observer).map_err(|_| io())?,
            cancel: cancel.clone(),
            phase,
            last: None,
            verifying: Arc::new(AtomicBool::new(false)),
        })
    }
    fn send(&self, phase: i32, done: u64, total: u64) {
        if self.observer.is_null() {
            return;
        }
        let ok = self.vm.get_env().is_ok_and(|mut env| {
            let r = env.call_method(
                &self.observer,
                "update",
                "(IJJ)V",
                &[
                    JValue::Int(phase),
                    JValue::Long(done as i64),
                    JValue::Long(total as i64),
                ],
            );
            check(&mut env).is_ok() && r.is_ok()
        });
        if !ok {
            self.cancel.cancel();
        }
    }
}
impl ProgressSink for Meter {
    fn on_progress(&mut self, e: ProgressEvent) {
        let phase = if self.verifying.load(Ordering::Relaxed) {
            2
        } else {
            self.phase
        };
        let step = e.bytes_done.saturating_mul(500) / e.bytes_total.max(1);
        if self.last != Some((phase, step)) {
            self.last = Some((phase, step));
            self.send(phase, e.bytes_done, e.bytes_total);
        }
    }
}
struct ScanReader(File, Arc<Factory>);
impl Read for ScanReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.0.read(buf)?;
        let prev = self.1.scanned.fetch_add(n as u64, Ordering::Relaxed);
        let done = prev + n as u64;
        if prev >> 20 != done >> 20 {
            self.1.meter.send(0, done, 0);
        }
        Ok(n)
    }
}

struct Factory {
    vm: JavaVM,
    callback: GlobalRef,
    output: EntityIdentity,
    scanning: AtomicBool,
    scanned: AtomicU64,
    meter: Meter,
}
struct Input(Arc<Factory>, i32);
pub(super) fn identity(f: &File) -> Result<EntityIdentity> {
    let m = f.metadata().map_err(|_| io())?;
    Ok(EntityIdentity::UnixDeviceInode {
        dev: m.dev(),
        ino: m.ino(),
    })
}
impl ReopenableDataSource for Input {
    fn open_stream(&self) -> Result<Box<dyn Read + Send>> {
        let mut env = self.0.vm.get_env().map_err(|_| io())?;
        let reply = env.call_method(&self.0.callback, "open", "(I)I", &[JValue::Int(self.1)]);
        check(&mut env)?;
        let fd = reply.and_then(|v| v.i()).map_err(|_| io())?;
        if fd == -9 {
            return Err(ApateError::reauth_required("source", "permission revoked"));
        }
        if fd == -10 {
            return Err(ApateError::local_copy_required("input", "need local file"));
        }
        if fd < 0 {
            return Err(io());
        }
        // SAFETY: Sources.open transfers one fresh descriptor via detachFd, never a borrowed PFD.
        let file = unsafe { File::from_raw_fd(fd) };
        if identity(&file)? == self.0.output {
            return Err(ApateError::same_source_target("source", "same document"));
        }
        if !file.metadata().map_err(|_| io())?.is_file() {
            return Err(ApateError::local_copy_required("input", "need local file"));
        }
        if self.0.scanning.load(Ordering::Relaxed) {
            return Ok(Box::new(ScanReader(file, self.0.clone())));
        }
        Ok(Box::new(file))
    }
}
pub(super) struct Output(
    pub(super) File,
    pub(super) EntityIdentity,
    pub(super) Option<Arc<AtomicBool>>,
);
impl ArchiveTargetSink for Output {
    fn entity_id(&self) -> Option<EntityIdentity> {
        Some(self.1.clone())
    }
    fn supports_readback(&self) -> bool {
        true
    }
    fn write_all(&mut self, buf: &[u8]) -> Result<()> {
        self.0.write_all(buf).map_err(|_| io())
    }
    fn flush(&mut self) -> Result<()> {
        self.0.sync_all().map_err(|_| io())
    }
    fn finish(&mut self) -> Result<Option<Arc<dyn RandomReadAt>>> {
        self.flush()?;
        if let Some(flag) = &self.2 {
            flag.store(true, Ordering::Relaxed);
        }
        Ok(Some(Arc::new(Archive::open(
            self.0.try_clone().map_err(|_| io())?,
        )?)))
    }
    fn abort_and_cleanup(&mut self) -> CleanupReport {
        // Kotlin owns the temporary document and must remove it even if truncate fails.
        if self.0.set_len(0).is_ok() {
            CleanupReport::deleted()
        } else {
            CleanupReport::failed(ApateErrorCode::Io)
        }
    }
}
#[no_mangle]
pub extern "system" fn Java_com_apate_android_vault_Bridge_create(
    env: JNIEnv,
    _: JObject,
    id: jlong,
    fd: jint,
    source: JObject,
    paths: JObjectArray,
    bytes: JByteArray,
    key: JByteArray,
    observer: JObject,
) -> jint {
    protect(env, |env| {
        let j = job(id)?;
        let passphrase = secret(env, &bytes)?;
        let count = env.get_array_length(&paths).map_err(|_| io())?;
        if !(1..=10_000).contains(&count) {
            return Err(limit());
        }
        let out = dup(fd)?;
        let meta = out.metadata().map_err(|_| io())?;
        if !meta.is_file() || meta.len() != 0 {
            return Err(ApateError::same_source_target(
                "target",
                "need empty new file",
            ));
        }
        let eid = identity(&out)?;
        let factory = Arc::new(Factory {
            vm: env.get_java_vm().map_err(|_| io())?,
            callback: env.new_global_ref(source).map_err(|_| io())?,
            output: eid.clone(),
            scanning: AtomicBool::new(true),
            scanned: AtomicU64::new(0),
            meter: Meter::new(env, observer, &j.cancel, 1)?,
        });
        let mut sources = Vec::with_capacity(count as usize);
        let mut seen = std::collections::HashSet::new();
        let mut path_bytes = 0usize;
        for index in 0..count {
            j.cancel.check()?;
            let object = env
                .get_object_array_element(&paths, index)
                .map_err(|_| io())?;
            let local = env.auto_local(JString::from(object));
            let mut rel_path: String = env.get_string(&local).map_err(|_| io())?.into();
            path_bytes += rel_path.len();
            if path_bytes > 4 * 1024 * 1024 {
                return Err(limit());
            }
            let kind = if rel_path.ends_with('/') {
                rel_path.pop();
                SourceInputKind::Dir
            } else {
                SourceInputKind::File {
                    data: Arc::new(Input(factory.clone(), index)),
                    mime: None,
                    mtime_unix_ms: None,
                    capture_unix_ms: None,
                    thumbnail: None,
                }
            };
            if !seen.insert(rel_path.clone()) {
                return Err(ApateError::invalid_path("duplicate", "duplicate input"));
            }
            sources.push(SourceInput {
                rel_path,
                kind,
                entity_id: None,
            });
        }
        let caps = TargetCapabilities {
            target_entity_id: Some(eid.clone()),
            supports_readback: true,
        };
        let appearance = AppearanceSpec::StandaloneApate;
        let opts = CreateOptions {
            enable_recovery_key: true,
            ..Default::default()
        };
        let plan = plan_create(&sources, &appearance, &caps, &opts, &budget(), &j.cancel)?;
        if !plan.excluded_items.is_empty() {
            return Err(ApateError::invalid_path("excluded", "check names"));
        }
        let creds = CreateCredentials {
            passphrase,
            kdf_profile: opts.kdf_profile,
            enable_recovery_key: true,
        };
        factory.scanning.store(false, Ordering::Relaxed);
        let total = factory.scanned.load(Ordering::Relaxed);
        let mut meter = Meter::new(
            env,
            env.new_local_ref(&factory.meter.observer)
                .map_err(|_| io())?,
            &j.cancel,
            1,
        )?;
        meter.send(1, 0, total);
        let r = create(
            &plan,
            &creds,
            &appearance,
            &mut Output(out, eid, Some(meter.verifying.clone())),
            &mut meter,
            &j.cancel,
        )?;
        if r.verification_status != VerificationStatus::VerifiedAll {
            return Err(io());
        }
        j.cancel.check()?;
        deliver(env, &key, 0, r.recovery_key.ok_or_else(io)?.as_bytes())
    })
}
