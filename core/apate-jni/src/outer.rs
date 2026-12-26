//! The Java side owns the fresh temporary document. Only it may publish,
//! after closing, reopening and authenticating the complete result.
use super::writer::{identity, Output};
use super::*;
use apate_core::{lf_png, lf_stream};
use apate_mp4::lf::{
    self,
    carriers::{self, Format},
};
use jni::objects::JLongArray;

fn bad() -> ApateError {
    ApateError::corrupt("cover", "Choose another cover")
}
fn stamp(f: &File) -> Result<(u64, u64, u64, i64, i64)> {
    let m = f.metadata().map_err(|_| io())?;
    Ok((m.dev(), m.ino(), m.len(), m.mtime(), m.mtime_nsec()))
}
struct Progress {
    vm: JavaVM,
    observer: GlobalRef,
    cancel: CancelToken,
    last: i32,
}
impl ProgressSink for Progress {
    fn on_progress(&mut self, e: ProgressEvent) {
        let percent = (e.bytes_done.saturating_mul(100) / e.bytes_total.max(1)).min(100) as i32;
        if percent <= self.last {
            return;
        }
        self.last = percent;
        let ok = self.vm.get_env().is_ok_and(|mut env| {
            let reply = env.call_method(&self.observer, "update", "(I)V", &[JValue::Int(percent)]);
            check(&mut env).is_ok() && reply.is_ok()
        });
        if !ok {
            self.cancel.cancel()
        }
    }
}
#[no_mangle]
pub extern "system" fn Java_com_apate_android_vault_Bridge_outer(
    env: JNIEnv,
    _: JObject,
    id: jlong,
    source_fd: jint,
    cover_fd: jint,
    output_fd: jint,
    expected: jlong,
    info: JLongArray,
    observer: JObject,
    grant: JObject,
) -> jint {
    protect(env, |env| {
        let j = job(id)?;
        j.bind_grant(env, &grant)?;
        let c = &j.cancel;
        let budget = budget();
        let mut source = Archive::open(dup(source_fd)?)?;
        let mut cover = Archive::open(dup(cover_fd)?)?;
        source.2 = Some(Arc::downgrade(&j));
        cover.2 = Some(Arc::downgrade(&j));
        let before = (stamp(&source.0)?, stamp(&cover.0)?);
        let n = source.len();
        if lf::prefix(&source)? != constants::SAFE_V2_MAGIC {
            return Err(invalid());
        }
        PublicHeader::parse_and_validate(&source, &budget, c, true)?;
        // During planning, distinguish an invalid snapshot from an unsupported cover.
        // Successful calls replace this sentinel with the actual output size below.
        if output_fd == -1 {
            env.set_long_array_region(&info, 0, &[-1]).map_err(|_| invalid())?;
        }
        let sig = lf::prefix(&cover)?;
        let mut extra = None;
        let (kind, size) = if sig == lf::PNG {
            (1, lf_png::plan(&cover, n, c)?)
        } else if let Some(f) = Format::detect(&sig) {
            let p = carriers::plan(f, &cover, n, c)?;
            let size = p.size();
            extra = Some((f, p));
            (
                match f {
                    Format::Jpeg => 2,
                    Format::Gif => 3,
                    Format::Mkv => 5,
                    Format::Pdf => 6,
                },
                size,
            )
        } else if &sig[4..] == b"ftyp" {
            let validated = apate_mp4::validate_cover_mp4_for_wrap(&cover, &budget, c)?;
            if validated.mp4_box_count >= budget.max_mp4_top_level_boxes
                || lf::tagged_offset(&cover, &budget, c)?.is_some()
            {
                return Err(bad());
            }
            let mut brand = [0; 4];
            cover.read_exact_at(
                if sig[..4] == 1u32.to_be_bytes() {
                    16
                } else {
                    8
                },
                &mut brand,
            )?;
            let total = cover
                .len()
                .checked_add(lf::header(n)?.len() as u64)
                .and_then(|x| x.checked_add(n))
                .ok_or_else(limit)?;
            (if &brand == b"qt  " { 4 } else { 0 }, total)
        } else {
            return Err(bad());
        };
        let size_i = i64::try_from(size).map_err(|_| limit())?;
        env.set_long_array_region(&info, 0, &[size_i, n as i64, cover.len() as i64])
            .map_err(|_| invalid())?;
        if output_fd == -1 {
            c.check()?;
            j.check_grant()?;
            return Ok(kind);
        }
        if expected != size_i || observer.is_null() {
            return Err(invalid());
        }
        let out = dup(output_fd)?;
        let target = identity(&out)?;
        if target == identity(&source.0)?
            || target == identity(&cover.0)?
            || !out.metadata().is_ok_and(|m| m.is_file() && m.len() == 0)
        {
            return Err(ApateError::same_source_target(
                "target",
                "Choose a new document",
            ));
        }
        // SAF gives an open file on the actual destination volume.
        let mut stats = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        // SAFETY: fstatvfs initializes the entire output struct on success.
        if unsafe { libc::fstatvfs(output_fd, stats.as_mut_ptr()) } != 0 {
            return Err(io());
        }
        let stats = unsafe { stats.assume_init() };
        lf_stream::require_space(
            size,
            0,
            (stats.f_bavail as u64).saturating_mul(stats.f_frsize as u64),
        )?;
        let mut output = Output(out, target, None);
        let mut progress = Progress {
            vm: env.get_java_vm().map_err(|_| io())?,
            observer: env.new_global_ref(observer).map_err(|_| io())?,
            cancel: c.clone(),
            last: -1,
        };
        if let Some((_, p)) = &extra {
            p.write(&source, &mut output, &mut progress, c)?
        } else if kind == 1 {
            lf_png::wrap(&cover, &source, &mut output, &mut progress, c)?
        } else {
            lf_stream::copy_range(&cover, 0, cover.len(), &mut output, &mut NoopProgress, c)?;
            output.write_all(&lf::header(n)?)?;
            lf_stream::copy_range(&source, 0, n, &mut output, &mut progress, c)?;
        }
        c.check()?;
        let read = output.finish()?.ok_or_else(io)?;
        if read.len() != size {
            return Err(bad());
        }
        if let Some((f, p)) = &extra {
            p.check(read.as_ref(), c)?;
            carriers::plan(*f, &cover, n, c)?.check(read.as_ref(), c)?;
        } else if kind == 1 {
            lf_png::check_cover(&cover, read.as_ref(), c)?
        } else {
            lf_stream::compare_range(&cover, 0, read.as_ref(), 0, cover.len(), c)?
        }
        let back = lf::payload(read, &budget, c)?;
        if back.len() != n {
            return Err(bad());
        }
        lf_stream::compare_range(&source, 0, back.as_ref(), 0, n, c)?;
        if before != (stamp(&source.0)?, stamp(&cover.0)?) {
            return Err(ApateError::source_changed(
                "input",
                "Reselect the originals",
                None,
            ));
        }
        c.check()?;
        j.check_grant()?;
        Ok(kind)
    })
}
