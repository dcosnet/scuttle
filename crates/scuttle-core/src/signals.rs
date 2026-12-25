//! SIGINT / SIGTERM / SIGHUP handling.
//!
//! [`install`] returns a cancel flag for [`crate::JobOptions::cancel`]. The
//! first signal raises the flag: the wipe stops at the next block boundary,
//! syncs what it wrote, and the caller writes an audit record with result
//! "aborted". A second signal ends the process at once with status 130.

use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
use std::sync::Arc;

static FLAG: AtomicPtr<AtomicBool> = AtomicPtr::new(std::ptr::null_mut());

extern "C" fn on_signal(_sig: libc::c_int) {
    let p = FLAG.load(Ordering::SeqCst);
    if p.is_null() {
        // SAFETY: _exit is async-signal-safe.
        unsafe { libc::_exit(130) };
    }
    // SAFETY: the pointer comes from Arc::into_raw and is never freed.
    let flag = unsafe { &*p };
    if flag.swap(true, Ordering::SeqCst) {
        const MSG: &[u8] = b"\nscuttle: second interrupt, exiting now\n";
        // SAFETY: write and _exit are async-signal-safe.
        unsafe {
            libc::write(2, MSG.as_ptr().cast(), MSG.len());
            libc::_exit(130);
        }
    }
    const MSG: &[u8] = b"\nscuttle: interrupt received, stopping at the next block (press Ctrl-C again to exit now)\n";
    // SAFETY: write is async-signal-safe.
    unsafe { libc::write(2, MSG.as_ptr().cast(), MSG.len()) };
}

/// Install handlers for SIGINT, SIGTERM and SIGHUP and return the flag they
/// raise. Calling it again returns the same flag.
pub fn install() -> std::io::Result<Arc<AtomicBool>> {
    let existing = FLAG.load(Ordering::SeqCst);
    if !existing.is_null() {
        // SAFETY: the pointer came from Arc::into_raw and is kept alive by
        // the reference the static holds.
        unsafe {
            Arc::increment_strong_count(existing);
            return Ok(Arc::from_raw(existing));
        }
    }
    let flag = Arc::new(AtomicBool::new(false));
    let raw = Arc::into_raw(flag.clone()) as *mut AtomicBool;
    if FLAG.compare_exchange(std::ptr::null_mut(), raw, Ordering::SeqCst, Ordering::SeqCst).is_err() {
        // Another thread won the race; drop our copy and use theirs.
        // SAFETY: raw came from Arc::into_raw just above.
        unsafe { drop(Arc::from_raw(raw)) };
        return install();
    }
    for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        // SAFETY: plain sigaction with a handler that only touches atomics
        // and async-signal-safe calls.
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = on_signal as extern "C" fn(libc::c_int) as usize;
            sa.sa_flags = libc::SA_RESTART;
            libc::sigemptyset(&mut sa.sa_mask);
            if libc::sigaction(sig, &sa, std::ptr::null_mut()) != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
    }
    Ok(flag)
}

/// True once a handled signal has arrived.
pub fn interrupted() -> bool {
    let p = FLAG.load(Ordering::SeqCst);
    // SAFETY: see `install`.
    !p.is_null() && unsafe { &*p }.load(Ordering::SeqCst)
}
