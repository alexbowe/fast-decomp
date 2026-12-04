//! What the driver asks the operating system for its own measurements: CPU time and peak memory.
//!
//! Supported on Linux (`/proc`), macOS / other Unix (`getrusage`), and Windows (`GetProcessTimes`
//! and `K32GetProcessMemoryInfo`).

/// CPU time consumed so far by every live thread of this process, in nanoseconds.
///
/// On Linux this sums `/proc/self/task/*/schedstat` (nanosecond resolution). On macOS/BSD it uses
/// `getrusage(RUSAGE_SELF)` (microsecond resolution). On Windows it uses `GetProcessTimes`
/// (100-nanosecond resolution).
pub fn process_cpu_nanos() -> Option<u64> {
    imp::process_cpu_nanos()
}

/// The peak resident set size of this process so far, in bytes.
///
/// Linux: `VmHWM` from `/proc/self/status`; macOS/BSD: `ru_maxrss` from `getrusage`;
/// Windows: `PeakWorkingSetSize` from `K32GetProcessMemoryInfo`.
pub fn peak_rss_bytes() -> Option<u64> {
    imp::peak_rss_bytes()
}

/// The resident memory of this process now: `(anonymous/private, file-backed/shared)` bytes.
///
/// Linux: `RssAnon` and `RssFile` from `/proc/self/status`; Windows: `PrivateUsage` and
/// `WorkingSetSize.saturating_sub(PrivateUsage)`; `None` where the OS does not expose this split.
pub fn rss_now() -> Option<(u64, u64)> {
    imp::rss_now()
}

/// Gives the allocator's free memory back to the system when supported (glibc's `malloc_trim`
/// on Linux, `malloc_zone_pressure_relief` on macOS): what a worker freed after a huge function
/// stays in its thread's heap otherwise, where the other threads cannot use it, and counts in
/// the resident memory until the end of the run.
pub fn release_free_memory() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: `malloc_trim` takes no pointer and only returns free pages of the allocator's own
    // heaps to the system; it is thread-safe.
    #[allow(unsafe_code)]
    unsafe {
        libc::malloc_trim(0);
    }
    #[cfg(target_os = "macos")]
    #[allow(unsafe_code)]
    unsafe {
        unsafe extern "C" {
            fn malloc_zone_pressure_relief(zone: *mut std::ffi::c_void, goal: usize) -> usize;
        }
        // SAFETY: passing NULL relieves pressure across all zones and is thread-safe.
        malloc_zone_pressure_relief(std::ptr::null_mut(), 0);
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use std::fs;

    pub fn process_cpu_nanos() -> Option<u64> {
        let mut total = 0u64;
        let mut seen = false;
        for entry in fs::read_dir("/proc/self/task").ok()? {
            let path = entry.ok()?.path().join("schedstat");
            // A thread may exit between the listing and the read.
            let Ok(text) = fs::read_to_string(path) else { continue };
            if let Some(nanos) = text.split_whitespace().next().and_then(|field| field.parse::<u64>().ok()) {
                total += nanos;
                seen = true;
            }
        }
        seen.then_some(total)
    }

    pub fn peak_rss_bytes() -> Option<u64> {
        let status = fs::read_to_string("/proc/self/status").ok()?;
        let line = status.lines().find(|line| line.starts_with("VmHWM:"))?;
        let kib = line.split_whitespace().nth(1)?.parse::<u64>().ok()?;
        Some(kib * 1024)
    }

    pub fn rss_now() -> Option<(u64, u64)> {
        let status = fs::read_to_string("/proc/self/status").ok()?;
        let field = |name: &str| -> Option<u64> {
            let line = status.lines().find(|line| line.starts_with(name))?;
            Some(line.split_whitespace().nth(1)?.parse::<u64>().ok()? * 1024)
        };
        Some((field("RssAnon:")?, field("RssFile:")?))
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
mod imp {
    #[allow(unsafe_code)]
    fn rusage() -> Option<libc::rusage> {
        let mut usage = std::mem::MaybeUninit::<libc::rusage>::zeroed();
        // SAFETY: `usage` is a valid out-pointer for `getrusage(RUSAGE_SELF)`.
        if unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) } == 0 {
            // SAFETY: `getrusage` returned 0 and initialized `usage`.
            Some(unsafe { usage.assume_init() })
        } else {
            None
        }
    }

    fn timeval_nanos(tv: libc::timeval) -> u64 {
        let secs = u64::try_from(tv.tv_sec).unwrap_or(0);
        let usecs = u64::try_from(tv.tv_usec).unwrap_or(0);
        secs.saturating_mul(1_000_000_000).saturating_add(usecs.saturating_mul(1_000))
    }

    pub fn process_cpu_nanos() -> Option<u64> {
        let usage = rusage()?;
        Some(timeval_nanos(usage.ru_utime).saturating_add(timeval_nanos(usage.ru_stime)))
    }

    pub fn peak_rss_bytes() -> Option<u64> {
        let usage = rusage()?;
        let raw = u64::try_from(usage.ru_maxrss).ok()?;
        // Darwin reports `ru_maxrss` in bytes; BSDs report KiB.
        if cfg!(any(target_os = "macos", target_os = "ios")) {
            Some(raw)
        } else {
            Some(raw.saturating_mul(1024))
        }
    }

    pub fn rss_now() -> Option<(u64, u64)> {
        None
    }
}

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::mem::size_of;

    #[repr(C)]
    #[derive(Default)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct ProcessMemoryCountersEx {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
        private_usage: usize,
    }

    #[allow(unsafe_code)]
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn GetProcessTimes(
            process: *mut c_void,
            creation: *mut FileTime,
            exit: *mut FileTime,
            kernel: *mut FileTime,
            user: *mut FileTime,
        ) -> i32;
        fn K32GetProcessMemoryInfo(
            process: *mut c_void,
            counters: *mut ProcessMemoryCountersEx,
            cb: u32,
        ) -> i32;
    }

    fn filetime_nanos(ft: FileTime) -> u64 {
        let ticks = (u64::from(ft.high) << 32) | u64::from(ft.low);
        ticks.saturating_mul(100)
    }

    #[allow(unsafe_code)]
    fn memory_info() -> Option<ProcessMemoryCountersEx> {
        let mut counters = ProcessMemoryCountersEx {
            cb: size_of::<ProcessMemoryCountersEx>() as u32,
            ..ProcessMemoryCountersEx::default()
        };
        // SAFETY: `GetCurrentProcess` returns a valid pseudo-handle and `counters` is sized with
        // `size_of::<ProcessMemoryCountersEx>()`.
        let ok = unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, counters.cb) };
        (ok != 0).then_some(counters)
    }

    #[allow(unsafe_code)]
    pub fn process_cpu_nanos() -> Option<u64> {
        let (mut creation, mut exit, mut kernel, mut user) =
            (FileTime::default(), FileTime::default(), FileTime::default(), FileTime::default());
        // SAFETY: `GetCurrentProcess` returns a valid pseudo-handle and all out-pointers are valid.
        let ok =
            unsafe { GetProcessTimes(GetCurrentProcess(), &mut creation, &mut exit, &mut kernel, &mut user) };
        (ok != 0).then(|| filetime_nanos(kernel).saturating_add(filetime_nanos(user)))
    }

    pub fn peak_rss_bytes() -> Option<u64> {
        memory_info().map(|c| c.peak_working_set_size as u64)
    }

    pub fn rss_now() -> Option<(u64, u64)> {
        let c = memory_info()?;
        let priv_bytes = c.private_usage as u64;
        let ws = c.working_set_size as u64;
        Some((priv_bytes, ws.saturating_sub(priv_bytes)))
    }
}

#[cfg(not(any(unix, windows)))]
mod imp {
    pub fn process_cpu_nanos() -> Option<u64> {
        None
    }

    pub fn peak_rss_bytes() -> Option<u64> {
        None
    }

    pub fn rss_now() -> Option<(u64, u64)> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readings_are_plausible() {
        if !cfg!(any(unix, windows)) {
            return;
        }
        let before = process_cpu_nanos().expect("process cpu time");
        let mut x = 0u64;
        for i in 0..20_000_000u64 {
            x = x.wrapping_mul(31).wrapping_add(i);
        }
        std::hint::black_box(x);
        let after = process_cpu_nanos().expect("process cpu time");
        assert!(after >= before);
        assert!(peak_rss_bytes().expect("peak rss") > 100 * 1024);
    }
}
