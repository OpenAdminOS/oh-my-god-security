//! Memory is measured in bytes. Separate adapters cannot pool their capacity.
use serde_json::{json, Value};
const GIB: u64 = 1 << 30;
fn recommend(ram: Option<u64>, gpu: Option<u64>, unified: bool) -> Value {
    let (basis, bytes) = if unified {
        ("unified memory", ram)
    } else if gpu.is_some_and(|n| n >= 8 * GIB * 9 / 10) {
        ("largest GPU", gpu)
    } else {
        ("RAM (CPU inference)", ram)
    };
    let tiers: &[(u64, &[&str])] = &[
        (48, &["qwen4:35b-a3b"]),
        (24, &["gemma4:26b", "qwen3-coder:30b"]),
        (16, &["gemma4:12b", "qwen3:14b"]),
        (8, &["gemma4:e4b", "qwen3.5:9b"]),
    ];
    let models = tiers
        .iter()
        .find(|(n, _)| bytes.unwrap_or_default() >= n * GIB * 9 / 10)
        .map_or(&[][..], |t| t.1);
    json!({"ram_bytes":ram,"largest_vram_bytes":gpu,"basis":basis,"models":models,
        "advice":if bytes.is_none(){"memory unknown"}else if models.is_empty(){"below 8 GB tier"}else{"check available memory before loading"},
        "commands":models.iter().map(|m|format!("ollama pull {m}")).collect::<Vec<_>>()})
}

#[cfg(any(test, target_os = "linux"))]
fn meminfo(s: &str) -> Option<u64> {
    let mut fields = s
        .lines()
        .find_map(|l| l.strip_prefix("MemTotal:"))?
        .split_whitespace();
    let kb = fields.next()?.parse::<u64>().ok()?;
    (fields.next()? == "kB").then_some(kb)?.checked_mul(1024)
}
#[cfg(any(test, windows, target_os = "linux"))]
fn nvidia(s: &str) -> Option<u64> {
    s.lines()
        .filter_map(|l| {
            l.rsplit_once(',')?
                .1
                .trim()
                .parse::<u64>()
                .ok()?
                .checked_mul(1 << 20)
        })
        .max()
}
#[cfg(any(test, windows))]
fn registry(s: &str) -> Option<u64> {
    s.lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            if !f
                .next()?
                .eq_ignore_ascii_case("HardwareInformation.qwMemorySize")
            {
                return None;
            }
            let kind = f.next()?;
            let hex = f.next()?;
            match kind {
                "REG_QWORD" => u64::from_str_radix(hex.trim_start_matches("0x"), 16).ok(),
                "REG_BINARY" if hex.len() == 16 => {
                    Some(u64::from_str_radix(hex, 16).ok()?.swap_bytes())
                }
                _ => None,
            }
        })
        .max()
}

#[cfg(target_os = "macos")]
pub fn detect() -> Value {
    fn number(name: &std::ffi::CStr) -> Option<u64> {
        let mut n = 0u64;
        let mut size = 8;
        // Both supported Mac architectures are little endian. The flag is a u32.
        let rc = unsafe {
            libc::sysctlbyname(
                name.as_ptr(),
                (&mut n as *mut u64).cast(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        (rc == 0).then_some(n)
    }
    recommend(
        number(c"hw.memsize"),
        None,
        cfg!(target_arch = "aarch64")
            || number(c"hw.optional.arm64") == Some(1)
            || number(c"sysctl.proc_translated") == Some(1),
    )
}

#[cfg(any(windows, target_os = "linux"))]
fn query(path: std::path::PathBuf, args: &[&str]) -> Option<String> {
    let mut cmd = std::process::Command::new(path);
    cmd.env_clear().args(args);
    #[cfg(windows)]
    if let Some(root) = std::env::var_os("SystemRoot") {
        cmd.env("SystemRoot", root);
    }
    let r = crate::supervise::run(cmd, &crate::providers::limits(800), None);
    (r.success && r.capture_complete && r.cleanup_complete && r.output_bytes_total <= 65536)
        .then_some(r.stdout)
}
#[cfg(any(windows, target_os = "linux"))]
pub fn detect() -> Value {
    let gpu = crate::platform::which("nvidia-smi")
        .and_then(|p| {
            query(
                p,
                &[
                    "--query-gpu=name,memory.total",
                    "--format=csv,noheader,nounits",
                ],
            )
        })
        .and_then(|s| nvidia(&s));
    #[cfg(target_os = "linux")]
    let (ram, other) = {
        let ram = std::fs::read_to_string("/proc/meminfo")
            .ok()
            .and_then(|s| meminfo(&s));
        let amd = std::fs::read_dir("/sys/class/drm")
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                e.file_name()
                    .to_str()?
                    .strip_prefix("card")?
                    .parse::<u32>()
                    .ok()?;
                std::fs::read_to_string(e.path().join("device/mem_info_vram_total"))
                    .ok()?
                    .trim()
                    .parse::<u64>()
                    .ok()
            })
            .max();
        (ram, amd)
    };
    #[cfg(windows)]
    let (ram, other) = {
        #[repr(C)]
        #[derive(Default)]
        struct Status {
            length: u32,
            load: u32,
            total_phys: u64,
            remaining: [u64; 6],
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn GlobalMemoryStatusEx(status: *mut Status) -> i32;
            fn GetSystemDirectoryW(buf: *mut u16, size: u32) -> u32;
        }
        let mut status = Status {
            length: std::mem::size_of::<Status>() as u32,
            ..Default::default()
        };
        let ram = (unsafe { GlobalMemoryStatusEx(&mut status) } != 0).then_some(status.total_phys);
        let mut buf = [0; 512];
        let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), 512) } as usize;
        let display =
            r"HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}";
        let other = (1..512)
            .contains(&n)
            .then(|| String::from_utf16(&buf[..n]).ok())
            .flatten()
            .and_then(|d| {
                let reg = std::path::Path::new(&d).join("reg.exe");
                query(
                    reg,
                    &[
                        "query",
                        display,
                        "/s",
                        "/v",
                        "HardwareInformation.qwMemorySize",
                    ],
                )
            })
            .and_then(|s| registry(&s));
        (ram, other)
    };
    recommend(ram, gpu.max(other), false)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn memory() {
        assert_eq!(meminfo("MemTotal:  12 kB\n"), Some(12288));
        assert_eq!(nvidia("one, 1234\ntwo, 24564"), Some(24564 << 20));
        assert_eq!(
            registry("HardwareInformation.qwMemorySize REG_QWORD 0x400000000"),
            Some(16 * GIB)
        );
        assert_eq!(
            registry("HardwareInformation.qwMemorySize REG_BINARY 0000000002000000"),
            Some(8 * GIB)
        );
        for (n, m) in [
            (8, "gemma4:e4b"),
            (16, "gemma4:12b"),
            (24, "gemma4:26b"),
            (48, "qwen4:35b-a3b"),
        ] {
            let min = n * GIB * 9 / 10;
            let r = recommend(Some(min), None, true);
            assert_eq!(r["models"][0], m);
            assert_ne!(recommend(Some(min - 1), None, true)["models"][0], m);
            assert!(!r.to_string().contains("3.6") && !r.to_string().contains("3.8:27b"));
        }
        assert_eq!(
            recommend(Some(64 * GIB), Some(24564 << 20), false)["models"][0],
            "gemma4:26b"
        );
        assert_eq!(
            recommend(Some(15 * GIB), Some(GIB), false)["models"][0],
            "gemma4:12b"
        );
    }
}
