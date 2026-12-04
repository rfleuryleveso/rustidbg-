//! A synthesized `/proc`, generated from live emulator and kernel state.
//!
//! Supported: `/proc/{self,thread-self,<pid>}` with `maps`, `status`, `stat`,
//! `statm`, `cmdline`, `comm`, `environ`, `exe`, `cwd`, `root`, `fd/`,
//! `fdinfo/`, `task/<tid>/`, `mounts`, `cgroup`, `limits`, `oom_score_adj`,
//! `wchan`. Global: `cpuinfo`, `meminfo`, `version`, `stat`, `uptime`,
//! `loadavg`, `filesystems`, `mounts`, `sys/kernel/*`.
//!
//! Internal emulator mappings (named `[rustidbg:...]`) appear as anonymous
//! memory in `maps`.

use std::cell::RefCell;
use std::rc::Rc;

use rustidbg_core::{Arch, Emulator};

use crate::vfs::{FileData, Meta, Node, DT_DIR, DT_LNK, DT_REG, S_IFDIR, S_IFLNK, S_IFREG};
use crate::{Errno, Kernel};

fn meta(mode: u32, k: &Kernel, path: &str) -> Meta {
    // Stable inode numbers derived from the path.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in path.bytes() {
        h = (h ^ b as u64).wrapping_mul(0x100_0000_01b3);
    }
    Meta {
        mode,
        uid: if path.starts_with("/proc/self")
            || path.starts_with("/proc/thread-self")
            || path
                .get(6..)
                .is_some_and(|r| r.starts_with(|c: char| c.is_ascii_digit()))
        {
            k.config.uid
        } else {
            0
        },
        gid: 0,
        ino: h & 0xffff_ffff,
        mtime: 0,
        rdev: 0,
    }
}

fn file(k: &Kernel, path: &str, content: String) -> Node {
    Node::File(Rc::new(RefCell::new(FileData::new(
        content.into_bytes(),
        meta(S_IFREG | 0o444, k, path),
    ))))
}

fn dir(k: &Kernel, path: &str) -> Node {
    Node::Dir(meta(S_IFDIR | 0o555, k, path))
}

fn link(k: &Kernel, path: &str, target: String) -> Node {
    Node::Symlink(target, meta(S_IFLNK | 0o777, k, path))
}

const PROC_FILES: &[&str] = &[
    "maps",
    "status",
    "stat",
    "statm",
    "cmdline",
    "comm",
    "environ",
    "auxv",
    "exe",
    "cwd",
    "root",
    "fd",
    "fdinfo",
    "task",
    "mounts",
    "cgroup",
    "limits",
    "oom_score_adj",
    "wchan",
    "net",
];
const NET_FILES: &[&str] = &["tcp", "tcp6", "udp", "udp6", "unix"];
const GLOBAL_FILES: &[&str] = &[
    "self",
    "thread-self",
    "cpuinfo",
    "meminfo",
    "version",
    "stat",
    "uptime",
    "loadavg",
    "filesystems",
    "mounts",
    "sys",
    "net",
];

/// Split `/proc/...` into components with `self` and `thread-self` replaced.
fn components(k: &Kernel, path: &str) -> Vec<String> {
    let pid = k.config.pid.to_string();
    let mut out: Vec<String> = Vec::new();
    let rest: Vec<&str> = path
        .trim_start_matches("/proc")
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    for (i, c) in rest.iter().enumerate() {
        match (i, *c) {
            (0, "self") if rest.len() > 1 => out.push(pid.clone()),
            (0, "thread-self") if rest.len() > 1 => {
                out.extend([pid.clone(), "task".into(), k.sched.current.to_string()]);
            }
            _ => out.push(c.to_string()),
        }
    }
    out
}

/// Look up a `/proc` path.
pub(crate) fn lookup(emu: &Emulator, k: &Kernel, path: &str) -> Result<Node, Errno> {
    let c = components(k, path);
    let pid = k.config.pid.to_string();
    let s: Vec<&str> = c.iter().map(String::as_str).collect();
    match s.as_slice() {
        [] => Ok(dir(k, path)),
        ["self"] => Ok(link(k, path, pid)),
        ["thread-self"] => Ok(link(k, path, format!("{pid}/task/{}", k.sched.current))),
        [p, rest @ ..] if *p == pid => process(emu, k, path, rest),
        ["cpuinfo"] => Ok(file(k, path, cpuinfo(emu.arch()))),
        ["meminfo"] => Ok(file(k, path, meminfo())),
        ["version"] => Ok(file(k, path, version(k))),
        ["stat"] => Ok(file(k, path, global_stat(k))),
        ["uptime"] => {
            let up = k.started.elapsed().as_secs_f64() + 3600.0;
            Ok(file(k, path, format!("{up:.2} {:.2}\n", up * 3.5)))
        }
        ["loadavg"] => Ok(file(k, path, format!("0.52 0.58 0.59 1/512 {pid}\n"))),
        ["filesystems"] => Ok(file(
            k,
            path,
            "nodev\tsysfs\nnodev\ttmpfs\nnodev\tproc\n\text4\nnodev\tselinuxfs\n".into(),
        )),
        ["mounts"] => Ok(link(k, path, "self/mounts".into())),
        ["net"] => Ok(link(k, path, "self/net".into())),
        // `/proc/net` is a link to `self/net`; follow it for the files.
        ["net", f] => Ok(file(
            k,
            path,
            crate::net::proc_net(k, f).ok_or(Errno::ENOENT)?,
        )),
        ["sys"] | ["sys", "kernel"] | ["sys", "kernel", "random"] | ["sys", "vm"] => {
            Ok(dir(k, path))
        }
        ["sys", "kernel", "osrelease"] => {
            Ok(file(k, path, format!("{}\n", k.config.kernel_release)))
        }
        ["sys", "kernel", "ostype"] => Ok(file(k, path, "Linux\n".into())),
        ["sys", "kernel", "hostname"] => Ok(file(k, path, format!("{}\n", k.config.hostname))),
        ["sys", "kernel", "pid_max"] => Ok(file(k, path, "32768\n".into())),
        ["sys", "kernel", "random", "boot_id"] => Ok(file(
            k,
            path,
            "a0b1c2d3-e4f5-4a6b-8c7d-9e0f1a2b3c4d\n".into(),
        )),
        ["sys", "kernel", "random", "uuid"] => Ok(file(
            k,
            path,
            "3c2b1a0f-9e8d-4c7b-a6f5-e4d3c2b1a0f9\n".into(),
        )),
        ["sys", "vm", "overcommit_memory"] => Ok(file(k, path, "1\n".into())),
        _ => Err(Errno::ENOENT),
    }
}

/// List a `/proc` directory.
pub(crate) fn list(emu: &Emulator, k: &Kernel, path: &str) -> Result<Vec<(String, u8)>, Errno> {
    let node = lookup(emu, k, path)?;
    if !node.is_dir() {
        return Err(Errno::ENOTDIR);
    }
    let c = components(k, path);
    let pid = k.config.pid.to_string();
    let s: Vec<&str> = c.iter().map(String::as_str).collect();
    let typed = |names: &[&str], base: &str| -> Vec<(String, u8)> {
        names
            .iter()
            .map(|n| {
                let t = match lookup(emu, k, &format!("{base}/{n}")) {
                    Ok(Node::Dir(_)) => DT_DIR,
                    Ok(Node::Symlink(..)) => DT_LNK,
                    _ => DT_REG,
                };
                (n.to_string(), t)
            })
            .collect()
    };
    let base = format!("/proc/{}", c.join("/"));
    let base = base.trim_end_matches('/').to_string();
    Ok(match s.as_slice() {
        [] => {
            let mut v = typed(GLOBAL_FILES, "/proc");
            v.push((pid, DT_DIR));
            v
        }
        [p] if *p == pid => typed(PROC_FILES, &base),
        [p, "task"] if *p == pid => live_threads(k).map(|t| (t.to_string(), DT_DIR)).collect(),
        [p, "task", t] if *p == pid && thread(k, t).is_some() => typed(PROC_FILES, &base),
        [p, "fd"] | [p, "task", _, "fd"] if *p == pid => k
            .fds
            .list()
            .into_iter()
            .map(|(fd, _)| (fd.to_string(), DT_LNK))
            .collect(),
        [p, "fdinfo"] | [p, "task", _, "fdinfo"] if *p == pid => k
            .fds
            .list()
            .into_iter()
            .map(|(fd, _)| (fd.to_string(), DT_REG))
            .collect(),
        [p, "net"] | [p, "task", _, "net"] if *p == pid => typed(NET_FILES, &base),
        ["sys"] => vec![("kernel".into(), DT_DIR), ("vm".into(), DT_DIR)],
        ["sys", "kernel"] => {
            let mut v = typed(&["osrelease", "ostype", "hostname", "pid_max"], &base);
            v.push(("random".into(), DT_DIR));
            v
        }
        ["sys", "kernel", "random"] => typed(&["boot_id", "uuid"], &base),
        ["sys", "vm"] => typed(&["overcommit_memory"], &base),
        _ => Vec::new(),
    })
}

fn process(emu: &Emulator, k: &Kernel, path: &str, rest: &[&str]) -> Result<Node, Errno> {
    let pid = k.config.pid;
    let (tid, rest) = match rest {
        ["task"] => return Ok(dir(k, path)),
        ["task", t, r @ ..] => (thread(k, t).ok_or(Errno::ENOENT)?, r),
        r => (pid, r),
    };
    let comm = comm(k, tid);
    Ok(match rest {
        [] => dir(k, path),
        ["maps"] => file(k, path, maps(emu)),
        ["status"] => file(k, path, status(emu, k, &comm, tid)),
        ["stat"] => file(k, path, stat(emu, k, &comm, tid)),
        ["statm"] => {
            let pages = total_mapped(emu) / 4096;
            file(
                k,
                path,
                format!("{pages} {} 100 10 0 {} 0\n", pages / 4, pages / 2),
            )
        }
        ["cmdline"] => file(k, path, format!("{}\0", k.config.process_name)),
        ["comm"] => file(k, path, format!("{comm}\n")),
        ["environ"] | ["auxv"] => file(k, path, String::new()),
        ["exe"] => link(k, path, k.config.exe_path.clone()),
        ["cwd"] => link(k, path, k.cwd.clone()),
        ["root"] => link(k, path, "/".into()),
        ["fd"] | ["fdinfo"] => dir(k, path),
        ["fd", n] => {
            let fd: i64 = n.parse().map_err(|_| Errno::ENOENT)?;
            let f = k.fds.get(fd).map_err(|_| Errno::ENOENT)?;
            let target = crate::fd::describe(&f.borrow());
            link(k, path, target)
        }
        ["fdinfo", n] => {
            let fd: i64 = n.parse().map_err(|_| Errno::ENOENT)?;
            let f = k.fds.get(fd).map_err(|_| Errno::ENOENT)?;
            let f = f.borrow();
            let cloexec = if k.fds.cloexec(fd).unwrap_or(false) {
                0o2_000_000
            } else {
                0
            };
            file(
                k,
                path,
                format!(
                    "pos:\t{}\nflags:\t0{:o}\nmnt_id:\t19\n",
                    f.pos,
                    f.flags | cloexec
                ),
            )
        }
        ["mounts"] => file(k, path, mounts()),
        ["cgroup"] => file(
            k,
            path,
            format!(
                "3:cpuset:/\n2:cpu:/apps\n1:cpuacct:/uid_{}/pid_{pid}\n",
                k.config.uid
            ),
        ),
        ["limits"] => file(k, path, limits()),
        ["oom_score_adj"] => file(k, path, "0\n".into()),
        ["wchan"] => file(k, path, wchan(k, tid).into()),
        ["net"] => dir(k, path),
        ["net", f] => file(k, path, crate::net::proc_net(k, f).ok_or(Errno::ENOENT)?),
        _ => return Err(Errno::ENOENT),
    })
}

/// Live thread ids, the idle pseudo-thread excluded.
fn live_threads(k: &Kernel) -> impl Iterator<Item = u32> + '_ {
    k.sched
        .threads
        .values()
        .filter(|t| t.alive() && t.tid != crate::sched::IDLE_TID)
        .map(|t| t.tid)
}

/// A live thread named by a `task/<tid>` component.
fn thread(k: &Kernel, name: &str) -> Option<u32> {
    let tid: u32 = name.parse().ok()?;
    live_threads(k).find(|&t| t == tid)
}

fn comm(k: &Kernel, tid: u32) -> String {
    let n = match k.sched.threads.get(&tid) {
        Some(t) if !t.name.is_empty() => &t.name,
        _ => &k.config.process_name,
    };
    n.chars().take(15).collect()
}

fn thread_mask(k: &Kernel, tid: u32) -> u64 {
    k.sched.threads.get(&tid).map_or(0, |t| t.sigmask)
}

fn total_mapped(emu: &Emulator) -> u64 {
    emu.memory().iter().map(|r| r.size()).sum()
}

/// `/proc/self/maps`, formatted like the kernel's `show_map_vma`.
pub fn maps(emu: &Emulator) -> String {
    let mut out = String::new();
    for r in emu.memory().iter() {
        let p = r.perm;
        let perms = format!(
            "{}{}{}p",
            if p.contains(rustidbg_core::Perm::READ) {
                'r'
            } else {
                '-'
            },
            if p.contains(rustidbg_core::Perm::WRITE) {
                'w'
            } else {
                '-'
            },
            if p.contains(rustidbg_core::Perm::EXEC) {
                'x'
            } else {
                '-'
            },
        );
        let name = if r.name.starts_with("[rustidbg") {
            ""
        } else {
            r.name.as_str()
        };
        let ino = if name.starts_with('/') {
            1000 + (r.start >> 12) % 100_000
        } else {
            0
        };
        let dev = if ino != 0 { "fd:00" } else { "00:00" };
        let line = format!(
            "{:08x}-{:08x} {perms} {:08x} {dev} {ino}",
            r.start, r.end, 0
        );
        if name.is_empty() {
            out.push_str(&line);
        } else {
            out.push_str(&format!("{line:<72} {name}"));
        }
        out.push('\n');
    }
    out
}

fn status(emu: &Emulator, k: &Kernel, comm: &str, tid: u32) -> String {
    let c = &k.config;
    let vm_kb = total_mapped(emu) / 1024;
    format!(
        "Name:\t{comm}\nUmask:\t{:04o}\nState:\t{state}\nTgid:\t{pid}\nNgid:\t0\nPid:\t{tid}\nPPid:\t{ppid}\n\
TracerPid:\t0\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nGid:\t{gid}\t{gid}\t{gid}\t{gid}\nFDSize:\t64\n\
Groups:\t3003 9997 {gid}\nVmPeak:\t{vm_kb} kB\nVmSize:\t{vm_kb} kB\nVmLck:\t0 kB\nVmPin:\t0 kB\n\
VmHWM:\t{rss} kB\nVmRSS:\t{rss} kB\nVmData:\t{data} kB\nVmStk:\t{stk} kB\nVmExe:\t20 kB\nVmLib:\t{lib} kB\n\
VmPTE:\t200 kB\nVmSwap:\t0 kB\nThreads:\t{threads}\nSigQ:\t{sigq}/6517\nSigPnd:\t{pnd:016x}\n\
ShdPnd:\t0000000000000000\nSigBlk:\t{mask:016x}\nSigIgn:\t{ign:016x}\nSigCgt:\t{cgt:016x}\n\
CapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\n\
CapBnd:\t0000000000000000\nCapAmb:\t0000000000000000\nSeccomp:\t0\nCpus_allowed:\tf\n\
Cpus_allowed_list:\t0-3\nMems_allowed:\t1\nMems_allowed_list:\t0\n\
voluntary_ctxt_switches:\t150\nnonvoluntary_ctxt_switches:\t37\n",
        k.umask,
        pid = c.pid,
        ppid = c.ppid,
        uid = c.uid,
        gid = c.gid,
        rss = vm_kb / 3,
        data = vm_kb / 4,
        stk = emu.stack_size() / 1024,
        lib = vm_kb / 2,
        threads = live_threads(k).count(),
        mask = thread_mask(k, tid),
        cgt = caught(k),
        ign = ignored(k),
        state = state(k, tid).1,
        pnd = pending(k, tid),
        sigq = pending(k, tid).count_ones(),
    )
}

fn stat(emu: &Emulator, k: &Kernel, comm: &str, tid: u32) -> String {
    let c = &k.config;
    let vsize = total_mapped(emu);
    let start = 1000;
    let utime = k.started.elapsed().as_millis() as u64 / 10;
    format!(
        "{tid} ({comm}) {state} {ppid} {pid} {pid} 0 -1 4194624 2000 0 0 0 {utime} 5 0 0 20 0 {threads} 0 {start} {vsize} {rss} \
18446744073709551615 1 1 0 0 0 0 {mask} 4096 {cgt} 0 0 0 17 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n",
        ppid = c.ppid,
        pid = c.pid,
        state = state(k, tid).0,
        rss = vsize / 4096 / 3,
        threads = live_threads(k).count(),
        mask = thread_mask(k, tid),
        cgt = caught(k),
    )
}

/// Signals with a handler (`SigCgt`).
fn caught(k: &Kernel) -> u64 {
    k.sigactions
        .iter()
        .filter(|(_, a)| a.handler > 1)
        .fold(0, |m, (&s, _)| m | crate::signal::bit(s))
}

/// Signals set to `SIG_IGN` (`SigIgn`).
fn ignored(k: &Kernel) -> u64 {
    k.sigactions
        .iter()
        .filter(|(_, a)| a.handler == 1)
        .fold(0, |m, (&s, _)| m | crate::signal::bit(s))
}

fn pending(k: &Kernel, tid: u32) -> u64 {
    k.sched.threads.get(&tid).map_or(0, |t| {
        t.pending.keys().fold(0, |m, &s| m | crate::signal::bit(s))
    })
}

/// The scheduler state of a thread as `/proc` shows it: the running thread
/// is `R`, a blocked one `S`.
fn state(k: &Kernel, tid: u32) -> (char, &'static str) {
    use crate::sched::State;
    match k.sched.threads.get(&tid).map(|t| &t.state) {
        Some(State::Blocked { .. }) => ('S', "S (sleeping)"),
        Some(State::Exited) => ('Z', "Z (zombie)"),
        _ => ('R', "R (running)"),
    }
}

/// The kernel function a blocked thread sleeps in (`wchan`).
fn wchan(k: &Kernel, tid: u32) -> &'static str {
    use crate::sched::{State, Wait};
    match k.sched.threads.get(&tid).map(|t| &t.state) {
        Some(State::Blocked { wait, .. }) => match wait {
            Wait::Futex { .. } => "futex_wait_queue_me",
            Wait::Sleep { .. } => "hrtimer_nanosleep",
            Wait::Io { .. } => "poll_schedule_timeout",
            Wait::SigSuspend | Wait::Signals { .. } => "sigsuspend",
            Wait::Host => "futex_wait_queue_me",
        },
        _ => "0",
    }
}

fn cpuinfo(arch: Arch) -> String {
    let mut out = String::new();
    match arch {
        Arch::Arm64 => {
            for i in 0..4 {
                out.push_str(&format!(
                    "processor\t: {i}\nBogoMIPS\t: 38.40\nFeatures\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 cpuid\n\
CPU implementer\t: 0x51\nCPU architecture: 8\nCPU variant\t: 0xa\nCPU part\t: 0x801\nCPU revision\t: 4\n\n"
                ));
            }
        }
        Arch::Arm32 => {
            for i in 0..4 {
                out.push_str(&format!(
                    "processor\t: {i}\nmodel name\t: ARMv7 Processor rev 4 (v7l)\nBogoMIPS\t: 38.40\n\
Features\t: half thumb fastmult vfp edsp neon vfpv3 tls vfpv4 idiva idivt lpae evtstrm aes pmull sha1 sha2 crc32\n\
CPU implementer\t: 0x51\nCPU architecture: 7\nCPU variant\t: 0xa\nCPU part\t: 0x801\nCPU revision\t: 4\n\n"
                ));
            }
        }
    }
    out.push_str("Hardware\t: Qualcomm Technologies, Inc MSM8998\n");
    out
}

fn meminfo() -> String {
    "MemTotal:        3794356 kB\nMemFree:          151640 kB\nMemAvailable:    1626644 kB\n\
Buffers:           70484 kB\nCached:          1489500 kB\nSwapCached:        17260 kB\n\
Active:          1636780 kB\nInactive:         889952 kB\nSwapTotal:       2097148 kB\n\
SwapFree:        1557324 kB\nDirty:               240 kB\nMapped:           612028 kB\n\
Shmem:             19892 kB\nSlab:             201740 kB\nVmallocTotal:   263061440 kB\n"
        .into()
}

fn version(k: &Kernel) -> String {
    format!(
        "Linux version {} (android-build@rustidbg) (clang version 9.0.3) #1 SMP PREEMPT Wed Jun 3 12:00:00 UTC 2020\n",
        k.config.kernel_release
    )
}

fn global_stat(k: &Kernel) -> String {
    let mut out = String::from("cpu  71440 8166 49871 2219567 6183 0 1716 0 0 0\n");
    for i in 0..4 {
        out.push_str(&format!(
            "cpu{i} 17860 2041 12467 554891 1545 0 429 0 0 0\n"
        ));
    }
    out.push_str(&format!(
        "intr 0\nctxt 21453254\nbtime {}\nprocesses 9542\nprocs_running 1\nprocs_blocked 0\n",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() - 3600)
            .unwrap_or(0)
            .saturating_sub(k.started.elapsed().as_secs())
    ));
    out
}

fn mounts() -> String {
    "rootfs / rootfs ro,seclabel,relatime 0 0\n\
tmpfs /dev tmpfs rw,seclabel,nosuid,relatime,mode=755 0 0\n\
proc /proc proc rw,relatime,gid=3009,hidepid=2 0 0\n\
sysfs /sys sysfs rw,seclabel,relatime 0 0\n\
/dev/block/dm-0 /system ext4 ro,seclabel,relatime,data=ordered 0 0\n\
/dev/block/dm-2 /data ext4 rw,seclabel,nosuid,nodev,noatime,noauto_da_alloc,data=ordered 0 0\n"
        .into()
}

fn limits() -> String {
    "Limit                     Soft Limit           Hard Limit           Units     \n\
Max cpu time              unlimited            unlimited            seconds   \n\
Max file size             unlimited            unlimited            bytes     \n\
Max data size             unlimited            unlimited            bytes     \n\
Max stack size            8388608              unlimited            bytes     \n\
Max core file size        0                    unlimited            bytes     \n\
Max processes             6517                 6517                 processes \n\
Max open files            1024                 4096                 files     \n"
        .into()
}
