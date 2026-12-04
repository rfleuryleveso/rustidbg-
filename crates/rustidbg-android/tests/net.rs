//! Sockets, I/O multiplexing and device services through Bionic, on both
//! ABIs, with the `libfix_net.so` fixture.

use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;

use rustidbg_android::{AndroidConfig, AndroidEmulator};
use rustidbg_core::Arch;
use rustidbg_elf::ModuleId;
use rustidbg_linux::{Errno, Network, RemoteStream, SockAddr, Sysno};

const ARCHES: [Arch; 2] = [Arch::Arm64, Arch::Arm32];

fn fixture(arch: Arch, name: &str) -> PathBuf {
    let abi = match arch {
        Arch::Arm64 => "arm64-v8a",
        Arch::Arm32 => "armeabi-v7a",
    };
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../rustidbg-elf/tests/fixtures")
        .join(abi)
        .join(name)
}

fn load(arch: Arch) -> (AndroidEmulator, ModuleId) {
    let _ = env_logger::builder().is_test(true).try_init();
    let mut a =
        AndroidEmulator::new(AndroidConfig::new(arch)).unwrap_or_else(|e| panic!("{arch:?}: {e}"));
    a.emu.set_instruction_limit(50_000_000);
    a.linux.vfs().add_dir("/data/local/tmp");
    let m = a
        .load_library_file(fixture(arch, "libfix_net.so"))
        .unwrap_or_else(|e| panic!("{arch:?}: {e}"));
    (a, m)
}

fn call(a: &mut AndroidEmulator, m: ModuleId, name: &str) -> i64 {
    let arch = a.arch();
    let r = a
        .call_symbol(m, name, &[])
        .unwrap_or_else(|e| panic!("{arch:?} {name}: {e}"));
    match arch {
        Arch::Arm64 => r as i64,
        Arch::Arm32 => r as u32 as i32 as i64,
    }
}

/// Run `name` on both ABIs and check its result.
fn check(name: &str, want: i64) {
    for arch in ARCHES {
        let (mut a, m) = load(arch);
        assert_eq!(call(&mut a, m, name), want, "{arch:?} {name}");
    }
}

#[test]
fn tcp_echo_between_threads() {
    check("n_tcp_echo", 11);
}

#[test]
fn tcp_connect_refused_and_nonblocking() {
    check("n_tcp_connect_states", 0);
}

#[test]
fn udp_on_loopback() {
    check("n_udp", 0);
}

#[test]
fn scm_rights_passes_a_descriptor() {
    check("n_scm_rights", 0);
}

#[test]
fn unix_abstract_seqpacket_and_path_sockets() {
    check("n_unix_kinds", 0);
}

#[test]
fn poll_times_out_in_virtual_time() {
    for arch in ARCHES {
        let (mut a, m) = load(arch);
        let dt = call(&mut a, m, "n_poll_timeout");
        assert!((1500..1600).contains(&dt), "{arch:?}: {dt} ms");
        let vt = a.linux.virtual_time().as_millis();
        assert!(vt >= 1400, "{arch:?}: virtual {vt} ms, dt {dt}");
    }
}

#[test]
fn select_waits_for_another_thread() {
    check("n_select", 1);
}

#[test]
fn epoll_edge_and_level_triggered() {
    check("n_epoll", 0);
}

#[test]
fn eventfd_counter_and_semaphore() {
    check("n_eventfd", 0);
}

#[test]
fn timerfd_counts_expirations() {
    check("n_timerfd", 10);
}

#[test]
fn signalfd_reads_a_blocked_signal() {
    check("n_signalfd", 10);
}

#[test]
fn offline_by_default() {
    check("n_unreachable", Errno::ENETUNREACH.0 as i64);
}

/// A scripted server: a web server on 93.184.216.34:80 and a DNS server on
/// 8.8.8.8:53. Records what the guest sent.
#[derive(Clone, Default)]
struct Scripted {
    log: Rc<RefCell<Vec<String>>>,
}

struct Http {
    request: Vec<u8>,
    reply: Option<Vec<u8>>,
    log: Rc<RefCell<Vec<String>>>,
}

impl RemoteStream for Http {
    fn send(&mut self, data: &[u8]) -> Result<usize, Errno> {
        self.request.extend_from_slice(data);
        if self.request.ends_with(b"\r\n\r\n") {
            self.log
                .borrow_mut()
                .push(String::from_utf8_lossy(&self.request).into_owned());
            self.reply = Some(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nhi".to_vec());
        }
        Ok(data.len())
    }

    fn recv(&mut self, max: usize) -> Result<Vec<u8>, Errno> {
        match &mut self.reply {
            None => Err(Errno::EAGAIN),
            Some(r) if r.is_empty() => Ok(Vec::new()), // closed
            Some(r) => {
                let n = max.min(r.len()).min(10); // in pieces
                Ok(r.drain(..n).collect())
            }
        }
    }
}

impl Network for Scripted {
    fn connect(&mut self, to: &SockAddr) -> Result<Box<dyn RemoteStream>, Errno> {
        self.log.borrow_mut().push(format!("connect {to}"));
        match to.to_string().as_str() {
            "93.184.216.34:80" => Ok(Box::new(Http {
                request: Vec::new(),
                reply: None,
                log: self.log.clone(),
            })),
            _ => Err(Errno::ECONNREFUSED),
        }
    }

    fn datagram(
        &mut self,
        from: &SockAddr,
        to: &SockAddr,
        data: &[u8],
    ) -> Result<Vec<Vec<u8>>, Errno> {
        self.log.borrow_mut().push(format!(
            "udp {from} -> {to}: {}",
            String::from_utf8_lossy(data)
        ));
        Ok(vec![b"answer".to_vec()])
    }
}

#[test]
fn scripted_network_serves_http_and_udp() {
    for arch in ARCHES {
        let (mut a, m) = load(arch);
        let net = Scripted::default();
        a.linux.set_network(net.clone());
        let n = call(&mut a, m, "n_http_get");
        let reply = a.call_symbol(m, "n_http_reply", &[]).unwrap();
        let reply = a.emu.read_string(reply).unwrap();
        assert_eq!(
            reply, "HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nhi",
            "{arch:?}"
        );
        assert_eq!(n, reply.len() as i64);
        assert_eq!(call(&mut a, m, "n_udp_remote"), 6, "{arch:?}");
        let log = net.log.borrow();
        assert_eq!(log[0], "connect 93.184.216.34:80");
        assert!(log[1].starts_with("GET / HTTP/1.0\r\nHost: example.com"));
        assert!(
            log[2].starts_with("udp 10.0.2.15:") && log[2].ends_with(" -> 8.8.8.8:53: query"),
            "{}",
            log[2]
        );
    }
}

#[test]
fn property_service_sets_properties() {
    for arch in ARCHES {
        let (mut a, m) = load(arch);
        assert_eq!(call(&mut a, m, "n_properties"), 0, "{arch:?}");
        // The host sees the value too.
        assert_eq!(
            a.property("debug.rustidbg.flag").unwrap().as_deref(),
            Some("on")
        );
    }
}

#[test]
fn logdw_reaches_the_logcat() {
    for arch in ARCHES {
        let (mut a, m) = load(arch);
        assert_eq!(call(&mut a, m, "n_logdw"), 0, "{arch:?}");
        assert!(
            a.logcat_lines()
                .contains(&"I/rawtag: raw message".to_string()),
            "{arch:?}: {:?}",
            a.logcat_lines()
        );
    }
}

#[test]
fn sigpipe_unless_nosignal() {
    check("n_sigpipe", 1);
}

#[test]
fn signal_interrupts_or_restarts_a_blocked_read() {
    for arch in ARCHES {
        for (restart, want) in [(0, Errno::EINTR.0 as i64), (1, 1001)] {
            let (mut a, m) = load(arch);
            let r = a.call_symbol(m, "n_eintr", &[restart]).unwrap() as u32 as i32;
            assert_eq!(r as i64, want, "{arch:?} SA_RESTART={restart}");
        }
    }
}

#[test]
fn proc_net_lists_sockets() {
    check("n_proc_net", 0);
}

#[test]
fn networking_needs_no_unimplemented_syscall() {
    let all = [
        "n_tcp_echo",
        "n_tcp_connect_states",
        "n_udp",
        "n_scm_rights",
        "n_unix_kinds",
        "n_poll_timeout",
        "n_select",
        "n_epoll",
        "n_eventfd",
        "n_timerfd",
        "n_signalfd",
        "n_unreachable",
        "n_properties",
        "n_logdw",
        "n_sigpipe",
        "n_proc_net",
    ];
    for arch in ARCHES {
        let (mut a, m) = load(arch);
        for f in all {
            call(&mut a, m, f);
        }
        let stats = a.linux.stats();
        let missing: Vec<&str> = stats
            .iter()
            .filter(|(_, s)| s.unimplemented > 0)
            .map(|(n, _)| n.name())
            .collect();
        assert!(missing.is_empty(), "{arch:?}: {missing:?}");
        assert!(a.linux.unknown_syscalls().is_empty());
        for s in [
            Sysno::socket,
            Sysno::connect,
            Sysno::accept4,
            Sysno::epoll_ctl,
        ] {
            assert!(
                stats.get(&s).is_some_and(|st| st.calls > 0),
                "{arch:?}: {s:?}"
            );
        }
    }
}
