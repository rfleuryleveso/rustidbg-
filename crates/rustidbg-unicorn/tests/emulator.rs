//! End-to-end tests of `rustidbg-core`'s emulator on the Unicorn backend,
//! using hand-assembled code blobs for ARM64, ARM32 ARM state and Thumb.

#[path = "support/blobs.rs"]
mod blobs;

use std::cell::Cell;
use std::rc::Rc;

use blobs::*;
use rustidbg_core::emulator::{RETURN_SENTINEL, STACK_TOP};
use rustidbg_core::{Arch, Emulator, EmulatorConfig, Error, Perm, Reg, SyscallHandler, PAGE_SIZE};
use rustidbg_unicorn::UnicornBackend;

const CODE: u64 = 0x10000;

fn emu(arch: Arch) -> Emulator {
    let backend = UnicornBackend::new(arch).expect("backend");
    let mut emu = Emulator::new(Box::new(backend), EmulatorConfig::default()).expect("emulator");
    emu.map_fixed(CODE, 0x10000, Perm::RX, "code").unwrap();
    emu.set_instruction_limit(1_000_000);
    emu
}

/// Load `code` at `slot` (in units of 0x100 bytes) inside the code region.
fn load(emu: &mut Emulator, slot: u64, code: &[u8]) -> u64 {
    let addr = CODE + slot * 0x100;
    emu.patch_code(addr, code).unwrap();
    addr
}

// ------------------------------------------------------------------ ARM64

#[test]
fn a64_simple_call() {
    let mut e = emu(Arch::Arm64);
    let f = load(&mut e, 0, A64_ADD);
    assert_eq!(e.call(f, &[2, 3]).unwrap(), 5);
    assert_eq!(e.call(f, &[u64::MAX, 2]).unwrap(), 1);
    // The stack is unwound after a top-level call.
    assert_eq!(e.reg(Reg::Sp).unwrap(), STACK_TOP);
    assert_eq!(e.depth(), 0);
}

#[test]
fn a64_stack_arguments() {
    let mut e = emu(Arch::Arm64);
    let f = load(&mut e, 0, A64_SUM10);
    let args: Vec<u64> = (1..=10).collect();
    assert_eq!(e.call(f, &args).unwrap(), 55);
}

#[test]
fn a64_host_callback() {
    let mut e = emu(Arch::Arm64);
    let f = load(&mut e, 0, A64_CALL_CB_PLUS1);
    let hits = Rc::new(Cell::new(0));
    let h = hits.clone();
    let cb = e
        .register_callback("double", move |emu| {
            h.set(h.get() + 1);
            Ok(emu.arg(0)? * 2)
        })
        .unwrap();
    assert_eq!(e.callback_name(cb), Some("double"));
    assert_eq!(e.call(f, &[21, cb]).unwrap(), 43);
    assert_eq!(hits.get(), 1);
}

#[test]
fn a64_nested_guest_call_from_callback() {
    let mut e = emu(Arch::Arm64);
    let add = load(&mut e, 0, A64_ADD);
    let outer = load(&mut e, 1, A64_NESTED);
    let cb = e
        .register_callback("nested", move |emu| {
            let (a, b) = (emu.arg(0)?, emu.arg(1)?);
            assert_eq!(emu.depth(), 1);
            emu.call(add, &[a, b])
        })
        .unwrap();
    // (3 + 4) via the nested call, then + 100 from x19 in the outer frame.
    assert_eq!(e.call(outer, &[3, 4, cb]).unwrap(), 107);
    assert_eq!(e.reg(Reg::Sp).unwrap(), STACK_TOP);
}

#[test]
fn a64_callback_error_propagates() {
    let mut e = emu(Arch::Arm64);
    let f = load(&mut e, 0, A64_CALL_CB_PLUS1);
    let cb = e
        .register_callback("fails", |_| Err(Error::Other("boom".into())))
        .unwrap();
    match e.call(f, &[0, cb]) {
        Err(Error::Callback { name, msg }) => {
            assert_eq!(name, "fails");
            assert!(msg.contains("boom"));
        }
        other => panic!("unexpected {other:?}"),
    }
    // The emulator stays usable after a failed call.
    let add = load(&mut e, 1, A64_ADD);
    assert_eq!(e.call(add, &[1, 1]).unwrap(), 2);
}

struct FakePid;

impl SyscallHandler for FakePid {
    fn syscall(&self, emu: &mut Emulator) -> rustidbg_core::Result<()> {
        let nr = match emu.arch() {
            Arch::Arm64 => emu.reg(Reg::X(8))?,
            Arch::Arm32 => emu.reg(Reg::X(7))?,
        };
        emu.set_reg(Reg::X(0), 1000 + nr)
    }
}

#[test]
fn a64_syscall_dispatch() {
    let mut e = emu(Arch::Arm64);
    let f = load(&mut e, 0, A64_GETPID);
    // No handler: ENOSYS.
    assert_eq!(e.call(f, &[]).unwrap() as i64, -38);
    e.set_syscall_handler(Rc::new(FakePid));
    assert_eq!(e.call(f, &[]).unwrap(), 1172);
}

#[test]
fn a64_unmapped_access_is_an_error() {
    let mut e = emu(Arch::Arm64);
    let f = load(&mut e, 0, A64_NULL_DEREF);
    let err = e.call(f, &[]).unwrap_err();
    assert!(matches!(err, Error::Backend { .. }), "{err:?}");
    assert_eq!(e.depth(), 0);
}

#[test]
fn a64_breakpoint_is_an_exception() {
    let mut e = emu(Arch::Arm64);
    let f = load(&mut e, 0, A64_BRK);
    let err = e.call(f, &[]).unwrap_err();
    assert!(matches!(err, Error::Exception { .. }), "{err:?}");
}

#[test]
fn a64_instruction_limit_stops_runaway_code() {
    let mut e = emu(Arch::Arm64);
    let f = load(&mut e, 0, A64_LOOP);
    e.set_instruction_limit(1000);
    let err = e.call(f, &[]).unwrap_err();
    assert!(
        matches!(err, Error::UnexpectedStop { pc } if pc == f),
        "{err:?}"
    );
}

#[test]
fn a64_floating_point_is_enabled() {
    let mut e = emu(Arch::Arm64);
    let f = load(&mut e, 0, A64_FADD);
    let r = e.call(f, &[1.5f64.to_bits(), 2.25f64.to_bits()]).unwrap();
    assert_eq!(f64::from_bits(r), 3.75);
}

#[test]
fn a64_tls_register() {
    let mut e = emu(Arch::Arm64);
    let f = load(&mut e, 0, A64_TLS);
    e.set_reg(Reg::Tls, 0x1234_5678_9abc).unwrap();
    assert_eq!(e.call(f, &[]).unwrap(), 0x1234_5678_9abc);
}

#[test]
fn a64_code_trace() {
    let mut e = emu(Arch::Arm64);
    let f = load(&mut e, 0, A64_ADD);
    let seen = Rc::new(std::cell::RefCell::new(Vec::new()));
    let s = seen.clone();
    e.set_code_trace(Some(Box::new(move |addr, size| {
        s.borrow_mut().push((addr, size))
    })))
    .unwrap();
    e.call(f, &[1, 2]).unwrap();
    e.set_code_trace(None).unwrap();
    e.call(f, &[1, 2]).unwrap();
    assert_eq!(*seen.borrow(), vec![(f, 4), (f + 4, 4)]);
}

#[test]
fn a64_unregistered_callback_traps() {
    let mut e = emu(Arch::Arm64);
    let f = load(&mut e, 0, A64_CALL_CB_PLUS1);
    let cb = e.register_callback("tmp", |_| Ok(0)).unwrap();
    e.unregister_callback(cb).unwrap();
    assert!(e.callback_name(cb).is_none());
    assert!(e.call(f, &[0, cb]).is_err());
    // The freed slot is reused.
    let cb2 = e.register_callback("again", |emu| emu.arg(0)).unwrap();
    assert_eq!(cb2, cb);
    assert_eq!(e.call(f, &[9, cb2]).unwrap(), 10);
}

// ------------------------------------------------------------------ ARM32

#[test]
fn arm_simple_call() {
    let mut e = emu(Arch::Arm32);
    let f = load(&mut e, 0, ARM_ADD);
    assert_eq!(e.call(f, &[2, 3]).unwrap(), 5);
    // Results wrap to 32 bits.
    assert_eq!(e.call(f, &[0xffff_ffff, 2]).unwrap(), 1);
    assert_eq!(e.reg(Reg::Sp).unwrap(), STACK_TOP);
}

#[test]
fn arm_stack_arguments() {
    let mut e = emu(Arch::Arm32);
    let f = load(&mut e, 0, ARM_SUM6);
    assert_eq!(e.call(f, &[1, 2, 3, 4, 5, 6]).unwrap(), 21);
}

#[test]
fn thumb_call() {
    let mut e = emu(Arch::Arm32);
    let f = load(&mut e, 0, THUMB_ADD);
    assert_eq!(e.call(f | 1, &[40, 2]).unwrap(), 42);
    // Back in ARM state afterwards.
    let g = load(&mut e, 1, ARM_ADD);
    assert_eq!(e.call(g, &[1, 2]).unwrap(), 3);
}

#[test]
fn thumb_to_arm_callback_interworking() {
    let mut e = emu(Arch::Arm32);
    let f = load(&mut e, 0, THUMB_CALL_CB_PLUS1);
    let cb = e
        .register_callback("triple", |emu| Ok(emu.arg(0)? * 3))
        .unwrap();
    assert_eq!(cb & 1, 0, "ARM32 callback stubs are ARM state");
    assert_eq!(e.call(f | 1, &[5, cb]).unwrap(), 16);
}

#[test]
fn arm_callback_64bit_return() {
    let mut e = emu(Arch::Arm32);
    let f = load(&mut e, 0, THUMB_CALL_R0);
    let cb = e.register_callback("wide", |_| Ok(0x1_0000_0002)).unwrap();
    assert_eq!(e.call64(f | 1, &[cb]).unwrap(), 0x1_0000_0002);
    assert_eq!(e.call(f | 1, &[cb]).unwrap(), 2);
}

#[test]
fn arm_nested_guest_call_from_callback() {
    let mut e = emu(Arch::Arm32);
    let add = load(&mut e, 0, THUMB_ADD) | 1;
    let outer = load(&mut e, 1, THUMB_NESTED) | 1;
    let cb = e
        .register_callback("nested", move |emu| {
            let (a, b) = (emu.arg(0)?, emu.arg(1)?);
            emu.call(add, &[a, b])
        })
        .unwrap();
    assert_eq!(e.call(outer, &[3, 4, cb]).unwrap(), 107);
    assert_eq!(e.reg(Reg::Sp).unwrap(), STACK_TOP);
}

#[test]
fn arm_syscall_dispatch_arm_and_thumb() {
    let mut e = emu(Arch::Arm32);
    let a = load(&mut e, 0, ARM_GETPID);
    let t = load(&mut e, 1, THUMB_GETPID) | 1;
    assert_eq!(e.call(a, &[]).unwrap(), (-38i32) as u32 as u64);
    e.set_syscall_handler(Rc::new(FakePid));
    assert_eq!(e.call(a, &[]).unwrap(), 1020);
    assert_eq!(e.call(t, &[]).unwrap(), 1020);
}

#[test]
fn arm_vfp_is_enabled() {
    let mut e = emu(Arch::Arm32);
    let f = load(&mut e, 0, ARM_VFP);
    let (a, b) = (1.5f64.to_bits(), 2.25f64.to_bits());
    let r = e
        .call64(f, &[a & 0xffff_ffff, a >> 32, b & 0xffff_ffff, b >> 32])
        .unwrap();
    assert_eq!(f64::from_bits(r), 3.75);
}

#[test]
fn thumb_hardware_divide() {
    let mut e = emu(Arch::Arm32);
    let f = load(&mut e, 0, THUMB_SDIV) | 1;
    assert_eq!(e.call(f, &[100, 7]).unwrap(), 14);
    assert_eq!(
        e.call(f, &[(-100i32) as u32 as u64, 7]).unwrap() as u32 as i32,
        -14
    );
}

#[test]
fn arm_tls_register() {
    let mut e = emu(Arch::Arm32);
    let f = load(&mut e, 0, ARM_TLS);
    e.set_reg(Reg::Tls, 0xdead_b000).unwrap();
    assert_eq!(e.call(f, &[]).unwrap(), 0xdead_b000);
}

#[test]
fn arm_breakpoint_is_an_exception() {
    let mut e = emu(Arch::Arm32);
    let f = load(&mut e, 0, ARM_BKPT);
    assert!(matches!(e.call(f, &[]), Err(Error::Exception { .. })));
}

// ----------------------------------------------------------------- memory

#[test]
fn mmap_unmap_protect_roundtrip() {
    for arch in [Arch::Arm32, Arch::Arm64] {
        let mut e = emu(arch);
        let a = e
            .mmap(0, 3 * PAGE_SIZE, Perm::RW, "[anon:test]", false)
            .unwrap();
        assert!(a >= rustidbg_core::emulator::MMAP_BASE);
        e.write_u64(a, 0x1122_3344_5566_7788).unwrap();
        assert_eq!(e.read_u64(a).unwrap(), 0x1122_3344_5566_7788);
        assert_eq!(e.read_u32(a).unwrap(), 0x5566_7788);
        assert_eq!(e.read_u16(a + 6).unwrap(), 0x1122);
        e.write_ptr(a + 8, 0xabcd).unwrap();
        assert_eq!(e.read_ptr(a + 8).unwrap(), 0xabcd);

        // A hinted allocation is honoured when the range is free.
        let hint = a + 0x10_0000;
        assert_eq!(
            e.mmap(hint, PAGE_SIZE, Perm::RW, "hint", false).unwrap(),
            hint
        );
        // A conflicting hint falls back to another address.
        let b = e.mmap(a, PAGE_SIZE, Perm::RW, "b", false).unwrap();
        assert_ne!(b, a);

        e.protect(a + PAGE_SIZE, PAGE_SIZE, Perm::READ).unwrap();
        assert_eq!(e.region(a + PAGE_SIZE).unwrap().perm, Perm::READ);
        assert_eq!(e.region(a).unwrap().perm, Perm::RW);
        assert!(e.protect(0x1000_0000, PAGE_SIZE, Perm::READ).is_err());

        e.unmap(a + PAGE_SIZE, PAGE_SIZE).unwrap();
        assert!(e.region(a + PAGE_SIZE).is_none());
        assert!(e.read_u8(a + PAGE_SIZE).is_err());
        assert_eq!(e.read_u64(a).unwrap(), 0x1122_3344_5566_7788);

        // MAP_FIXED over an existing mapping replaces it with zeroed memory.
        e.mmap(a, PAGE_SIZE, Perm::RW, "fixed", true).unwrap();
        assert_eq!(e.read_u64(a).unwrap(), 0);
        assert_eq!(e.region(a).unwrap().name, "fixed");
    }
}

#[test]
fn cstrings_across_page_boundary() {
    let mut e = emu(Arch::Arm64);
    let a = e.mmap(0, PAGE_SIZE, Perm::RW, "s", false).unwrap();
    // "hello" ends exactly at the end of the mapping, without a terminator.
    let at = a + PAGE_SIZE - 5;
    e.write_bytes(at, b"hello").unwrap();
    assert_eq!(e.read_cstr(at, 5).unwrap(), b"hello");
    assert!(e.read_cstr(at, 100).is_err());
    e.write_cstr(a, b"abc").unwrap();
    assert_eq!(e.read_string(a).unwrap(), "abc");
}

#[test]
fn reserved_regions_exist() {
    for arch in [Arch::Arm32, Arch::Arm64] {
        let e = emu(arch);
        assert_eq!(e.region(STACK_TOP - 1).unwrap().name, "[stack]");
        assert_eq!(e.region(RETURN_SENTINEL).unwrap().perm, Perm::RX);
    }
}

#[test]
fn invalid_register_is_rejected() {
    let e = emu(Arch::Arm32);
    assert!(e.reg(Reg::X(20)).is_err());
    let e = emu(Arch::Arm64);
    assert!(e.reg(Reg::X(31)).is_err());
}

// ---------------------------------------------------- typed calls (both ABIs)

#[test]
fn typed_call_mixed_fp_arguments() {
    use rustidbg_core::Arg;
    for (arch, code) in [(Arch::Arm64, A64_MIXED_FP), (Arch::Arm32, ARM_MIXED_FP)] {
        let mut e = emu(arch);
        let f = load(&mut e, 0, code);
        // f(int a, double b, long long c, float d) = a + b + c + d
        let r = e
            .call_args(
                f,
                &[
                    Arg::Int(3),
                    Arg::Double(0.25),
                    Arg::Long(40),
                    Arg::Float(1.5),
                ],
            )
            .unwrap();
        assert_eq!(r.double(), 44.75, "{arch:?}");
    }
}

#[test]
fn arg_cursor_reads_what_call_args_passes() {
    use rustidbg_core::{Arg, ArgCursor};
    for arch in [Arch::Arm64, Arch::Arm32] {
        let mut e = emu(arch);
        let seen = Rc::new(std::cell::RefCell::new(Vec::new()));
        let s = seen.clone();
        let cb = e
            .register_callback("typed", move |emu| {
                let mut c = ArgCursor::new(emu)?;
                let mut v = s.borrow_mut();
                v.push(c.int(emu)? as f64);
                v.push(c.double(emu)?);
                v.push(c.long(emu)? as f64);
                v.push(c.float(emu)? as f64);
                for _ in 0..9 {
                    v.push(c.long(emu)? as f64);
                    v.push(c.double(emu)?);
                }
                v.push(c.int(emu)? as f64);
                emu.double_ret(-2.5)
            })
            .unwrap();
        let mut args = vec![
            Arg::Int(1),
            Arg::Double(2.5),
            Arg::Long(1 << 40),
            Arg::Float(0.5),
        ];
        for i in 0..9u64 {
            args.push(Arg::Long(100 + i));
            args.push(Arg::Double(i as f64 + 0.125));
        }
        args.push(Arg::Int(7));
        let r = e.call_args(cb, &args).unwrap();
        assert_eq!(r.double(), -2.5, "{arch:?}");
        let mut want = vec![1.0, 2.5, (1u64 << 40) as f64, 0.5];
        for i in 0..9u64 {
            want.push((100 + i) as f64);
            want.push(i as f64 + 0.125);
        }
        want.push(7.0);
        assert_eq!(*seen.borrow(), want, "{arch:?}");
    }
}

// ------------------------------------------------- threads and signals hooks

/// Records faults and preemptions; on a fault it "handles" it by returning to
/// the caller with x0 = 0xbad.
#[derive(Default)]
struct Hooks {
    faults: std::cell::RefCell<Vec<(rustidbg_core::Fault, u64)>>,
    preempts: Cell<u32>,
    calls: Cell<i32>,
}

impl SyscallHandler for Hooks {
    fn syscall(&self, _: &mut Emulator) -> rustidbg_core::Result<()> {
        Ok(())
    }
    fn preempt(&self, emu: &mut Emulator) -> rustidbg_core::Result<()> {
        self.preempts.set(self.preempts.get() + 1);
        if self.preempts.get() == 3 {
            // Leave the loop: return to the caller.
            let lr = emu.reg(Reg::Lr)?;
            emu.set_reg(Reg::X(0), 77)?;
            emu.set_reg(Reg::Pc, lr)?;
        }
        Ok(())
    }
    fn call_enter(&self, _: &mut Emulator) {
        self.calls.set(self.calls.get() + 1);
    }
    fn call_exit(&self, _: &mut Emulator) {
        self.calls.set(self.calls.get() - 1);
    }
    fn fault(&self, emu: &mut Emulator, f: rustidbg_core::Fault) -> rustidbg_core::Result<bool> {
        self.faults.borrow_mut().push((f, emu.reg(Reg::Pc)?));
        let lr = emu.reg(Reg::Lr)?;
        emu.set_reg(Reg::X(0), 0xbad)?;
        emu.set_reg(Reg::Pc, lr)?;
        Ok(true)
    }
}

#[test]
fn fault_hook_sees_address_and_faulting_pc() {
    use rustidbg_core::{Fault, FaultKind};
    let mut e = emu(Arch::Arm64);
    let h = Rc::new(Hooks::default());
    e.set_syscall_handler(h.clone());
    let f = load(&mut e, 0, A64_NULL_DEREF);
    assert_eq!(e.call(f, &[]).unwrap(), 0xbad);
    let b = load(&mut e, 1, A64_BRK);
    assert_eq!(e.call(b, &[]).unwrap(), 0xbad);
    let faults = h.faults.borrow().clone();
    assert_eq!(
        faults[0],
        (
            Fault::Memory {
                kind: FaultKind::ReadUnmapped,
                addr: 0
            },
            f + 4
        )
    );
    // As in the kernel, the PC points at the breakpoint instruction itself.
    assert_eq!(faults[1], (Fault::Breakpoint, b));
    assert_eq!(h.calls.get(), 0, "call_enter/call_exit are balanced");
}

#[test]
fn quantum_preempts_spinning_code() {
    let mut e = emu(Arch::Arm64);
    let h = Rc::new(Hooks::default());
    e.set_syscall_handler(h.clone());
    let f = load(&mut e, 0, A64_LOOP);
    e.set_instruction_limit(0);
    e.set_quantum(Some(500));
    assert_eq!(e.call(f, &[]).unwrap(), 77);
    assert_eq!(h.preempts.get(), 3);
    // The instruction limit still catches runaway code across quanta.
    e.set_instruction_limit(1200);
    let err = e.call(f, &[]).unwrap_err();
    assert!(matches!(err, Error::UnexpectedStop { .. }), "{err:?}");
}

#[test]
fn cpu_context_round_trip() {
    for arch in [Arch::Arm64, Arch::Arm32] {
        let mut e = emu(arch);
        e.set_reg(Reg::X(5), 0x1234).unwrap();
        e.set_reg(Reg::D(3), 0x4009_21fb_5444_2d18).unwrap();
        e.set_reg(Reg::Tls, 0x7000).unwrap();
        let ctx = e.save_cpu().unwrap();
        e.set_reg(Reg::X(5), 0).unwrap();
        e.set_reg(Reg::D(3), 0).unwrap();
        e.set_reg(Reg::Tls, 0).unwrap();
        e.restore_cpu(&ctx).unwrap();
        assert_eq!(e.reg(Reg::X(5)).unwrap(), 0x1234, "{arch:?}");
        assert_eq!(e.reg(Reg::D(3)).unwrap(), 0x4009_21fb_5444_2d18, "{arch:?}");
        assert_eq!(e.reg(Reg::Tls).unwrap(), 0x7000, "{arch:?}");
    }
}
