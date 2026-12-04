//! `liblog` hooks: Android logging calls go to [`Logcat`] instead of the
//! logd socket. Messages are formatted by the guest's own `vsnprintf`.

use std::cell::RefCell;
use std::rc::Rc;

use rustidbg_core::{Arch, Emulator, Error, HostFn, Reg, Result};
use rustidbg_elf::SharedLinker;

/// One log message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogLine {
    /// `android_LogPriority`: 2 verbose ... 7 fatal.
    pub priority: u32,
    pub tag: String,
    pub message: String,
}

impl std::fmt::Display for LogLine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let p = match self.priority {
            2 => 'V',
            3 => 'D',
            4 => 'I',
            5 => 'W',
            6 => 'E',
            7 => 'F',
            _ => '?',
        };
        write!(f, "{p}/{}: {}", self.tag, self.message)
    }
}

/// Collected log messages.
pub type Logcat = Rc<RefCell<Vec<LogLine>>>;

const BUF: u64 = 4096;

/// Build a `va_list` for the variadic arguments of the current call, which
/// follow `named` word-sized named arguments. `scratch` needs 512 bytes.
fn va_list_here(emu: &mut Emulator, named: u8, scratch: u64) -> Result<u64> {
    let sp = emu.reg(Reg::Sp)?;
    match emu.arch() {
        Arch::Arm64 => {
            // Register save areas: x0..x7 (64 bytes) then q0..q7 (128 bytes).
            let gr = scratch + 32;
            let vr = gr + 64;
            for i in 0..8u8 {
                let x = emu.reg(Reg::X(i))?;
                emu.write_u64(gr + 8 * i as u64, x)?;
                let d = emu.reg(Reg::D(i))?;
                emu.write_u64(vr + 16 * i as u64, d)?;
                emu.write_u64(vr + 16 * i as u64 + 8, 0)?;
            }
            emu.write_u64(scratch, sp)?; // __stack
            emu.write_u64(scratch + 8, gr + 64)?; // __gr_top
            emu.write_u64(scratch + 16, vr + 128)?; // __vr_top
            let gr_offs = -8 * (8 - named as i32);
            emu.write_u32(scratch + 24, gr_offs as u32)?;
            emu.write_u32(scratch + 28, (-128i32) as u32)?;
            Ok(scratch)
        }
        Arch::Arm32 => {
            // Spill the unnamed core registers right below a copy of the
            // stack arguments, as a variadic prologue does.
            let base = (scratch + 16) & !7; // 8-aligned, like sp
            let spill = 4 - named.min(4) as u64;
            let start = base + 16 - 4 * spill;
            for k in 0..spill {
                let r = emu.reg(Reg::X(named + k as u8))?;
                emu.write_u32(start + 4 * k, r as u32)?;
            }
            let stack = emu.read_bytes(sp, 448)?;
            emu.write_bytes(base + 16, &stack)?;
            Ok(start)
        }
    }
}

fn format(
    emu: &mut Emulator,
    linker: &SharedLinker,
    fmt: u64,
    va: u64,
    out: u64,
) -> Result<String> {
    let vsnprintf = linker
        .borrow()
        .lookup_global("vsnprintf")
        .map(|s| s.addr)
        .ok_or_else(|| Error::Other("vsnprintf not found".into()))?;
    emu.call(vsnprintf, &[out, BUF, fmt, va])?;
    emu.read_string(out)
}

fn cstr(emu: &Emulator, p: u64) -> Result<String> {
    if p == 0 {
        return Ok(String::new());
    }
    Ok(String::from_utf8_lossy(&emu.read_cstr(p, 4096)?).into_owned())
}

pub(crate) fn push(log: &Logcat, priority: u32, tag: String, message: String) {
    let line = LogLine {
        priority,
        tag,
        message: message.trim_end_matches('\n').to_string(),
    };
    log::info!(target: "logcat", "{line}");
    log.borrow_mut().push(line);
}

/// Register the hooks as linker overrides.
pub fn install(emu: &mut Emulator, linker: &SharedLinker, log: &Logcat) -> Result<()> {
    // Scratch buffers for va_list construction and formatting.
    let scratch = emu.mmap(
        0,
        BUF * 2,
        rustidbg_core::Perm::RW,
        "[anon:rustidbg:liblog]",
        false,
    )?;
    let mut add = |name: &str, f: Box<HostFn>| -> Result<()> {
        let addr = emu.register_callback(name, f)?;
        linker.borrow_mut().add_override(name, addr);
        Ok(())
    };

    let l = log.clone();
    add(
        "__android_log_write",
        Box::new(move |emu| {
            let (prio, tag, text) = (emu.arg(0)? as u32, emu.arg(1)?, emu.arg(2)?);
            push(&l, prio, cstr(emu, tag)?, cstr(emu, text)?);
            Ok(1)
        }),
    )?;
    let l = log.clone();
    add(
        "__android_log_buf_write",
        Box::new(move |emu| {
            let (prio, tag, text) = (emu.arg(1)? as u32, emu.arg(2)?, emu.arg(3)?);
            push(&l, prio, cstr(emu, tag)?, cstr(emu, text)?);
            Ok(1)
        }),
    )?;
    let (l, lk) = (log.clone(), linker.clone());
    add(
        "__android_log_print",
        Box::new(move |emu| {
            let (prio, tag, fmt) = (emu.arg(0)? as u32, emu.arg(1)?, emu.arg(2)?);
            let va = va_list_here(emu, 3, scratch)?;
            let msg = format(emu, &lk, fmt, va, scratch + BUF)?;
            push(&l, prio, cstr(emu, tag)?, msg);
            Ok(1)
        }),
    )?;
    let (l, lk) = (log.clone(), linker.clone());
    add(
        "__android_log_vprint",
        Box::new(move |emu| {
            let (prio, tag, fmt, va) = (emu.arg(0)? as u32, emu.arg(1)?, emu.arg(2)?, emu.arg(3)?);
            let msg = format(emu, &lk, fmt, va, scratch + BUF)?;
            push(&l, prio, cstr(emu, tag)?, msg);
            Ok(1)
        }),
    )?;
    let (l, lk) = (log.clone(), linker.clone());
    add(
        "__android_log_assert",
        Box::new(move |emu| {
            let (cond, tag, fmt) = (emu.arg(0)?, emu.arg(1)?, emu.arg(2)?);
            let msg = if fmt != 0 {
                let va = va_list_here(emu, 3, scratch)?;
                format(emu, &lk, fmt, va, scratch + BUF)?
            } else {
                format!("assertion failed: {}", cstr(emu, cond)?)
            };
            let tag = cstr(emu, tag)?;
            push(&l, 7, tag.clone(), msg.clone());
            Err(Error::Callback {
                name: "__android_log_assert".into(),
                msg: format!("{tag}: {msg}"),
            })
        }),
    )?;
    Ok(())
}
