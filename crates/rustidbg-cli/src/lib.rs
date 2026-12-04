//! The `rustidbg` command line: load an Android native library in an
//! emulated process, call its functions or JNI methods, and trace what it
//! does. Arguments are parsed by hand to keep the dependency tree small.

use std::cell::RefCell;
use std::io::Write;
use std::path::PathBuf;
use std::rc::Rc;

use rustidbg_android::jni::{sig, JType, JValue, ObjData};
use rustidbg_android::{AndroidConfig, AndroidEmulator};
use rustidbg_core::{Arch, MemAccess};
use rustidbg_elf::ModuleId;

pub const USAGE: &str = "\
usage: rustidbg run <lib.so> [options]

Loads <lib.so> into an emulated Android 6.0 process (Bionic bundled) and runs
the calls given, in order.

calls:
  --call SYMBOL [ARG...]        call an exported function; ARG is an integer
                                (12, -1, 0x1f), str:TEXT or hex:BYTES (both
                                copied into guest memory, the address passed)
  --jni CLASS.METHOD(SIG) [ARG...]
                                call a static native method after JNI_OnLoad,
                                e.g. --jni 'com/example/Native.scale(F)F' 2.0;
                                String arguments are plain text

process:
  --arch arm64|arm32            default: from the library's ELF header
  --prop NAME=VALUE             set a system property
  --mount HOST:GUEST[:rw]       expose a host directory to the guest
  --lib-dir DIR                 search DIR for the library's dependencies
  --env KEY=VALUE               add to the guest environment
  --lenient-jni                 unknown Java members throw in the guest
                                instead of stopping emulation
  --threads                     run threads the calls left behind
  --max-insns N                 instruction limit per call (default 1e9)

tracing (to stderr, or to --trace-out FILE):
  --trace-insn                  every instruction: address, module+offset
  --trace-mem                   every data read and write
  --trace-syscalls              every syscall with arguments and result
  --trace-jni                   every JNIEnv call, arguments decoded
  --trace-out FILE
  --quiet                       no usage summary at the end
";

/// An argument of `--call`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallArg {
    Int(u64),
    Str(String),
    Bytes(Vec<u8>),
}

/// One call to make.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Call {
    Native {
        symbol: String,
        args: Vec<CallArg>,
    },
    Jni {
        class: String,
        method: String,
        sig: String,
        args: Vec<String>,
    },
}

/// Parsed command line of `rustidbg run`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Options {
    pub library: PathBuf,
    pub arch: Option<Arch>,
    pub calls: Vec<Call>,
    pub props: Vec<(String, String)>,
    pub mounts: Vec<(PathBuf, String, bool)>,
    pub lib_dirs: Vec<PathBuf>,
    pub env: Vec<String>,
    pub lenient_jni: bool,
    pub threads: bool,
    pub max_insns: u64,
    pub trace_insn: bool,
    pub trace_mem: bool,
    pub trace_syscalls: bool,
    pub trace_jni: bool,
    pub trace_out: Option<PathBuf>,
    pub quiet: bool,
}

fn parse_int(s: &str) -> Result<u64, String> {
    let (neg, body) = match s.strip_prefix('-') {
        Some(b) => (true, b),
        None => (false, s),
    };
    let v = match body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
        Some(h) => u64::from_str_radix(h, 16),
        None => body.parse::<u64>(),
    }
    .map_err(|_| format!("not an integer: {s}"))?;
    Ok(if neg { v.wrapping_neg() } else { v })
}

/// Parse a `--call` argument.
pub fn parse_call_arg(s: &str) -> Result<CallArg, String> {
    if let Some(t) = s.strip_prefix("str:") {
        return Ok(CallArg::Str(t.to_string()));
    }
    if let Some(h) = s.strip_prefix("hex:") {
        if h.len() % 2 != 0 {
            return Err(format!("odd number of hex digits: {s}"));
        }
        let bytes = (0..h.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&h[i..i + 2], 16))
            .collect::<Result<Vec<u8>, _>>()
            .map_err(|_| format!("bad hex: {s}"))?;
        return Ok(CallArg::Bytes(bytes));
    }
    parse_int(s).map(CallArg::Int)
}

/// Split `a/b/C.method(sig)ret` into class, method and signature.
pub fn parse_jni_target(s: &str) -> Result<(String, String, String), String> {
    let paren = s
        .find('(')
        .ok_or_else(|| format!("missing signature: {s}"))?;
    let (path, sig) = s.split_at(paren);
    let dot = path
        .rfind('.')
        .ok_or_else(|| format!("expected Class.method(sig): {s}"))?;
    let class = path[..dot].replace('.', "/");
    let method = path[dot + 1..].to_string();
    if sig::parse_method(sig).is_none() {
        return Err(format!("bad method signature: {sig}"));
    }
    Ok((class, method, sig.to_string()))
}

/// Parse the arguments after `run`.
pub fn parse(args: &[String]) -> Result<Options, String> {
    let mut o = Options {
        max_insns: 1_000_000_000,
        ..Options::default()
    };
    let mut i = 0;
    let next = |i: &mut usize, what: &str| -> Result<String, String> {
        *i += 1;
        args.get(*i)
            .cloned()
            .ok_or_else(|| format!("{what} needs a value"))
    };
    // Values of a call, up to the next option.
    let values = |i: &mut usize| -> Vec<String> {
        let mut v = Vec::new();
        while let Some(a) = args.get(*i + 1) {
            if a.starts_with("--") {
                break;
            }
            v.push(a.clone());
            *i += 1;
        }
        v
    };
    let mut library = None;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--arch" => {
                o.arch = Some(match next(&mut i, a)?.as_str() {
                    "arm64" | "aarch64" | "arm64-v8a" => Arch::Arm64,
                    "arm32" | "arm" | "armeabi-v7a" => Arch::Arm32,
                    v => return Err(format!("unknown architecture {v}")),
                })
            }
            "--call" => {
                let symbol = next(&mut i, a)?;
                let args = values(&mut i)
                    .iter()
                    .map(|s| parse_call_arg(s))
                    .collect::<Result<_, _>>()?;
                o.calls.push(Call::Native { symbol, args });
            }
            "--jni" => {
                let (class, method, sig) = parse_jni_target(&next(&mut i, a)?)?;
                let args = values(&mut i);
                o.calls.push(Call::Jni {
                    class,
                    method,
                    sig,
                    args,
                });
            }
            "--prop" => {
                let v = next(&mut i, a)?;
                let (k, val) = v
                    .split_once('=')
                    .ok_or_else(|| format!("--prop needs NAME=VALUE: {v}"))?;
                o.props.push((k.to_string(), val.to_string()));
            }
            "--mount" => {
                let v = next(&mut i, a)?;
                let parts: Vec<&str> = v.split(':').collect();
                let (host, guest, rw) = match parts.as_slice() {
                    [h, g] => (h, g, false),
                    [h, g, "rw"] => (h, g, true),
                    [h, g, "ro"] => (h, g, false),
                    _ => return Err(format!("--mount needs HOST:GUEST[:rw]: {v}")),
                };
                if !guest.starts_with('/') {
                    return Err(format!("guest path must be absolute: {guest}"));
                }
                o.mounts.push((PathBuf::from(host), guest.to_string(), rw));
            }
            "--lib-dir" => o.lib_dirs.push(PathBuf::from(next(&mut i, a)?)),
            "--env" => {
                let v = next(&mut i, a)?;
                if !v.contains('=') {
                    return Err(format!("--env needs KEY=VALUE: {v}"));
                }
                o.env.push(v);
            }
            "--lenient-jni" => o.lenient_jni = true,
            "--threads" => o.threads = true,
            "--max-insns" => o.max_insns = parse_int(&next(&mut i, a)?)?,
            "--trace-insn" => o.trace_insn = true,
            "--trace-mem" => o.trace_mem = true,
            "--trace-syscalls" => o.trace_syscalls = true,
            "--trace-jni" => o.trace_jni = true,
            "--trace-out" => o.trace_out = Some(PathBuf::from(next(&mut i, a)?)),
            "--quiet" => o.quiet = true,
            _ if a.starts_with("--") => return Err(format!("unknown option {a}")),
            _ if library.is_none() => library = Some(PathBuf::from(a)),
            _ => return Err(format!("unexpected argument {a}")),
        }
        i += 1;
    }
    o.library = library.ok_or("no library given")?;
    Ok(o)
}

/// The architecture of an ELF file, from `e_machine`.
pub fn elf_arch(path: &std::path::Path) -> Result<Arch, String> {
    let b = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if b.len() < 20 || &b[..4] != b"\x7fELF" {
        return Err(format!("{}: not an ELF file", path.display()));
    }
    match u16::from_le_bytes([b[18], b[19]]) {
        183 => Ok(Arch::Arm64),
        40 => Ok(Arch::Arm32),
        m => Err(format!("{}: unsupported machine {m}", path.display())),
    }
}

type Sink = Rc<RefCell<Box<dyn Write>>>;

fn emit(sink: &Sink, line: &str) {
    let _ = writeln!(sink.borrow_mut(), "{line}");
}

/// Convert a `--jni` argument to the parameter's type.
fn jni_arg(t: &JType, s: &str) -> Result<JValue, String> {
    let bad = || format!("{s:?} is not a valid {}", t.code());
    Ok(match t {
        JType::Boolean => JValue::Boolean(matches!(s, "true" | "1")),
        JType::Byte => JValue::Byte(parse_int(s)? as i8),
        JType::Char => JValue::Char(s.encode_utf16().next().ok_or_else(bad)?),
        JType::Short => JValue::Short(parse_int(s)? as i16),
        JType::Int => JValue::Int(parse_int(s)? as i32),
        JType::Long => JValue::Long(parse_int(s)? as i64),
        JType::Float => JValue::Float(s.parse().map_err(|_| bad())?),
        JType::Double => JValue::Double(s.parse().map_err(|_| bad())?),
        JType::Object(c) if c == "java/lang/String" => {
            if s == "null" {
                JValue::Object(None)
            } else {
                JValue::Object(Some(ObjData::string(s)))
            }
        }
        JType::Object(_) if s == "null" => JValue::Object(None),
        JType::Object(c) => return Err(format!("cannot pass {c} from the command line")),
        JType::Void => return Err("void parameter".into()),
    })
}

fn show(v: &JValue) -> String {
    match v {
        JValue::Void => "void".into(),
        JValue::Boolean(b) => b.to_string(),
        JValue::Byte(x) => x.to_string(),
        JValue::Char(c) => format!("{:?}", char::from_u32(*c as u32).unwrap_or('?')),
        JValue::Short(x) => x.to_string(),
        JValue::Int(x) => x.to_string(),
        JValue::Long(x) => x.to_string(),
        JValue::Float(x) => format!("{x:?}"),
        JValue::Double(x) => format!("{x:?}"),
        JValue::Object(None) => "null".into(),
        JValue::Object(Some(o)) => match o.as_string() {
            Some(s) => format!("{s:?}"),
            None => format!("<{}>", o.class),
        },
    }
}

/// `module+offset` (and the exported symbol) of an address.
fn locate(linker: &rustidbg_elf::SharedLinker, addr: u64) -> String {
    let Ok(l) = linker.try_borrow() else {
        return String::new();
    };
    let Some(m) = l.module_at(addr) else {
        return String::new();
    };
    let sym = m
        .symbol_at(addr)
        .map(|s| format!(" {}+{:#x}", s.name, addr - (s.addr & !1)))
        .unwrap_or_default();
    format!("{}+{:#x}{sym}", m.name, addr - m.start)
}

/// Run the calls. Normal output goes to `out`, diagnostics and traces to
/// `err` (or the trace file).
pub fn run(o: &Options, out: &mut dyn Write, err: Sink) -> Result<(), String> {
    let arch = match o.arch {
        Some(a) => a,
        None => elf_arch(&o.library)?,
    };
    let mut config = AndroidConfig::new(arch);
    config.linux.echo_output = true;
    config.env.extend(o.env.iter().cloned());
    for (k, v) in &o.props {
        config.properties.insert(k.clone(), v.clone());
    }
    if let Some(dir) = o.library.parent() {
        config
            .lib_dirs
            .push((dir.to_path_buf(), "/data/app/lib".into()));
    }
    for (i, d) in o.lib_dirs.iter().enumerate() {
        config
            .lib_dirs
            .push((d.clone(), format!("/data/app/lib{i}")));
    }
    let mut a = AndroidEmulator::new(config).map_err(|e| e.to_string())?;
    a.emu.set_instruction_limit(o.max_insns);
    for (host, guest, rw) in &o.mounts {
        a.linux.vfs().mount(guest, host, *rw);
    }

    let trace: Sink = match &o.trace_out {
        Some(p) => {
            let f = std::fs::File::create(p).map_err(|e| format!("{}: {e}", p.display()))?;
            Rc::new(RefCell::new(Box::new(std::io::BufWriter::new(f))))
        }
        None => err.clone(),
    };
    if o.trace_syscalls {
        let t = trace.clone();
        a.linux
            .set_tracer(Some(Box::new(move |l| emit(&t, &format!("syscall {l}")))));
    }
    if o.trace_insn {
        let t = trace.clone();
        let linker = a.linker.clone();
        a.emu
            .set_code_trace(Some(Box::new(move |addr, size| {
                emit(
                    &t,
                    &format!("insn {addr:#010x} [{size}] {}", locate(&linker, addr)),
                );
            })))
            .map_err(|e| e.to_string())?;
    }
    if o.trace_mem {
        let t = trace.clone();
        a.emu
            .set_mem_trace(Some(Box::new(move |m: MemAccess| {
                let line = if m.write {
                    format!("mem W {:#010x} [{}] = {:#x}", m.addr, m.size, m.value)
                } else {
                    format!("mem R {:#010x} [{}]", m.addr, m.size)
                };
                emit(&t, &line);
            })))
            .map_err(|e| e.to_string())?;
    }

    let needs_vm = o.calls.iter().any(|c| matches!(c, Call::Jni { .. }));
    let module: ModuleId = if needs_vm {
        let vm = a.vm().map_err(|e| e.to_string())?;
        vm.set_strict(!o.lenient_jni);
        if o.trace_jni {
            let t = trace.clone();
            vm.set_tracer(Some(Box::new(move |l| emit(&t, &format!("jni {l}")))));
        }
        let (m, version) = a.load_jni_library(&o.library).map_err(|e| e.to_string())?;
        if let Some(v) = version {
            emit(&err, &format!("JNI_OnLoad returned {v:#x}"));
        }
        m
    } else {
        a.load_library_file(&o.library).map_err(|e| e.to_string())?
    };

    let mut result = Ok(());
    for call in &o.calls {
        let r = match call {
            Call::Native { symbol, args } => {
                let mut raw = Vec::new();
                for arg in args {
                    raw.push(match arg {
                        CallArg::Int(v) => *v,
                        CallArg::Str(s) => a.new_cstring(s).map_err(|e| e.to_string())?,
                        CallArg::Bytes(b) => {
                            let p = a.malloc(b.len().max(1) as u64).map_err(|e| e.to_string())?;
                            a.emu.write_bytes(p, b).map_err(|e| e.to_string())?;
                            p
                        }
                    });
                }
                a.call_symbol(module, symbol, &raw)
                    .map(|v| {
                        let signed = match arch {
                            Arch::Arm64 => v as i64,
                            Arch::Arm32 => v as u32 as i32 as i64,
                        };
                        format!("{symbol} = {v:#x} ({signed})")
                    })
                    .map_err(|e| format!("{symbol}: {e}"))
            }
            Call::Jni {
                class,
                method,
                sig: s,
                args,
            } => {
                let (params, _) = sig::parse_method(s).ok_or("bad signature")?;
                if params.len() != args.len() {
                    return Err(format!(
                        "{class}.{method}{s} takes {} arguments, {} given",
                        params.len(),
                        args.len()
                    ));
                }
                let vals = params
                    .iter()
                    .zip(args)
                    .map(|(t, v)| jni_arg(t, v))
                    .collect::<Result<Vec<_>, _>>()?;
                a.call_static(class, method, s, &vals)
                    .map(|v| format!("{class}.{method}{s} = {}", show(&v)))
                    .map_err(|e| format!("{class}.{method}{s}: {e}"))
            }
        };
        match r {
            Ok(line) => {
                let _ = writeln!(out, "{line}");
            }
            Err(e) => {
                result = Err(e);
                break;
            }
        }
    }
    if result.is_ok() && o.threads {
        result = a.run_threads().map_err(|e| format!("threads: {e}"));
    }
    let _ = trace.borrow_mut().flush();

    for l in a.logcat_lines() {
        emit(&err, &format!("logcat {l}"));
    }
    if !o.quiet {
        summary(&a, &err);
    }
    result
}

/// Syscalls and JNI functions used, and the ones that are missing.
fn summary(a: &AndroidEmulator, err: &Sink) {
    let stats = a.linux.stats();
    let used: Vec<String> = stats
        .iter()
        .map(|(s, st)| format!("{}×{}", s.name(), st.calls))
        .collect();
    emit(err, &format!("syscalls used: {}", used.join(" ")));
    let missing: Vec<&str> = stats
        .iter()
        .filter(|(_, st)| st.unimplemented > 0)
        .map(|(s, _)| s.name())
        .collect();
    let unknown = a.linux.unknown_syscalls();
    if !missing.is_empty() || !unknown.is_empty() {
        let nums: Vec<String> = unknown.keys().map(|n| format!("#{n}")).collect();
        emit(
            err,
            &format!(
                "syscalls not implemented: {}",
                missing
                    .iter()
                    .map(|s| s.to_string())
                    .chain(nums)
                    .collect::<Vec<_>>()
                    .join(" ")
            ),
        );
    }
    if let Some(vm) = a.vm_if_created() {
        let jni: Vec<String> = vm
            .slot_stats()
            .into_iter()
            .chain(vm.invoke_stats())
            .filter(|(_, c)| *c > 0)
            .map(|(n, c)| format!("{n}×{c}"))
            .collect();
        emit(err, &format!("JNI functions used: {}", jni.join(" ")));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &[&str]) -> Vec<String> {
        s.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parses_calls_and_options() {
        let o = parse(&args(&[
            "lib.so",
            "--call",
            "add",
            "1",
            "0x10",
            "-1",
            "--call",
            "hash",
            "str:abc",
            "hex:00ff",
            "--jni",
            "com.example.Native.scale(F)F",
            "2.0",
            "--prop",
            "a.b=c=d",
            "--mount",
            "/tmp:/data/x:rw",
            "--arch",
            "arm32",
            "--trace-syscalls",
        ]))
        .unwrap();
        assert_eq!(o.library, PathBuf::from("lib.so"));
        assert_eq!(o.arch, Some(Arch::Arm32));
        assert_eq!(
            o.calls,
            vec![
                Call::Native {
                    symbol: "add".into(),
                    args: vec![CallArg::Int(1), CallArg::Int(16), CallArg::Int(u64::MAX)]
                },
                Call::Native {
                    symbol: "hash".into(),
                    args: vec![CallArg::Str("abc".into()), CallArg::Bytes(vec![0, 0xff])]
                },
                Call::Jni {
                    class: "com/example/Native".into(),
                    method: "scale".into(),
                    sig: "(F)F".into(),
                    args: vec!["2.0".into()]
                },
            ]
        );
        assert_eq!(o.props, vec![("a.b".into(), "c=d".into())]);
        assert_eq!(
            o.mounts,
            vec![(PathBuf::from("/tmp"), "/data/x".into(), true)]
        );
        assert!(o.trace_syscalls && !o.trace_insn);
    }

    #[test]
    fn rejects_bad_input() {
        assert!(parse(&args(&[])).is_err());
        assert!(parse(&args(&["a.so", "--bogus"])).is_err());
        assert!(parse(&args(&["a.so", "--call", "f", "12x"])).is_err());
        assert!(parse(&args(&["a.so", "--jni", "NoSig.m"])).is_err());
        assert!(parse(&args(&["a.so", "--jni", "C.m(Q)V"])).is_err());
        assert!(parse(&args(&["a.so", "--mount", "/a:rel"])).is_err());
        assert!(parse(&args(&["a.so", "--call", "f", "hex:abc"])).is_err());
    }

    #[test]
    fn jni_argument_conversion() {
        assert_eq!(jni_arg(&JType::Int, "-3").unwrap(), JValue::Int(-3));
        assert_eq!(jni_arg(&JType::Float, "2.5").unwrap(), JValue::Float(2.5));
        assert_eq!(
            jni_arg(&JType::Boolean, "true").unwrap(),
            JValue::Boolean(true)
        );
        let s = jni_arg(&JType::Object("java/lang/String".into()), "hi").unwrap();
        assert!(matches!(s, JValue::Object(Some(o)) if o.as_string().as_deref() == Some("hi")));
        assert!(jni_arg(&JType::Object("a/B".into()), "x").is_err());
        assert_eq!(show(&JValue::Float(5.0)), "5.0");
    }
}
