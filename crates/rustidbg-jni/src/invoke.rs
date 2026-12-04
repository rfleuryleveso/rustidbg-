//! `JavaVM`: the `JNIInvokeInterface` table.

use std::rc::Rc;

use rustidbg_core::{ArgCursor, Emulator, Result};

use crate::{Vm, JNI_VERSION_1_1};

pub const INVOKE_SLOTS: usize = 8;

pub(crate) const NAMES: [&str; INVOKE_SLOTS] = [
    "reserved0",
    "reserved1",
    "reserved2",
    "DestroyJavaVM",
    "AttachCurrentThread",
    "DetachCurrentThread",
    "GetEnv",
    "AttachCurrentThreadAsDaemon",
];

const JNI_OK: u64 = 0;
const JNI_ERR: i64 = -1;
const JNI_EDETACHED: i64 = -2;
const JNI_EVERSION: i64 = -3;

pub(crate) fn install(vm: &Rc<Vm>, emu: &mut Emulator) -> Result<()> {
    let w = emu.ptr_size();
    let table = vm
        .state
        .borrow_mut()
        .heap
        .alloc(emu, INVOKE_SLOTS as u64 * w)?;
    for (i, name) in NAMES.iter().enumerate() {
        let addr = if i < 3 {
            0
        } else {
            let vm = vm.clone();
            emu.register_callback(&format!("JavaVM->{name}"), move |emu| call(&vm, emu, i))?
        };
        emu.write_ptr(table + i as u64 * w, addr)?;
    }
    let java_vm = vm.state.borrow_mut().heap.alloc(emu, w)?;
    emu.write_ptr(java_vm, table)?;
    vm.java_vm.set(java_vm);
    Ok(())
}

fn call(vm: &Vm, emu: &mut Emulator, i: usize) -> Result<u64> {
    vm.invoke_stats.borrow_mut()[i] += 1;
    let mut a = ArgCursor::new(emu)?;
    a.int(emu)?; // JavaVM*
    match i {
        // DestroyJavaVM
        3 => Ok(JNI_OK),
        // DetachCurrentThread
        5 => Ok(if vm.detach_current() {
            JNI_OK
        } else {
            JNI_ERR as u64
        }),
        // AttachCurrentThread[AsDaemon](vm, JNIEnv** env, args)
        4 | 7 => {
            let p = a.int(emu)?;
            let env = vm.attach_current(emu)?;
            if p != 0 {
                emu.write_ptr(p, env)?;
            }
            Ok(JNI_OK)
        }
        // GetEnv(vm, void** env, jint version)
        _ => {
            let p = a.int(emu)?;
            let version = a.int(emu)? as u32 as i32;
            if !(JNI_VERSION_1_1..=crate::JNI_VERSION_1_6).contains(&version)
                || version & 0xffff == 3
                || version & 0xffff == 5
            {
                if p != 0 {
                    emu.write_ptr(p, 0)?;
                }
                return Ok(JNI_EVERSION as u64);
            }
            match vm.current_env() {
                Some(env) => {
                    emu.write_ptr(p, env)?;
                    Ok(JNI_OK)
                }
                None => {
                    emu.write_ptr(p, 0)?;
                    Ok(JNI_EDETACHED as u64)
                }
            }
        }
    }
}
