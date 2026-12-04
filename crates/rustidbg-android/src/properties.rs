//! System properties: the Bionic 6.0 property area behind `/dev/__properties__`.
//!
//! Bionic maps the file read-only and reads it directly, so the emulator only
//! has to lay out the same trie as `init` would:
//!
//! - a 128-byte header `{bytes_used, serial, magic, version, reserved[28]}`;
//! - a data area holding `prop_bt` nodes and `prop_info` records, addressed by
//!   offsets from the start of the data area.
//!
//! A name is split at each `.`. Each level is a binary search tree of
//! `prop_bt {u8 namelen; u8 reserved[3]; u32 prop, left, right, children; char name[]}`,
//! ordered by length first and then by bytes. `prop` points to
//! `prop_info {u32 serial; char value[92]; char name[]}`.

use std::collections::BTreeMap;

/// Size of the area `init` creates.
pub const PA_SIZE: usize = 128 * 1024;
pub const PROP_AREA_MAGIC: u32 = 0x504f_5250;
pub const PROP_AREA_VERSION: u32 = 0xfc6e_d0ab;
/// `PROP_VALUE_MAX`, including the terminating NUL.
pub const PROP_VALUE_MAX: usize = 92;
const HEADER: usize = 128;
const BT_SIZE: usize = 20;

/// Properties of a typical Android 6.0 ARM device.
pub fn default_properties(arch: rustidbg_core::Arch) -> BTreeMap<String, String> {
    let abi = match arch {
        rustidbg_core::Arch::Arm64 => "arm64-v8a",
        rustidbg_core::Arch::Arm32 => "armeabi-v7a",
    };
    let abilist = match arch {
        rustidbg_core::Arch::Arm64 => "arm64-v8a,armeabi-v7a,armeabi",
        rustidbg_core::Arch::Arm32 => "armeabi-v7a,armeabi",
    };
    [
        ("ro.build.version.sdk", "23"),
        ("ro.build.version.release", "6.0.1"),
        ("ro.build.version.codename", "REL"),
        ("ro.build.version.incremental", "3073494"),
        ("ro.build.version.security_patch", "2016-07-01"),
        ("ro.build.id", "MOB30W"),
        ("ro.build.display.id", "MOB30W"),
        ("ro.build.type", "user"),
        ("ro.build.tags", "release-keys"),
        (
            "ro.build.fingerprint",
            "google/bullhead/bullhead:6.0.1/MOB30W/3073494:user/release-keys",
        ),
        ("ro.product.brand", "google"),
        ("ro.product.manufacturer", "LGE"),
        ("ro.product.model", "Nexus 5X"),
        ("ro.product.name", "bullhead"),
        ("ro.product.device", "bullhead"),
        ("ro.product.board", "bullhead"),
        ("ro.product.locale", "en-US"),
        ("ro.product.cpu.abi", abi),
        ("ro.product.cpu.abilist", abilist),
        ("ro.product.cpu.abilist32", "armeabi-v7a,armeabi"),
        ("ro.product.cpu.abilist64", "arm64-v8a"),
        ("ro.hardware", "bullhead"),
        ("ro.board.platform", "msm8992"),
        ("ro.serialno", "0123456789ABCDEF"),
        ("ro.debuggable", "0"),
        ("ro.secure", "1"),
        ("ro.adb.secure", "1"),
        ("ro.kernel.qemu", "0"),
        ("ro.zygote", "zygote64_32"),
        ("ro.dalvik.vm.native.bridge", "0"),
        ("persist.sys.dalvik.vm.lib.2", "libart.so"),
        ("dalvik.vm.heapsize", "512m"),
        ("sys.boot_completed", "1"),
        ("init.svc.adbd", "stopped"),
        ("net.hostname", "android"),
        ("persist.sys.timezone", "UTC"),
        ("persist.sys.locale", "en-US"),
        ("gsm.version.baseband", "M8994F-2.6.32.1.13"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect()
}

/// Why a property could not be added.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PropertyError {
    /// The value does not fit in `PROP_VALUE_MAX - 1` bytes.
    ValueTooLong(String),
    /// Empty name or name component, or a component over 255 bytes.
    BadName(String),
    /// The area is full.
    Full,
}

/// A property area under construction.
pub struct PropertyArea {
    buf: Vec<u8>,
}

impl Default for PropertyArea {
    fn default() -> Self {
        Self::new()
    }
}

impl PropertyArea {
    pub fn new() -> Self {
        let mut a = Self {
            buf: vec![0; PA_SIZE],
        };
        a.put(0, (BT_SIZE as u32).to_le_bytes()); // bytes_used: the root node
        a.put(8, PROP_AREA_MAGIC.to_le_bytes());
        a.put(12, PROP_AREA_VERSION.to_le_bytes());
        a
    }

    /// Build an area holding `props`.
    pub fn build<'a>(
        props: impl IntoIterator<Item = (&'a String, &'a String)>,
    ) -> Result<Self, PropertyError> {
        let mut a = Self::new();
        for (k, v) in props {
            a.add(k, v)?;
        }
        Ok(a)
    }

    /// The file contents.
    pub fn bytes(&self) -> &[u8] {
        &self.buf
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    fn put<const N: usize>(&mut self, at: usize, b: [u8; N]) {
        self.buf[at..at + N].copy_from_slice(&b);
    }

    fn u32_at(&self, data_off: u32) -> u32 {
        let at = HEADER + data_off as usize;
        u32::from_le_bytes(self.buf[at..at + 4].try_into().unwrap())
    }

    fn set_u32(&mut self, data_off: u32, v: u32) {
        self.put(HEADER + data_off as usize, v.to_le_bytes());
    }

    fn bytes_used(&self) -> u32 {
        u32::from_le_bytes(self.buf[0..4].try_into().unwrap())
    }

    fn alloc(&mut self, size: usize) -> Result<u32, PropertyError> {
        let aligned = size.div_ceil(4) * 4;
        let off = self.bytes_used();
        if HEADER + off as usize + aligned > PA_SIZE {
            return Err(PropertyError::Full);
        }
        self.put(0, (off + aligned as u32).to_le_bytes());
        Ok(off)
    }

    fn new_bt(&mut self, name: &[u8]) -> Result<u32, PropertyError> {
        let off = self.alloc(BT_SIZE + name.len() + 1)?;
        let at = HEADER + off as usize;
        self.buf[at] = name.len() as u8;
        self.buf[at + BT_SIZE..at + BT_SIZE + name.len()].copy_from_slice(name);
        Ok(off)
    }

    fn bt_name(&self, off: u32) -> &[u8] {
        let at = HEADER + off as usize;
        let len = self.buf[at] as usize;
        &self.buf[at + BT_SIZE..at + BT_SIZE + len]
    }

    /// Bionic's `find_prop_bt` with allocation: walk the tree rooted at the
    /// node `root`, ordered by (length, bytes).
    fn find_bt(&mut self, root: u32, name: &[u8]) -> Result<u32, PropertyError> {
        let mut cur = root;
        loop {
            let other = self.bt_name(cur);
            let ord = name.len().cmp(&other.len()).then_with(|| name.cmp(other));
            let link = match ord {
                std::cmp::Ordering::Equal => return Ok(cur),
                std::cmp::Ordering::Less => cur + 8,     // left
                std::cmp::Ordering::Greater => cur + 12, // right
            };
            let next = self.u32_at(link);
            if next == 0 {
                let n = self.new_bt(name)?;
                self.set_u32(link, n);
                return Ok(n);
            }
            cur = next;
        }
    }

    /// Add a property. Existing values are replaced.
    pub fn add(&mut self, name: &str, value: &str) -> Result<(), PropertyError> {
        if value.len() >= PROP_VALUE_MAX {
            return Err(PropertyError::ValueTooLong(name.into()));
        }
        let mut cur = 0u32; // root prop_bt
        for part in name.split('.') {
            if part.is_empty() || part.len() > 255 {
                return Err(PropertyError::BadName(name.into()));
            }
            let children = self.u32_at(cur + 16);
            cur = if children == 0 {
                let n = self.new_bt(part.as_bytes())?;
                self.set_u32(cur + 16, n);
                n
            } else {
                self.find_bt(children, part.as_bytes())?
            };
        }
        let mut info = self.u32_at(cur + 4);
        if info == 0 {
            info = self.alloc(4 + PROP_VALUE_MAX + name.len() + 1)?;
            let at = HEADER + info as usize + 4 + PROP_VALUE_MAX;
            self.buf[at..at + name.len()].copy_from_slice(name.as_bytes());
            self.set_u32(cur + 4, info);
        }
        let at = HEADER + info as usize;
        // init bumps the low 24 bits by 2 per update (odd while writing).
        let counter = (self.u32_at(info) & 0xff_ffff).wrapping_add(2) & 0xff_fffe;
        let counter = if counter == 2 && self.u32_at(info) == 0 {
            0
        } else {
            counter
        };
        self.set_u32(info, ((value.len() as u32) << 24) | counter);
        let serial = u32::from_le_bytes(self.buf[4..8].try_into().unwrap()).wrapping_add(1);
        self.put(4, serial.to_le_bytes());
        self.buf[at + 4..at + 4 + PROP_VALUE_MAX].fill(0);
        self.buf[at + 4..at + 4 + value.len()].copy_from_slice(value.as_bytes());
        Ok(())
    }

    /// Look a property up the way Bionic does (for tests and inspection).
    pub fn get(&self, name: &str) -> Option<String> {
        let mut cur = 0u32;
        for part in name.split('.') {
            let mut n = self.u32_at(cur + 16);
            loop {
                if n == 0 {
                    return None;
                }
                let other = self.bt_name(n);
                let p = part.as_bytes();
                match p.len().cmp(&other.len()).then_with(|| p.cmp(other)) {
                    std::cmp::Ordering::Equal => break,
                    std::cmp::Ordering::Less => n = self.u32_at(n + 8),
                    std::cmp::Ordering::Greater => n = self.u32_at(n + 12),
                }
            }
            cur = n;
        }
        let info = self.u32_at(cur + 4);
        if info == 0 {
            return None;
        }
        let len = (self.u32_at(info) >> 24) as usize;
        let at = HEADER + info as usize + 4;
        Some(String::from_utf8_lossy(&self.buf[at..at + len]).into_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trie_round_trip() {
        let mut a = PropertyArea::new();
        a.add("ro.build.version.sdk", "23").unwrap();
        a.add("ro.build.id", "MOB30W").unwrap();
        a.add("ro.product.model", "Nexus 5X").unwrap();
        a.add("a", "1").unwrap();
        a.add("ro.build.id", "NEW").unwrap();
        assert_eq!(a.get("ro.build.version.sdk").as_deref(), Some("23"));
        assert_eq!(a.get("ro.build.id").as_deref(), Some("NEW"));
        assert_eq!(a.get("ro.product.model").as_deref(), Some("Nexus 5X"));
        assert_eq!(a.get("a").as_deref(), Some("1"));
        assert_eq!(a.get("ro.build"), None, "interior node without a value");
        assert_eq!(a.get("ro.missing"), None);
        assert_eq!(
            a.add("x..y", "1"),
            Err(PropertyError::BadName("x..y".into()))
        );
        assert!(matches!(
            a.add("long", &"v".repeat(92)),
            Err(PropertyError::ValueTooLong(_))
        ));
        let b = a.bytes();
        assert_eq!(
            u32::from_le_bytes(b[8..12].try_into().unwrap()),
            PROP_AREA_MAGIC
        );
        assert_eq!(b.len(), PA_SIZE);
    }

    #[test]
    fn full_area_is_reported() {
        let mut a = PropertyArea::new();
        let mut err = None;
        for i in 0..2000 {
            if let Err(e) = a.add(&format!("p{i}.some.long.name.component"), "value") {
                err = Some(e);
                break;
            }
        }
        assert_eq!(err, Some(PropertyError::Full));
    }
}
