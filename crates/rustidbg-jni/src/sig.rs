//! Type descriptors, JNI symbol name mangling and Modified UTF-8.

/// A Java type, from a descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum JType {
    Void,
    Boolean,
    Byte,
    Char,
    Short,
    Int,
    Long,
    Float,
    Double,
    /// A class (internal name, `java/lang/String`) or an array (`[I`, `[Ljava/lang/String;`).
    Object(String),
}

impl JType {
    /// The descriptor character (`L` for objects and arrays).
    pub fn code(&self) -> char {
        match self {
            JType::Void => 'V',
            JType::Boolean => 'Z',
            JType::Byte => 'B',
            JType::Char => 'C',
            JType::Short => 'S',
            JType::Int => 'I',
            JType::Long => 'J',
            JType::Float => 'F',
            JType::Double => 'D',
            JType::Object(_) => 'L',
        }
    }

    /// Size in bytes of an array element of this type.
    pub fn size(&self) -> usize {
        match self {
            JType::Void => 0,
            JType::Boolean | JType::Byte => 1,
            JType::Char | JType::Short => 2,
            JType::Int | JType::Float => 4,
            JType::Long | JType::Double => 8,
            JType::Object(_) => 0,
        }
    }

    /// Primitive type of a descriptor character.
    pub fn from_code(c: char) -> Option<JType> {
        Some(match c {
            'V' => JType::Void,
            'Z' => JType::Boolean,
            'B' => JType::Byte,
            'C' => JType::Char,
            'S' => JType::Short,
            'I' => JType::Int,
            'J' => JType::Long,
            'F' => JType::Float,
            'D' => JType::Double,
            _ => return None,
        })
    }
}

/// Parse one field descriptor at the start of `s`; returns it and the rest.
fn parse_one(s: &str) -> Option<(JType, &str)> {
    let c = s.chars().next()?;
    match c {
        'L' => {
            let end = s.find(';')?;
            Some((JType::Object(s[1..end].to_string()), &s[end + 1..]))
        }
        '[' => {
            let dims = s.len() - s.trim_start_matches('[').len();
            let (_, rest) = parse_one(&s[dims..])?;
            let consumed = s.len() - rest.len();
            Some((JType::Object(s[..consumed].to_string()), rest))
        }
        c => JType::from_code(c).map(|t| (t, &s[1..])),
    }
}

/// Parse a field descriptor such as `I` or `Ljava/lang/String;`.
pub fn parse_field(desc: &str) -> Option<JType> {
    match parse_one(desc)? {
        (JType::Void, _) => None,
        (t, "") => Some(t),
        _ => None,
    }
}

/// Parse a method descriptor such as `(ILjava/lang/String;[B)V`.
pub fn parse_method(desc: &str) -> Option<(Vec<JType>, JType)> {
    let mut s = desc.strip_prefix('(')?;
    let mut params = Vec::new();
    while !s.starts_with(')') {
        let (t, rest) = parse_one(s)?;
        if t == JType::Void {
            return None;
        }
        params.push(t);
        s = rest;
    }
    match parse_one(&s[1..])? {
        (ret, "") => Some((params, ret)),
        _ => None,
    }
}

/// Mangle a name component for a JNI symbol (JNI spec, "Resolving Native Method Names").
pub fn mangle(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        match c {
            '/' | '.' => out.push('_'),
            '_' => out.push_str("_1"),
            ';' => out.push_str("_2"),
            '[' => out.push_str("_3"),
            c if c.is_ascii_alphanumeric() => out.push(c),
            c => {
                let mut buf = [0u16; 2];
                for u in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("_0{u:04x}"));
                }
            }
        }
    }
    out
}

/// The short (`Java_pkg_Cls_name`) and long (`..__args`) symbol names of a native method.
pub fn native_symbols(class: &str, name: &str, sig: &str) -> (String, String) {
    let short = format!("Java_{}_{}", mangle(class), mangle(name));
    let args = sig
        .strip_prefix('(')
        .and_then(|s| s.split(')').next())
        .unwrap_or("");
    let long = format!("{short}__{}", mangle(args));
    (short, long)
}

/// Encode UTF-16 as Modified UTF-8 (NUL as `C0 80`, supplementary characters
/// as two 3-byte surrogates).
pub fn to_mutf8(units: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(units.len());
    for &u in units {
        match u {
            1..=0x7f => out.push(u as u8),
            0 | 0x80..=0x7ff => {
                out.push(0xc0 | (u >> 6) as u8);
                out.push(0x80 | (u & 0x3f) as u8);
            }
            _ => {
                out.push(0xe0 | (u >> 12) as u8);
                out.push(0x80 | ((u >> 6) & 0x3f) as u8);
                out.push(0x80 | (u & 0x3f) as u8);
            }
        }
    }
    out
}

/// Decode Modified UTF-8 (also accepts standard 4-byte UTF-8 sequences, as ART does).
/// Malformed bytes decode as U+FFFD.
pub fn from_mutf8(b: &[u8]) -> Vec<u16> {
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    let cont = |i: usize| {
        b.get(i)
            .filter(|&&c| c & 0xc0 == 0x80)
            .map(|&c| (c & 0x3f) as u32)
    };
    while i < b.len() {
        let c = b[i];
        if c < 0x80 {
            out.push(c as u16);
            i += 1;
        } else if c & 0xe0 == 0xc0 {
            match cont(i + 1) {
                Some(x) => {
                    out.push((((c & 0x1f) as u32) << 6 | x) as u16);
                    i += 2;
                }
                None => {
                    out.push(0xfffd);
                    i += 1;
                }
            }
        } else if c & 0xf0 == 0xe0 {
            match (cont(i + 1), cont(i + 2)) {
                (Some(x), Some(y)) => {
                    out.push((((c & 0x0f) as u32) << 12 | x << 6 | y) as u16);
                    i += 3;
                }
                _ => {
                    out.push(0xfffd);
                    i += 1;
                }
            }
        } else if c & 0xf8 == 0xf0 {
            match (cont(i + 1), cont(i + 2), cont(i + 3)) {
                (Some(x), Some(y), Some(z)) => {
                    let cp = ((c & 0x07) as u32) << 18 | x << 12 | y << 6 | z;
                    let mut buf = [0u16; 2];
                    match char::from_u32(cp) {
                        Some(ch) => out.extend_from_slice(ch.encode_utf16(&mut buf)),
                        None => out.push(0xfffd),
                    }
                    i += 4;
                }
                _ => {
                    out.push(0xfffd);
                    i += 1;
                }
            }
        } else {
            out.push(0xfffd);
            i += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptors() {
        let (p, r) = parse_method("(IJ[BLjava/lang/String;[[Ljava/lang/Object;FD)Z").unwrap();
        assert_eq!(
            p,
            vec![
                JType::Int,
                JType::Long,
                JType::Object("[B".into()),
                JType::Object("java/lang/String".into()),
                JType::Object("[[Ljava/lang/Object;".into()),
                JType::Float,
                JType::Double
            ]
        );
        assert_eq!(r, JType::Boolean);
        assert_eq!(parse_method("()V").unwrap(), (vec![], JType::Void));
        assert!(parse_method("(V)V").is_none());
        assert!(parse_method("(I").is_none());
        assert!(parse_method("()VX").is_none());
        assert_eq!(parse_field("[I"), Some(JType::Object("[I".into())));
        assert_eq!(parse_field("V"), None);
        assert_eq!(parse_field("Lfoo"), None);
    }

    #[test]
    fn mangling() {
        let (s, l) = native_symbols("com/ex_ample/Native", "add_x", "(I[Ljava/lang/String;)V");
        assert_eq!(s, "Java_com_ex_1ample_Native_add_1x");
        assert_eq!(
            l,
            "Java_com_ex_1ample_Native_add_1x__I_3Ljava_lang_String_2"
        );
        assert_eq!(mangle("é"), "_000e9");
    }

    #[test]
    fn modified_utf8() {
        let s: Vec<u16> = "a\0é€😀".encode_utf16().collect();
        let m = to_mutf8(&s);
        assert_eq!(&m[..3], &[b'a', 0xc0, 0x80]);
        assert!(!m.contains(&0));
        assert_eq!(m.len(), 1 + 2 + 2 + 3 + 6);
        assert_eq!(from_mutf8(&m), s);
        // Standard UTF-8 for a supplementary character is accepted.
        assert_eq!(
            from_mutf8("😀".as_bytes()),
            "😀".encode_utf16().collect::<Vec<_>>()
        );
        // Lone surrogates survive a round trip.
        assert_eq!(from_mutf8(&to_mutf8(&[0xd800])), vec![0xd800]);
        assert_eq!(from_mutf8(&[0xff, b'x']), vec![0xfffd, b'x' as u16]);
    }
}
