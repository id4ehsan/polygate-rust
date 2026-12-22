//! Hub tool naming (original `hubName`/`hubMap`): `<server>__<tool>`,
//! sanitised to `[A-Za-z0-9_-]`, capped at 64 chars with a 6-hex SHA-1
//! suffix. SHA-1 is implemented here (suffix only, not security) to avoid
//! another dependency; verified against FIPS 180-1 vectors in tests.

use crate::types::{McpServer, McpTool};
use std::collections::HashMap;

pub fn sha1_hex(data: &[u8]) -> String {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let tmp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = tmp;
        }
        for (hi, v) in h.iter_mut().zip([a, b, c, d, e]) {
            *hi = hi.wrapping_add(v);
        }
    }
    h.iter().map(|x| format!("{x:08x}")).collect()
}

pub fn hub_name(server: &str, tool: &str) -> String {
    let n: String = format!("{server}__{tool}")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if n.len() <= 64 {
        n
    } else {
        format!("{}_{}", &n[..57], &sha1_hex(n.as_bytes())[..6])
    }
}

/// hub name -> (server id, real tool name). Built identically for listing
/// and calling, whatever key asks (original invariant).
pub fn hub_map(
    servers: &[McpServer],
    tools_of: impl Fn(&str) -> Vec<McpTool>,
) -> HashMap<String, (String, String)> {
    let mut names = HashMap::new();
    for s in servers {
        for t in tools_of(&s.id) {
            let mut n = hub_name(&s.name, &t.name);
            if names.contains_key(&n) {
                n = format!(
                    "{}_{}",
                    &n[..n.len().min(57)],
                    &sha1_hex(format!("{}/{}", s.id, t.name).as_bytes())[..6]
                );
            }
            names.insert(n, (s.id.clone(), t.name.clone()));
        }
    }
    names
}
