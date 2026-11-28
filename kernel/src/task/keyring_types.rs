//! 密钥环扩展密钥类型编解码器（`dns_resolver`、`encrypted`、`asymmetric`）。
//!
//! 全部纯 `no_std` Rust 实现，不引入外部密码学或 ASN.1 依赖：
//! - `dns_resolver`：解析标准载荷与 `#dnserror=<errno>` 负向条目选项。
//! - `encrypted`：支持 `new`/`load`/`update` 文本命令、十六进制 `decrypted_data` 严格校验，
//!   以及基于 SHA-256 / HMAC-SHA256-CTR 的主密钥加解密封装。
//! - `asymmetric`：基于 DER/ASN.1 的 X.509 证书结构校验器，非法载荷返回 `EBADMSG`。
#![deny(unsafe_code)]

use alloc::{string::String, vec::Vec};
use core::fmt::Write;

use crate::syscall::Errno;

// ---------- 纯 Rust SHA-256 & HMAC-SHA256（无外部依赖，纯栈状态） ----------

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

struct Sha256 {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    fn new() -> Self {
        Self {
            h: [
                0x6a09_e667,
                0xbb67_ae85,
                0x3c6e_f372,
                0xa54f_f53a,
                0x510e_527f,
                0x9b05_688c,
                0x1f83_d9ab,
                0x5be0_cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        self.h[0] = self.h[0].wrapping_add(a);
        self.h[1] = self.h[1].wrapping_add(b);
        self.h[2] = self.h[2].wrapping_add(c);
        self.h[3] = self.h[3].wrapping_add(d);
        self.h[4] = self.h[4].wrapping_add(e);
        self.h[5] = self.h[5].wrapping_add(f);
        self.h[6] = self.h[6].wrapping_add(g);
        self.h[7] = self.h[7].wrapping_add(h);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.update(&[0x80]);
        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..64] {
                *b = 0;
            }
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        for b in &mut self.buf[self.buf_len..56] {
            *b = 0;
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);
        let mut out = [0u8; 32];
        for (i, word) in self.h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut s = Sha256::new();
    s.update(data);
    s.finalize()
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let h = sha256(key);
        k_block[..32].copy_from_slice(&h);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut i_pad = [0x36u8; 64];
    let mut o_pad = [0x5cu8; 64];
    for i in 0..64 {
        i_pad[i] ^= k_block[i];
        o_pad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(&i_pad);
    for p in parts {
        inner.update(p);
    }
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&o_pad);
    outer.update(&inner_hash);
    outer.finalize()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_hex(s: &str) -> Result<Vec<u8>, Errno> {
    let raw = s.as_bytes();
    if raw.len() % 2 != 0 {
        return Err(Errno::Invalid);
    }
    let mut out = Vec::new();
    out.try_reserve_exact(raw.len() / 2)
        .map_err(|_| Errno::NoMem)?;
    let mut i = 0;
    while i < raw.len() {
        let hi = hex_val(raw[i]).ok_or(Errno::Invalid)?;
        let lo = hex_val(raw[i + 1]).ok_or(Errno::Invalid)?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn append_hex(out: &mut String, bytes: &[u8]) -> Result<(), Errno> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.try_reserve(bytes.len() * 2).map_err(|_| Errno::NoMem)?;
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    Ok(())
}

/// 基于 SHA-256 计数器模式的流加密/解密（无额外依赖，恒定空间）。
fn xor_keystream(master: &[u8], iv: &[u8; 16], data: &[u8]) -> Result<Vec<u8>, Errno> {
    let enc_key = hmac_sha256(master, &[b"ENC_KEY"]);
    let mut out = Vec::new();
    out.try_reserve_exact(data.len())
        .map_err(|_| Errno::NoMem)?;
    let mut offset = 0usize;
    let mut ctr = 0u32;
    while offset < data.len() {
        let block = hmac_sha256(&enc_key, &[iv, &ctr.to_be_bytes()]);
        let chunk = (data.len() - offset).min(32);
        for i in 0..chunk {
            out.push(data[offset + i] ^ block[i]);
        }
        offset += chunk;
        ctr = ctr.wrapping_add(1);
    }
    Ok(out)
}

// ---------- encrypted 密钥类型 ----------

const ENCRYPTED_MIN_LEN: usize = 32;
const ENCRYPTED_MAX_LEN: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum EncryptedFormat {
    Default,
    Ecryptfs,
    Enc32,
}

impl EncryptedFormat {
    fn from_str(s: &str) -> Option<Self> {
        match s {
            "default" => Some(Self::Default),
            "ecryptfs" => Some(Self::Ecryptfs),
            "enc32" => Some(Self::Enc32),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Ecryptfs => "ecryptfs",
            Self::Enc32 => "enc32",
        }
    }
}

/// `encrypted` 密钥的内部存储结构（含明文与可导出的加密串快照）。
pub(super) struct EncryptedKeyData {
    pub(super) format: EncryptedFormat,
    pub(super) iv: [u8; 16],
    pub(super) decrypted: Vec<u8>,
    pub(super) exported: Vec<u8>,
}

/// `add_key("encrypted", ...)` 解析后的操作指令。
pub(super) enum EncryptedCmd {
    New {
        format: EncryptedFormat,
        master_type: String,
        master_name: String,
        master_full: String,
        keylen: usize,
        decrypted: Option<Vec<u8>>,
    },
    Load {
        format: EncryptedFormat,
        master_type: String,
        master_name: String,
        master_full: String,
        keylen: usize,
        iv: [u8; 16],
        enc_blob: Vec<u8>,
        hmac: [u8; 32],
    },
}

fn split_master_spec(spec: &str) -> Result<(String, String, String), Errno> {
    let Some((mtype, mname)) = spec.split_once(':') else {
        return Err(Errno::Invalid);
    };
    if mname.is_empty() || !matches!(mtype, "user" | "trusted") {
        return Err(Errno::Invalid);
    }
    let mut t = String::new();
    t.try_reserve_exact(mtype.len()).map_err(|_| Errno::NoMem)?;
    t.push_str(mtype);
    let mut n = String::new();
    n.try_reserve_exact(mname.len()).map_err(|_| Errno::NoMem)?;
    n.push_str(mname);
    let mut full = String::new();
    full.try_reserve_exact(spec.len())
        .map_err(|_| Errno::NoMem)?;
    full.push_str(spec);
    Ok((t, n, full))
}

fn parse_keylen(fmt: EncryptedFormat, s: &str) -> Result<usize, Errno> {
    let keylen: usize = s.parse().map_err(|_| Errno::Invalid)?;
    if !(ENCRYPTED_MIN_LEN..=ENCRYPTED_MAX_LEN).contains(&keylen) {
        return Err(Errno::Invalid);
    }
    if fmt == EncryptedFormat::Enc32 && keylen != 32 {
        return Err(Errno::Invalid);
    }
    if fmt == EncryptedFormat::Ecryptfs && keylen != 64 {
        return Err(Errno::Invalid);
    }
    Ok(keylen)
}

/// 解析 `add_key("encrypted", ...)` 的文本载荷。
pub(super) fn parse_encrypted_add(raw: &[u8]) -> Result<EncryptedCmd, Errno> {
    // 去掉尾随 NUL 与换行符，检查 UTF-8
    let trimmed = raw.iter().position(|&b| b == 0).map_or(raw, |i| &raw[..i]);
    let text = core::str::from_utf8(trimmed).map_err(|_| Errno::Invalid)?;
    let mut toks: Vec<&str> = Vec::new();
    for tok in text.split_whitespace() {
        toks.try_reserve(1).map_err(|_| Errno::NoMem)?;
        toks.push(tok);
        if toks.len() > 8 {
            return Err(Errno::Invalid);
        }
    }
    if toks.len() < 3 {
        return Err(Errno::Invalid);
    }
    match toks[0] {
        "new" => {
            let (fmt, idx) = match EncryptedFormat::from_str(toks[1]) {
                Some(f) => (f, 2usize),
                None => (EncryptedFormat::Default, 1usize),
            };
            if toks.len() < idx + 2 || toks.len() > idx + 3 {
                return Err(Errno::Invalid);
            }
            let (master_type, master_name, master_full) = split_master_spec(toks[idx])?;
            let keylen = parse_keylen(fmt, toks[idx + 1])?;
            let decrypted = if toks.len() == idx + 3 {
                let hex_str = toks[idx + 2];
                if hex_str.len() != keylen * 2 {
                    return Err(Errno::Invalid);
                }
                Some(decode_hex(hex_str)?)
            } else {
                None
            };
            Ok(EncryptedCmd::New {
                format: fmt,
                master_type,
                master_name,
                master_full,
                keylen,
                decrypted,
            })
        }
        "load" => {
            let (fmt, idx) = match EncryptedFormat::from_str(toks[1]) {
                Some(f) => (f, 2usize),
                None => (EncryptedFormat::Default, 1usize),
            };
            if toks.len() != idx + 5 {
                return Err(Errno::Invalid);
            }
            let (master_type, master_name, master_full) = split_master_spec(toks[idx])?;
            let keylen = parse_keylen(fmt, toks[idx + 1])?;
            let iv_vec = decode_hex(toks[idx + 2])?;
            if iv_vec.len() != 16 {
                return Err(Errno::Invalid);
            }
            let mut iv = [0u8; 16];
            iv.copy_from_slice(&iv_vec);
            let enc_blob = decode_hex(toks[idx + 3])?;
            if enc_blob.len() != keylen {
                return Err(Errno::Invalid);
            }
            let hmac_vec = decode_hex(toks[idx + 4])?;
            if hmac_vec.len() != 32 {
                return Err(Errno::Invalid);
            }
            let mut hmac = [0u8; 32];
            hmac.copy_from_slice(&hmac_vec);
            Ok(EncryptedCmd::Load {
                format: fmt,
                master_type,
                master_name,
                master_full,
                keylen,
                iv,
                enc_blob,
                hmac,
            })
        }
        _ => Err(Errno::Invalid),
    }
}

/// 解析 `keyctl(KEYCTL_UPDATE)` 对 `encrypted` 密钥的 `update <master-key-name>` 指令。
pub(super) fn parse_encrypted_update(raw: &[u8]) -> Result<(String, String, String), Errno> {
    let trimmed = raw.iter().position(|&b| b == 0).map_or(raw, |i| &raw[..i]);
    let text = core::str::from_utf8(trimmed).map_err(|_| Errno::Invalid)?;
    let mut iter = text.split_whitespace();
    let Some(cmd) = iter.next() else {
        return Err(Errno::Invalid);
    };
    if cmd != "update" {
        return Err(Errno::Invalid);
    }
    let Some(spec) = iter.next() else {
        return Err(Errno::Invalid);
    };
    if iter.next().is_some() {
        return Err(Errno::Invalid);
    }
    split_master_spec(spec)
}

fn format_encrypted_export(
    format: EncryptedFormat,
    master_full: &str,
    keylen: usize,
    iv: &[u8; 16],
    enc_blob: &[u8],
    hmac: &[u8; 32],
) -> Result<Vec<u8>, Errno> {
    let mut s = String::new();
    s.try_reserve(master_full.len() + keylen * 2 + 128)
        .map_err(|_| Errno::NoMem)?;
    let _ = write!(s, "{} {} {} ", format.as_str(), master_full, keylen);
    append_hex(&mut s, iv)?;
    s.push(' ');
    append_hex(&mut s, enc_blob)?;
    s.push(' ');
    append_hex(&mut s, hmac)?;
    Ok(s.into_bytes())
}

/// 使用主密钥封装（`new` / `update`）生成 `EncryptedKeyData`。
pub(super) fn seal_encrypted_key(
    format: EncryptedFormat,
    master_full: String,
    master_secret: &[u8],
    decrypted: Vec<u8>,
    iv: [u8; 16],
) -> Result<EncryptedKeyData, Errno> {
    let enc_blob = xor_keystream(master_secret, &iv, &decrypted)?;
    let auth_key = hmac_sha256(master_secret, &[b"AUTH_KEY"]);
    let keylen_str = alloc::format!("{}", decrypted.len());
    let hmac = hmac_sha256(
        &auth_key,
        &[
            format.as_str().as_bytes(),
            master_full.as_bytes(),
            keylen_str.as_bytes(),
            &iv,
            &enc_blob,
        ],
    );
    let exported =
        format_encrypted_export(format, &master_full, decrypted.len(), &iv, &enc_blob, &hmac)?;
    Ok(EncryptedKeyData {
        format,
        iv,
        decrypted,
        exported,
    })
}

/// 使用主密钥校验并解封（`load`）生成 `EncryptedKeyData`。
#[allow(clippy::too_many_arguments)]
pub(super) fn unseal_encrypted_key(
    format: EncryptedFormat,
    master_full: String,
    master_secret: &[u8],
    keylen: usize,
    iv: [u8; 16],
    enc_blob: &[u8],
    expected_hmac: &[u8; 32],
) -> Result<EncryptedKeyData, Errno> {
    let auth_key = hmac_sha256(master_secret, &[b"AUTH_KEY"]);
    let keylen_str = alloc::format!("{}", keylen);
    let actual = hmac_sha256(
        &auth_key,
        &[
            format.as_str().as_bytes(),
            master_full.as_bytes(),
            keylen_str.as_bytes(),
            &iv,
            enc_blob,
        ],
    );
    // 恒定时间比较防止侧信道
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= actual[i] ^ expected_hmac[i];
    }
    if diff != 0 {
        return Err(Errno::Invalid);
    }
    let decrypted = xor_keystream(master_secret, &iv, enc_blob)?;
    let exported =
        format_encrypted_export(format, &master_full, keylen, &iv, enc_blob, expected_hmac)?;
    Ok(EncryptedKeyData {
        format,
        iv,
        decrypted,
        exported,
    })
}

/// 填充 `len` 字节随机数据；熵源未就绪时使用单调时间戳哈希派生以防阻塞。
pub(super) fn fill_key_random(out: &mut [u8]) {
    if crate::entropy::ready() && crate::entropy::fill_random(out) {
        return;
    }
    let seed = crate::time::monotonic().as_nanos().to_ne_bytes();
    let mut offset = 0usize;
    let mut ctr = 0u32;
    while offset < out.len() {
        let block = hmac_sha256(&seed, &[&ctr.to_be_bytes()]);
        let n = (out.len() - offset).min(32);
        out[offset..offset + n].copy_from_slice(&block[..n]);
        offset += n;
        ctr = ctr.wrapping_add(1);
    }
}

// ---------- dns_resolver 密钥类型 ----------

/// 解析 `dns_resolver` 载荷：支持普通记录或末尾 `#dnserror=<errno>` 负向条目。
pub(super) enum DnsParsed {
    Positive(Vec<u8>),
    Negative(Errno),
}

pub(super) fn parse_dns_resolver(data: &[u8]) -> Result<DnsParsed, Errno> {
    if data.is_empty() || data.len() > 32_767 {
        return Err(Errno::Invalid);
    }
    // 标准 dns_resolver 若载荷以 "#..." 结尾表示选项列表（如 "#dnserror=11"）
    if let Some(hash_pos) = data.iter().position(|&b| b == b'#') {
        let opts_raw = &data[hash_pos + 1..];
        let opts_end = opts_raw
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(opts_raw.len());
        if let Ok(opts_str) = core::str::from_utf8(&opts_raw[..opts_end]) {
            for opt in opts_str.split('&') {
                if let Some(val) = opt.strip_prefix("dnserror=") {
                    let code: isize = val.parse().map_err(|_| Errno::Invalid)?;
                    if code <= 0 || code >= 512 {
                        return Err(Errno::Invalid);
                    }
                    let err = match code {
                        1 => Errno::Perm,
                        2 => Errno::NoEntry,
                        11 => Errno::Again,
                        13 => Errno::Access,
                        22 => Errno::Invalid,
                        110 => Errno::TimedOut,
                        _ => Errno::NoKey,
                    };
                    return Ok(DnsParsed::Negative(err));
                }
            }
        }
    }
    let mut v = Vec::new();
    v.try_reserve_exact(data.len()).map_err(|_| Errno::NoMem)?;
    v.extend_from_slice(data);
    Ok(DnsParsed::Positive(v))
}

// ---------- asymmetric 密钥类型（纯 Rust DER/ASN.1 X.509 结构解析器） ----------

fn parse_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), Errno> {
    if input.len() < 2 {
        return Err(Errno::BadMsg);
    }
    let tag = input[0];
    let len_byte = input[1];
    let (val_start, len) = if len_byte & 0x80 == 0 {
        (2usize, len_byte as usize)
    } else {
        let num_bytes = (len_byte & 0x7f) as usize;
        if num_bytes == 0 || num_bytes > 4 || input.len() < 2 + num_bytes {
            return Err(Errno::BadMsg);
        }
        let mut l = 0usize;
        for &b in &input[2..2 + num_bytes] {
            l = (l << 8) | (b as usize);
        }
        (2 + num_bytes, l)
    };
    let val_end = val_start.checked_add(len).ok_or(Errno::BadMsg)?;
    if val_end > input.len() {
        return Err(Errno::BadMsg);
    }
    Ok((tag, &input[val_start..val_end], &input[val_end..]))
}

/// 校验并解析 DER 编码的 X.509 证书（`Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }`）。
/// 非法载荷返回 `EBADMSG`，返回证书的 SHA-256 指纹摘要。
pub(super) fn parse_x509_der(data: &[u8]) -> Result<[u8; 32], Errno> {
    if data.is_empty() {
        return Err(Errno::Invalid);
    }
    let (top_tag, cert_body, trailing) = parse_der_tlv(data)?;
    if top_tag != 0x30 || !trailing.is_empty() {
        return Err(Errno::BadMsg);
    }
    // 1. tbsCertificate: SEQUENCE (0x30)
    let (tbs_tag, tbs_body, rest1) = parse_der_tlv(cert_body)?;
    if tbs_tag != 0x30 || tbs_body.is_empty() {
        return Err(Errno::BadMsg);
    }
    // 2. signatureAlgorithm: SEQUENCE (0x30)
    let (alg_tag, alg_body, rest2) = parse_der_tlv(rest1)?;
    if alg_tag != 0x30 || alg_body.is_empty() {
        return Err(Errno::BadMsg);
    }
    // 3. signatureValue: BIT STRING (0x03)，且无多余尾随字节
    let (sig_tag, sig_body, rest3) = parse_der_tlv(rest2)?;
    if sig_tag != 0x03 || sig_body.is_empty() || !rest3.is_empty() {
        return Err(Errno::BadMsg);
    }
    // 校验 tbsCertificate 内部基本字段序列（可选 [0] version、INTEGER serial、SEQUENCE sig、SEQUENCE issuer、SEQUENCE validity、SEQUENCE subject、SEQUENCE spki）
    let mut cur = tbs_body;
    let (mut tag, mut _val, next) = parse_der_tlv(cur)?;
    if tag == 0xa0 {
        // 显式版本号 [0] EXPLICIT Version
        cur = next;
        let parsed = parse_der_tlv(cur)?;
        tag = parsed.0;
        cur = parsed.2;
    } else {
        cur = next;
    }
    // serialNumber: INTEGER (0x02)
    if tag != 0x02 {
        return Err(Errno::BadMsg);
    }
    // 依次校验 signature(0x30), issuer(0x30), validity(0x30), subject(0x30), subjectPublicKeyInfo(0x30)
    for _ in 0..5 {
        let (t, v, rem) = parse_der_tlv(cur)?;
        if t != 0x30 || v.is_empty() {
            return Err(Errno::BadMsg);
        }
        cur = rem;
    }
    Ok(sha256(data))
}
