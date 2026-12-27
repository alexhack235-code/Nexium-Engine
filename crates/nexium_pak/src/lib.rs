//! Zero-dependency `.nxpak` game asset packer and pure-Rust LZ4 codec.
//!
//! Container binary layout (all integers little-endian):
//! - Header (`28` bytes):
//!   - `0..4`  : magic `b"NXPK"`
//!   - `4..6`  : format version (`u16 = 1`)
//!   - `6..8`  : flags (`u16 = 0`)
//!   - `8..12` : entry count (`u32`)
//!   - `12..20`: TOC byte offset (`u64`)
//!   - `20..28`: TOC byte length (`u64`)
//! - Data section (`28 .. toc_offset`):
//!   - Concatenated payload bytes (raw or LZ4 block), aligned to 8-byte boundaries.
//! - TOC section (`toc_offset .. toc_offset + toc_len`):
//!   - Repeated `entry_count` records:
//!     - `path_len: u16`, `path: [u8; path_len]` (forward-slash normalized UTF-8)
//!     - `codec: u8` (`0 = Raw`, `1 = Lz4Block`), `flags: u8`
//!     - `raw_size: u64`, `packed_size: u64`, `data_offset: u64`
//!     - `sha256_raw: [u8; 32]` (SHA-256 of uncompressed payload)
//!     - `fnv1a64_raw: u64` (fast hash for JS/WASM client checks)

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};

pub const NXPK_MAGIC: [u8; 4] = *b"NXPK";
pub const NXPK_VERSION: u16 = 1;
pub const NXPK_HEADER_LEN: usize = 28;

const LZ4_MIN_MATCH: usize = 4;
const LZ4_LAST_LITERALS: usize = 5;
const LZ4_MFLIMIT: usize = 12;
const LZ4_HASH_LOG: usize = 12;
const LZ4_HASH_SIZE: usize = 1 << LZ4_HASH_LOG;
const LZ4_MAX_DISTANCE: usize = 65535;

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PakCodec {
    Raw = 0,
    Lz4Block = 1,
}

impl PakCodec {
    pub fn from_u8(v: u8) -> Result<Self, String> {
        match v {
            0 => Ok(Self::Raw),
            1 => Ok(Self::Lz4Block),
            _ => Err(format!("Unsupported .nxpak codec id {}", v)),
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Lz4Block => "lz4",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PakEntryMeta {
    pub path: String,
    pub codec: PakCodec,
    pub flags: u8,
    pub raw_size: u64,
    pub packed_size: u64,
    pub data_offset: u64,
    pub sha256_raw: [u8; 32],
    pub fnv1a64_raw: u64,
}

#[derive(Clone, Debug)]
pub struct PakManifest {
    pub version: u16,
    pub flags: u16,
    pub entries: Vec<PakEntryMeta>,
    pub toc_offset: u64,
    pub toc_len: u64,
}

#[derive(Clone, Debug)]
pub struct PackBuildReport {
    pub out_path: PathBuf,
    pub entry_count: usize,
    pub compressed_count: usize,
    pub raw_stored_count: usize,
    pub total_raw_bytes: u64,
    pub total_packed_bytes: u64,
    pub total_file_bytes: u64,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct PackOptions {
    /// Store every file uncompressed (`Raw`) without attempting LZ4.
    pub force_raw: bool,
    /// Minimum ratio savings required (e.g. `5` => packed must be <= 95% of raw to keep LZ4).
    pub min_savings_pct: u8,
}

const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (input.len() as u64) * 8;
    let mut padded = Vec::with_capacity(input.len() + 72);
    padded.extend_from_slice(input);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(K256[i]).wrapping_add(w[i]);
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
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    let mut out = [0u8; 32];
    for i in 0..8 {
        out[i * 4..i * 4 + 4].copy_from_slice(&state[i].to_be_bytes());
    }
    out
}

pub fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

pub fn hex_prefix(bytes: &[u8], count: usize) -> String {
    let mut out = String::with_capacity(count * 2);
    for &b in bytes.iter().take(count) {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

#[inline(always)]
fn read_u32_le(src: &[u8], idx: usize) -> u32 {
    u32::from_le_bytes([src[idx], src[idx + 1], src[idx + 2], src[idx + 3]])
}

#[inline(always)]
fn lz4_hash(v: u32) -> usize {
    ((v.wrapping_mul(2654435761u32)) >> (32 - LZ4_HASH_LOG)) as usize
}

fn push_lz4_ext_len(out: &mut Vec<u8>, mut len: usize) {
    while len >= 255 {
        out.push(255);
        len -= 255;
    }
    out.push(len as u8);
}

/// Pure-Rust LZ4 block compressor compatible with standard LZ4 block format
/// and `nex_lz4_decompress_block` in `nexium_physics.wasm`.
pub fn lz4_compress_block(src: &[u8]) -> Vec<u8> {
    if src.is_empty() {
        return Vec::new();
    }
    if src.len() < LZ4_MFLIMIT {
        let mut out = Vec::with_capacity(src.len() + 4);
        let lit_len = src.len();
        let token = (lit_len.min(15) as u8) << 4;
        out.push(token);
        if lit_len >= 15 {
            push_lz4_ext_len(&mut out, lit_len - 15);
        }
        out.extend_from_slice(src);
        return out;
    }

    let mut hash_table = [u32::MAX; LZ4_HASH_SIZE];
    let mut out = Vec::with_capacity(src.len() + (src.len() / 255) + 16);
    let mflimit = src.len() - LZ4_MFLIMIT;
    let match_limit = src.len() - LZ4_LAST_LITERALS;

    let mut anchor = 0usize;
    let mut ip = 0usize;

    while ip <= mflimit {
        let seq = read_u32_le(src, ip);
        let h = lz4_hash(seq);
        let candidate = hash_table[h] as usize;
        hash_table[h] = ip as u32;

        if candidate != u32::MAX as usize
            && ip > candidate
            && (ip - candidate) <= LZ4_MAX_DISTANCE
            && read_u32_le(src, candidate) == seq
        {
            let offset = (ip - candidate) as u16;
            let lit_len = ip - anchor;

            let mut mlen = LZ4_MIN_MATCH;
            while ip + mlen < match_limit
                && candidate + mlen < ip
                && src[candidate + mlen] == src[ip + mlen]
            {
                mlen += 1;
            }
            // Note: standard LZ4 also allows overlap extension (`candidate + mlen` past `ip`)
            while ip + mlen < match_limit && src[candidate + mlen] == src[ip + mlen] {
                mlen += 1;
            }

            let enc_ml = mlen - LZ4_MIN_MATCH;
            let token = ((lit_len.min(15) as u8) << 4) | (enc_ml.min(15) as u8);
            out.push(token);
            if lit_len >= 15 {
                push_lz4_ext_len(&mut out, lit_len - 15);
            }
            if lit_len > 0 {
                out.extend_from_slice(&src[anchor..ip]);
            }
            out.extend_from_slice(&offset.to_le_bytes());
            if enc_ml >= 15 {
                push_lz4_ext_len(&mut out, enc_ml - 15);
            }

            ip += mlen;
            anchor = ip;
            if ip <= mflimit && ip >= 2 {
                let h_back = lz4_hash(read_u32_le(src, ip - 2));
                hash_table[h_back] = (ip - 2) as u32;
            }
        } else {
            ip += 1;
        }
    }

    let rem_lit = src.len() - anchor;
    let token = (rem_lit.min(15) as u8) << 4;
    out.push(token);
    if rem_lit >= 15 {
        push_lz4_ext_len(&mut out, rem_lit - 15);
    }
    if rem_lit > 0 {
        out.extend_from_slice(&src[anchor..]);
    }
    out
}

/// Bounds-checked pure-Rust LZ4 block decompressor.
pub fn lz4_decompress_block(src: &[u8], expected_raw_len: usize) -> Result<Vec<u8>, String> {
    if expected_raw_len == 0 {
        return Ok(Vec::new());
    }
    let mut dst = Vec::with_capacity(expected_raw_len);
    let mut ip = 0usize;

    while ip < src.len() {
        let token = src[ip];
        ip += 1;

        let mut lit_len = (token >> 4) as usize;
        if lit_len == 15 {
            loop {
                if ip >= src.len() {
                    return Err("Truncated LZ4 literal length".to_string());
                }
                let b = src[ip] as usize;
                ip += 1;
                lit_len = lit_len.saturating_add(b);
                if b != 255 {
                    break;
                }
            }
        }

        if ip + lit_len > src.len() {
            return Err("LZ4 literal extends past compressed input".to_string());
        }
        if dst.len() + lit_len > expected_raw_len {
            return Err("LZ4 literal exceeds expected uncompressed size".to_string());
        }
        dst.extend_from_slice(&src[ip..ip + lit_len]);
        ip += lit_len;

        if ip == src.len() {
            break;
        }
        if ip + 2 > src.len() {
            return Err("Truncated LZ4 match offset".to_string());
        }
        let offset = u16::from_le_bytes([src[ip], src[ip + 1]]) as usize;
        ip += 2;
        if offset == 0 || offset > dst.len() {
            return Err(format!("Invalid LZ4 match offset {}", offset));
        }

        let mut match_len = ((token & 0x0f) as usize) + LZ4_MIN_MATCH;
        if (token & 0x0f) == 15 {
            loop {
                if ip >= src.len() {
                    return Err("Truncated LZ4 match length".to_string());
                }
                let b = src[ip] as usize;
                ip += 1;
                match_len = match_len.saturating_add(b);
                if b != 255 {
                    break;
                }
            }
        }

        if dst.len() + match_len > expected_raw_len {
            return Err("LZ4 match exceeds expected uncompressed size".to_string());
        }
        for _ in 0..match_len {
            let b = dst[dst.len() - offset];
            dst.push(b);
        }
    }

    if dst.len() != expected_raw_len {
        return Err(format!(
            "LZ4 size mismatch: decoded {} bytes, expected {}",
            dst.len(),
            expected_raw_len
        ));
    }
    Ok(dst)
}

/// Returns `true` for pre-compressed media/GPU formats where LZ4 adds negligible savings.
pub fn is_precompressed_extension(path: &str) -> bool {
    let ext = Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        ext.as_str(),
        "png"
            | "jpg"
            | "jpeg"
            | "webp"
            | "avif"
            | "ktx2"
            | "basis"
            | "woff2"
            | "ogg"
            | "opus"
            | "mp3"
            | "aac"
            | "m4a"
            | "mp4"
            | "webm"
            | "zip"
            | "gz"
            | "br"
            | "zst"
    )
}

pub fn normalize_pak_entry_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim().replace('\\', "/");
    let mut parts: Vec<String> = Vec::new();
    for comp in Path::new(&trimmed).components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if !s.is_empty() {
                    parts.push(s.to_string());
                }
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

fn collect_files_sorted(root: &Path, cur: &Path, out: &mut BTreeMap<String, PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(cur).map_err(|e| format!("Failed reading {}: {}", cur.display(), e))?;
    for item in entries {
        let entry = item.map_err(|e| e.to_string())?;
        let p = entry.path();
        if p.is_dir() {
            if p.file_name().and_then(|n| n.to_str()) == Some(".git") {
                continue;
            }
            collect_files_sorted(root, &p, out)?;
        } else if p.is_file() {
            let rel = p
                .strip_prefix(root)
                .map_err(|e| e.to_string())?
                .to_string_lossy()
                .replace('\\', "/");
            if rel.ends_with(".nxpak") {
                continue;
            }
            if let Some(norm) = normalize_pak_entry_path(&rel) {
                out.insert(norm, p);
            }
        }
    }
    Ok(())
}

/// Packs all files under `src_dir` cleanly into a range-indexed `.nxpak` archive.
pub fn pack_directory(src_dir: &Path, out_file: &Path, opts: PackOptions) -> Result<PackBuildReport, String> {
    if !src_dir.is_dir() {
        return Err(format!("Source asset directory not found: {}", src_dir.display()));
    }
    let mut files = BTreeMap::new();
    collect_files_sorted(src_dir, src_dir, &mut files)?;

    if let Some(parent) = out_file.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }

    let mut out = File::create(out_file).map_err(|e| format!("Cannot create {}: {}", out_file.display(), e))?;
    out.write_all(&[0u8; NXPK_HEADER_LEN]).map_err(|e| e.to_string())?;

    let mut metas: Vec<PakEntryMeta> = Vec::with_capacity(files.len());
    let mut total_raw = 0u64;
    let mut total_packed = 0u64;
    let mut compressed_count = 0usize;
    let mut raw_stored_count = 0usize;
    let min_savings = opts.min_savings_pct.min(90) as u64;

    for (rel_path, disk_path) in files {
        let raw_bytes = fs::read(&disk_path).map_err(|e| format!("Failed reading {}: {}", disk_path.display(), e))?;
        let raw_size = raw_bytes.len() as u64;
        let sha = sha256_bytes(&raw_bytes);
        let f64_hash = fnv1a64(&raw_bytes);

        let cur_pos = out.stream_position().map_err(|e| e.to_string())?;
        let pad = (8 - (cur_pos % 8)) % 8;
        if pad > 0 {
            out.write_all(&vec![0u8; pad as usize]).map_err(|e| e.to_string())?;
        }
        let data_offset = out.stream_position().map_err(|e| e.to_string())?;

        let try_lz4 = !opts.force_raw && raw_size >= 64 && !is_precompressed_extension(&rel_path);
        let (codec, payload): (PakCodec, Vec<u8>) = if try_lz4 {
            let comp = lz4_compress_block(&raw_bytes);
            let max_kept = (raw_size.saturating_mul(100 - min_savings)) / 100;
            if (comp.len() as u64) <= max_kept && comp.len() < raw_bytes.len() {
                compressed_count += 1;
                (PakCodec::Lz4Block, comp)
            } else {
                raw_stored_count += 1;
                (PakCodec::Raw, raw_bytes)
            }
        } else {
            raw_stored_count += 1;
            (PakCodec::Raw, raw_bytes)
        };

        let packed_size = payload.len() as u64;
        out.write_all(&payload).map_err(|e| e.to_string())?;

        total_raw += raw_size;
        total_packed += packed_size;
        metas.push(PakEntryMeta {
            path: rel_path,
            codec,
            flags: 0,
            raw_size,
            packed_size,
            data_offset,
            sha256_raw: sha,
            fnv1a64_raw: f64_hash,
        });
    }

    let toc_offset = out.stream_position().map_err(|e| e.to_string())?;
    let mut toc_buf = Vec::with_capacity(metas.len() * 84);
    for m in &metas {
        let pbytes = m.path.as_bytes();
        let plen = u16::try_from(pbytes.len()).map_err(|_| format!("Entry path too long: {}", m.path))?;
        toc_buf.extend_from_slice(&plen.to_le_bytes());
        toc_buf.extend_from_slice(pbytes);
        toc_buf.push(m.codec as u8);
        toc_buf.push(m.flags);
        toc_buf.extend_from_slice(&m.raw_size.to_le_bytes());
        toc_buf.extend_from_slice(&m.packed_size.to_le_bytes());
        toc_buf.extend_from_slice(&m.data_offset.to_le_bytes());
        toc_buf.extend_from_slice(&m.sha256_raw);
        toc_buf.extend_from_slice(&m.fnv1a64_raw.to_le_bytes());
    }
    let toc_len = toc_buf.len() as u64;
    out.write_all(&toc_buf).map_err(|e| e.to_string())?;
    let total_file_bytes = out.stream_position().map_err(|e| e.to_string())?;

    let mut hdr = Vec::with_capacity(NXPK_HEADER_LEN);
    hdr.extend_from_slice(&NXPK_MAGIC);
    hdr.extend_from_slice(&NXPK_VERSION.to_le_bytes());
    hdr.extend_from_slice(&0u16.to_le_bytes());
    hdr.extend_from_slice(&(metas.len() as u32).to_le_bytes());
    hdr.extend_from_slice(&toc_offset.to_le_bytes());
    hdr.extend_from_slice(&toc_len.to_le_bytes());
    out.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    out.write_all(&hdr).map_err(|e| e.to_string())?;
    out.flush().map_err(|e| e.to_string())?;

    Ok(PackBuildReport {
        out_path: out_file.to_path_buf(),
        entry_count: metas.len(),
        compressed_count,
        raw_stored_count,
        total_raw_bytes: total_raw,
        total_packed_bytes: total_packed,
        total_file_bytes,
    })
}

pub fn read_manifest(pak_path: &Path) -> Result<PakManifest, String> {
    let mut f = File::open(pak_path).map_err(|e| format!("Cannot open {}: {}", pak_path.display(), e))?;
    let file_len = f.metadata().map_err(|e| e.to_string())?.len();
    if file_len < NXPK_HEADER_LEN as u64 {
        return Err("Invalid .nxpak: file smaller than header".to_string());
    }

    let mut hdr = [0u8; NXPK_HEADER_LEN];
    f.read_exact(&mut hdr).map_err(|e| e.to_string())?;
    if hdr[0..4] != NXPK_MAGIC {
        return Err("Invalid .nxpak magic".to_string());
    }
    let version = u16::from_le_bytes([hdr[4], hdr[5]]);
    if version != NXPK_VERSION {
        return Err(format!("Unsupported .nxpak version {}", version));
    }
    let flags = u16::from_le_bytes([hdr[6], hdr[7]]);
    let entry_count = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
    let toc_offset = u64::from_le_bytes(hdr[12..20].try_into().unwrap());
    let toc_len = u64::from_le_bytes(hdr[20..28].try_into().unwrap());

    if toc_offset < NXPK_HEADER_LEN as u64 || toc_offset.saturating_add(toc_len) > file_len || toc_len > 64 * 1024 * 1024 {
        return Err("Corrupt .nxpak TOC bounds".to_string());
    }

    f.seek(SeekFrom::Start(toc_offset)).map_err(|e| e.to_string())?;
    let mut toc = vec![0u8; toc_len as usize];
    f.read_exact(&mut toc).map_err(|e| e.to_string())?;

    let mut entries = Vec::with_capacity(entry_count.min(65536));
    let mut pos = 0usize;
    for _ in 0..entry_count {
        if pos + 2 > toc.len() {
            return Err("Truncated TOC path length".to_string());
        }
        let plen = u16::from_le_bytes([toc[pos], toc[pos + 1]]) as usize;
        pos += 2;
        if pos + plen + 66 > toc.len() {
            return Err("Truncated TOC entry".to_string());
        }
        let raw_path = std::str::from_utf8(&toc[pos..pos + plen]).map_err(|_| "Invalid UTF-8 entry path")?;
        let norm_path = normalize_pak_entry_path(raw_path).ok_or_else(|| format!("Unsafe entry path: {}", raw_path))?;
        pos += plen;

        let codec = PakCodec::from_u8(toc[pos])?;
        let eflags = toc[pos + 1];
        pos += 2;

        let raw_size = u64::from_le_bytes(toc[pos..pos + 8].try_into().unwrap());
        let packed_size = u64::from_le_bytes(toc[pos + 8..pos + 16].try_into().unwrap());
        let data_offset = u64::from_le_bytes(toc[pos + 16..pos + 24].try_into().unwrap());
        pos += 24;

        let mut sha = [0u8; 32];
        sha.copy_from_slice(&toc[pos..pos + 32]);
        pos += 32;
        let fnv = u64::from_le_bytes(toc[pos..pos + 8].try_into().unwrap());
        pos += 8;

        if data_offset < NXPK_HEADER_LEN as u64 || data_offset.saturating_add(packed_size) > toc_offset {
            return Err(format!("Corrupt payload offset for {}", norm_path));
        }

        entries.push(PakEntryMeta {
            path: norm_path,
            codec,
            flags: eflags,
            raw_size,
            packed_size,
            data_offset,
            sha256_raw: sha,
            fnv1a64_raw: fnv,
        });
    }

    Ok(PakManifest {
        version,
        flags,
        entries,
        toc_offset,
        toc_len,
    })
}

/// Reads and verifies a single entry from `pak_path` (decompressing LZ4 on demand).
pub fn read_entry_bytes(pak_path: &Path, entry_path: &str) -> Result<Vec<u8>, String> {
    let want = normalize_pak_entry_path(entry_path).ok_or_else(|| "Invalid entry path".to_string())?;
    let manifest = read_manifest(pak_path)?;
    let meta = manifest
        .entries
        .iter()
        .find(|e| e.path == want)
        .ok_or_else(|| format!("Entry '{}' not found in {}", want, pak_path.display()))?;

    let mut f = File::open(pak_path).map_err(|e| e.to_string())?;
    f.seek(SeekFrom::Start(meta.data_offset)).map_err(|e| e.to_string())?;
    let mut packed = vec![0u8; meta.packed_size as usize];
    f.read_exact(&mut packed).map_err(|e| e.to_string())?;

    let raw = match meta.codec {
        PakCodec::Raw => packed,
        PakCodec::Lz4Block => lz4_decompress_block(&packed, meta.raw_size as usize)?,
    };

    if sha256_bytes(&raw) != meta.sha256_raw {
        return Err(format!("SHA-256 verification failed for '{}'", meta.path));
    }
    Ok(raw)
}

pub fn manifest_to_json(manifest: &PakManifest) -> String {
    let mut items = Vec::with_capacity(manifest.entries.len());
    for e in &manifest.entries {
        items.push(format!(
            "{{\"path\":\"{}\",\"codec\":\"{}\",\"rawSize\":{},\"packedSize\":{},\"offset\":{},\"fnv1a64\":\"{:016x}\",\"sha256\":\"{}\"}}",
            e.path.replace('\\', "\\\\").replace('"', "\\\""),
            e.codec.name(),
            e.raw_size,
            e.packed_size,
            e.data_offset,
            e.fnv1a64_raw,
            hex_prefix(&e.sha256_raw, 32)
        ));
    }
    format!(
        "{{\"version\":{},\"tocOffset\":{},\"tocLen\":{},\"entries\":[{}]}}",
        manifest.version,
        manifest.toc_offset,
        manifest.toc_len,
        items.join(",")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lz4_roundtrip_structured_game_json_and_vertices() {
        let mut src = Vec::new();
        for i in 0..400u32 {
            src.extend_from_slice(
                format!("{{\"id\":{},\"mesh\":\"crate_wood\",\"pos\":[{}.0,0.0,{}.0]}},", i, i % 16, i / 16)
                    .as_bytes(),
            );
        }
        let comp = lz4_compress_block(&src);
        assert!(comp.len() < src.len() / 2, "expected >50% compression, got {} vs {}", comp.len(), src.len());
        let decoded = lz4_decompress_block(&comp, src.len()).unwrap();
        assert_eq!(decoded, src);
    }

    #[test]
    fn lz4_rejects_corrupt_or_oversized_streams() {
        let err1 = lz4_decompress_block(&[0xf0, 0x05, b'a', b'b'], 100);
        assert!(err1.is_err());
        let err2 = lz4_decompress_block(&[0x1f, b'a', 0x05, 0x00], 64);
        assert!(err2.is_err());
    }

    #[test]
    fn pack_and_verify_mixed_asset_directory() {
        let root = std::env::temp_dir().join(format!("nexium_pak_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("assets/levels")).unwrap();
        fs::create_dir_all(root.join("assets/textures")).unwrap();

        let level_json = "{\"tiles\":[1,2,3,4,1,2,3,4,1,2,3,4,1,2,3,4],\"spawn\":[0,1,0]}".repeat(25);
        fs::write(root.join("assets/levels/lvl1.json"), level_json.as_bytes()).unwrap();
        let fake_png = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4];
        fs::write(root.join("assets/textures/ui.png"), &fake_png).unwrap();

        let pak_path = root.join("game.nxpak");
        let rep = pack_directory(&root.join("assets"), &pak_path, PackOptions { force_raw: false, min_savings_pct: 5 }).unwrap();
        assert_eq!(rep.entry_count, 2);
        assert_eq!(rep.compressed_count, 1);
        assert_eq!(rep.raw_stored_count, 1);

        let manifest = read_manifest(&pak_path).unwrap();
        assert_eq!(manifest.entries[0].path, "levels/lvl1.json");
        assert_eq!(manifest.entries[0].codec, PakCodec::Lz4Block);
        assert_eq!(manifest.entries[1].path, "textures/ui.png");
        assert_eq!(manifest.entries[1].codec, PakCodec::Raw);

        assert_eq!(read_entry_bytes(&pak_path, "levels/lvl1.json").unwrap(), level_json.as_bytes());
        assert_eq!(read_entry_bytes(&pak_path, "textures/ui.png").unwrap(), fake_png);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn pack_detects_payload_corruption_via_sha256() {
        let root = std::env::temp_dir().join(format!("nexium_pak_corrupt_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("assets")).unwrap();
        fs::write(root.join("assets/map.json"), b"{\"hello\":\"world\"}").unwrap();
        let pak_path = root.join("corrupt.nxpak");
        pack_directory(&root.join("assets"), &pak_path, PackOptions { force_raw: true, min_savings_pct: 0 }).unwrap();

        let manifest = read_manifest(&pak_path).unwrap();
        let off = manifest.entries[0].data_offset;
        let mut raw_pak = fs::read(&pak_path).unwrap();
        raw_pak[off as usize] ^= 0xff;
        fs::write(&pak_path, raw_pak).unwrap();

        let res = read_entry_bytes(&pak_path, "map.json");
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("SHA-256"));
        let _ = fs::remove_dir_all(&root);
    }
}
