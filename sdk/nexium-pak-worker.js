/**
 * Nexium Engine Web-Game `.nxpak` Streaming & WASM LZ4 Worker (`sdk/nexium-pak-worker.js`)
 * Runs completely off the main render thread:
 *   1. Reads NXPK header + TOC over HTTP `Range` requests.
 *   2. Fetches individual compressed chunks by exact byte range.
 *   3. Decompresses LZ4 blocks inside `nexium_physics.wasm` (`nex_lz4_decompress_block`)
 *      with zero JS GC churn, falling back to pure-JS LZ4 for >4 MiB chunks.
 *   4. Verifies 64-bit FNV-1a integrity and transfers `ArrayBuffer` / `ImageBitmap` zero-copy.
 */

const NXPK_HEADER_LEN = 28;
const textDecoder = new TextDecoder();

let _wasmExports = null;
let _wasmInitPromise = null;
let _pakUrl = '';
let _manifest = null; // Map<string, EntryMeta>
let _entriesList = [];

function fnv1a64Hex(bytes) {
  let h = 0xcbf29ce484222325n;
  const prime = 0x100000001b3n;
  const mask = 0xffffffffffffffffn;
  for (let i = 0; i < bytes.length; i++) {
    h ^= BigInt(bytes[i]);
    h = (h * prime) & mask;
  }
  return h.toString(16).padStart(16, '0');
}

function readU64Le(view, offset) {
  const lo = view.getUint32(offset, true);
  const hi = view.getUint32(offset + 4, true);
  return hi * 4294967296 + lo;
}

function jsLz4DecompressBlock(src, expectedRawLen) {
  if (expectedRawLen === 0) return new Uint8Array(0);
  const dst = new Uint8Array(expectedRawLen);
  let ip = 0;
  let op = 0;
  while (ip < src.length) {
    const token = src[ip++];
    let litLen = token >>> 4;
    if (litLen === 15) {
      while (ip < src.length) {
        const b = src[ip++];
        litLen += b;
        if (b !== 255) break;
      }
    }
    if (ip + litLen > src.length || op + litLen > expectedRawLen) {
      throw new Error('LZ4 literal overflow');
    }
    dst.set(src.subarray(ip, ip + litLen), op);
    ip += litLen;
    op += litLen;
    if (ip >= src.length) break;
    if (ip + 2 > src.length) throw new Error('LZ4 truncated offset');
    const offset = src[ip] | (src[ip + 1] << 8);
    ip += 2;
    if (offset === 0 || offset > op) throw new Error('LZ4 invalid offset');
    let matchLen = (token & 0x0f) + 4;
    if ((token & 0x0f) === 15) {
      while (ip < src.length) {
        const b = src[ip++];
        matchLen += b;
        if (b !== 255) break;
      }
    }
    if (op + matchLen > expectedRawLen) throw new Error('LZ4 match overflow');
    for (let m = 0; m < matchLen; m++) {
      dst[op] = dst[op - offset];
      op++;
    }
  }
  if (op !== expectedRawLen) {
    throw new Error(`LZ4 decoded ${op} bytes, expected ${expectedRawLen}`);
  }
  return dst;
}

async function ensureWasm(wasmUrl) {
  if (_wasmExports) return _wasmExports;
  if (!wasmUrl) return null;
  if (_wasmInitPromise) return _wasmInitPromise;

  _wasmInitPromise = (async () => {
    try {
      const res = await fetch(wasmUrl);
      if (!res.ok) return null;
      const buf = await res.arrayBuffer();
      const { instance } = await WebAssembly.instantiate(buf, {});
      const ex = instance?.exports || null;
      if (ex && typeof ex.nex_lz4_decompress_block === 'function') {
        _wasmExports = ex;
        return ex;
      }
      return null;
    } catch (_) {
      return null;
    }
  })();

  return _wasmInitPromise;
}

async function fetchRange(url, start, endInclusive) {
  const res = await fetch(url, {
    headers: { Range: `bytes=${start}-${endInclusive}` },
  });
  if (!res.ok && res.status !== 206) {
    throw new Error(`HTTP ${res.status} fetching range ${start}-${endInclusive}`);
  }
  const ab = await res.arrayBuffer();
  if (res.status === 200) {
    return new Uint8Array(ab.slice(start, endInclusive + 1));
  }
  return new Uint8Array(ab);
}

function parseManifest(tocBytes) {
  const view = new DataView(tocBytes.buffer, tocBytes.byteOffset, tocBytes.byteLength);
  const map = new Map();
  const list = [];
  let pos = 0;
  while (pos + 2 <= tocBytes.length) {
    const plen = view.getUint16(pos, true);
    pos += 2;
    if (pos + plen + 66 > tocBytes.length) break;
    const path = textDecoder.decode(tocBytes.subarray(pos, pos + plen));
    pos += plen;
    const codec = tocBytes[pos] === 1 ? 'lz4' : 'raw';
    pos += 2;
    const rawSize = readU64Le(view, pos);
    const packedSize = readU64Le(view, pos + 8);
    const offset = readU64Le(view, pos + 16);
    pos += 24;
    pos += 32; // skip 32B sha256 (verified via fnv1a64 on worker path)
    const fnvLo = view.getUint32(pos, true);
    const fnvHi = view.getUint32(pos + 4, true);
    pos += 8;
    const fnv1a64 = ((BigInt(fnvHi) << 32n) | BigInt(fnvLo)).toString(16).padStart(16, '0');

    const entry = { path, codec, rawSize, packedSize, offset, fnv1a64 };
    map.set(path, entry);
    list.push(entry);
  }
  return { map, list };
}

function decompressWithWasmOrJs(packedBytes, codec, rawSize) {
  if (codec !== 'lz4') {
    const copy = new Uint8Array(packedBytes.length);
    copy.set(packedBytes);
    return copy;
  }
  const ex = _wasmExports;
  if (ex && ex.memory && ex.nex_lz4_src_ptr && ex.nex_lz4_dst_ptr) {
    const srcCap = ex.nex_lz4_src_cap ? ex.nex_lz4_src_cap() : 2 * 1024 * 1024;
    const dstCap = ex.nex_lz4_dst_cap ? ex.nex_lz4_dst_cap() : 4 * 1024 * 1024;
    if (packedBytes.length <= srcCap && rawSize <= dstCap) {
      const srcPtr = ex.nex_lz4_src_ptr();
      const dstPtr = ex.nex_lz4_dst_ptr();
      const memBytes = new Uint8Array(ex.memory.buffer);
      memBytes.set(packedBytes, srcPtr);
      const rc = ex.nex_lz4_decompress_block(packedBytes.length, rawSize);
      if (rc === rawSize) {
        const out = new Uint8Array(rawSize);
        out.set(memBytes.subarray(dstPtr, dstPtr + rawSize));
        return out;
      }
    }
  }
  return jsLz4DecompressBlock(packedBytes, rawSize);
}

self.addEventListener('message', async (ev) => {
  const msg = ev.data || {};
  const { id, type } = msg;
  try {
    if (type === 'init') {
      _pakUrl = String(msg.pakUrl || '');
      if (!_pakUrl) throw new Error('Missing pakUrl');
      await ensureWasm(msg.wasmUrl || '');

      const hdr = await fetchRange(_pakUrl, 0, NXPK_HEADER_LEN - 1);
      if (
        hdr.length < NXPK_HEADER_LEN ||
        hdr[0] !== 0x4e || hdr[1] !== 0x58 || hdr[2] !== 0x50 || hdr[3] !== 0x4b
      ) {
        throw new Error('Invalid NXPK magic header');
      }
      const hv = new DataView(hdr.buffer, hdr.byteOffset, hdr.byteLength);
      const tocOffset = readU64Le(hv, 12);
      const tocLen = readU64Le(hv, 20);
      const tocBytes = await fetchRange(_pakUrl, tocOffset, tocOffset + tocLen - 1);
      const parsed = parseManifest(tocBytes);
      _manifest = parsed.map;
      _entriesList = parsed.list;

      self.postMessage({
        id,
        ok: true,
        wasmActive: Boolean(_wasmExports),
        entries: _entriesList,
      });
      return;
    }

    if (type === 'fetch') {
      if (!_manifest) throw new Error('Pak not initialized');
      const cleanPath = String(msg.entryPath || '').replace(/^\/+/, '');
      const meta = _manifest.get(cleanPath);
      if (!meta) throw new Error(`Entry not found: ${cleanPath}`);

      const packed = meta.packedSize > 0
        ? await fetchRange(_pakUrl, meta.offset, meta.offset + meta.packedSize - 1)
        : new Uint8Array(0);
      const rawBytes = decompressWithWasmOrJs(packed, meta.codec, meta.rawSize);
      if (msg.verifyHash !== false && fnv1a64Hex(rawBytes) !== meta.fnv1a64) {
        throw new Error(`FNV-1a hash mismatch on ${cleanPath}`);
      }

      if (msg.asImageBitmap && typeof createImageBitmap === 'function') {
        const mime = String(msg.mime || 'image/png');
        const blob = new Blob([rawBytes], { type: mime });
        const bitmap = await createImageBitmap(blob);
        self.postMessage({ id, ok: true, bitmap, rawSize: rawBytes.length }, [bitmap]);
        return;
      }

      self.postMessage({ id, ok: true, buffer: rawBytes.buffer }, [rawBytes.buffer]);
      return;
    }

    throw new Error(`Unknown worker command: ${type}`);
  } catch (err) {
    self.postMessage({ id, ok: false, error: err?.message || String(err) });
  }
});
