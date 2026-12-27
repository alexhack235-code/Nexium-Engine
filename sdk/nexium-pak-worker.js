/**
 * Nexium Engine Web-Game `.nxpak` Streaming & WASM LZ4 Worker (`sdk/nexium-pak-worker.js`)
 * Runs completely off the main render thread:
 *   1. Reads NXPK header + TOC over HTTP `Range` requests (or reuses shared manifest).
 *   2. Streams `lz4` blocks and `lz4c` (64 KiB chunked) assets by exact byte range.
 *   3. Decompresses LZ4 blocks inside `nexium_physics[_simd].wasm` (`nex_lz4_decompress_block`)
 *      with zero JS GC churn, falling back to pure-JS LZ4 only when needed.
 *   4. Supports per-request `AbortController` cancellation, 64-bit FNV-1a verification,
 *      and zero-copy `ArrayBuffer` / `ImageBitmap` transfers.
 */

const NXPK_HEADER_LEN = 28;
const textDecoder = new TextDecoder();

let _wasmExports = null;
let _wasmSimdActive = false;
let _wasmInitPromise = null;
let _pakUrl = '';
let _manifest = null; // Map<string, EntryMeta>
let _entriesList = [];

const _inFlightControllers = new Map();
const _abortedIds = new Set();

function makeAbortError() {
  if (typeof DOMException !== 'undefined') {
    return new DOMException('Request aborted', 'AbortError');
  }
  const err = new Error('Request aborted');
  err.name = 'AbortError';
  return err;
}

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

async function tryInstantiateWasm(url) {
  if (!url) return null;
  try {
    const res = await fetch(url);
    if (!res.ok) return null;
    const buf = await res.arrayBuffer();
    const { instance } = await WebAssembly.instantiate(buf, {});
    const ex = instance?.exports || null;
    if (ex && typeof ex.nex_lz4_decompress_block === 'function') {
      return ex;
    }
    return null;
  } catch (_) {
    return null;
  }
}

async function ensureWasm(wasmUrl, simdWasmUrl = '') {
  if (_wasmExports) return _wasmExports;
  if (!wasmUrl && !simdWasmUrl) return null;
  if (_wasmInitPromise) return _wasmInitPromise;

  _wasmInitPromise = (async () => {
    if (simdWasmUrl) {
      const simdEx = await tryInstantiateWasm(simdWasmUrl);
      if (simdEx) {
        _wasmExports = simdEx;
        _wasmSimdActive = true;
        return simdEx;
      }
    }
    if (wasmUrl) {
      const scalarEx = await tryInstantiateWasm(wasmUrl);
      if (scalarEx) {
        _wasmExports = scalarEx;
        _wasmSimdActive = false;
        return scalarEx;
      }
    }
    return null;
  })();

  return _wasmInitPromise;
}

async function fetchRange(url, start, endInclusive, signal) {
  if (signal?.aborted) throw makeAbortError();
  const res = await fetch(url, {
    headers: { Range: `bytes=${start}-${endInclusive}` },
    signal,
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
    const codecByte = tocBytes[pos];
    const codec = codecByte === 1 ? 'lz4' : (codecByte === 2 ? 'lz4c' : 'raw');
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

async function fetchLz4ChunkedEntry(meta, signal) {
  if (meta.rawSize === 0) return new Uint8Array(0);
  const hdr = await fetchRange(_pakUrl, meta.offset, meta.offset + 7, signal);
  if (hdr.length < 8) {
    throw new Error(`Truncated lz4c header for ${meta.path}`);
  }
  const hdv = new DataView(hdr.buffer, hdr.byteOffset, hdr.byteLength);
  const chunkCount = hdv.getUint32(4, true);
  const tableBytesLen = chunkCount * 8;
  const tableBytes = chunkCount > 0
    ? await fetchRange(_pakUrl, meta.offset + 8, meta.offset + 8 + tableBytesLen - 1, signal)
    : new Uint8Array(0);
  const tdv = new DataView(tableBytes.buffer, tableBytes.byteOffset, tableBytes.byteLength);

  const out = new Uint8Array(meta.rawSize);
  let srcCursor = meta.offset + 8 + tableBytesLen;
  let dstCursor = 0;

  for (let idx = 0; idx < chunkCount; idx++) {
    if (signal?.aborted) throw makeAbortError();
    const rawLen = tdv.getUint32(idx * 8, true);
    const packedLen = tdv.getUint32(idx * 8 + 4, true);
    if (packedLen === 0 && rawLen === 0) continue;

    const chunkPacked = await fetchRange(_pakUrl, srcCursor, srcCursor + packedLen - 1, signal);
    srcCursor += packedLen;

    if (packedLen === rawLen) {
      out.set(chunkPacked, dstCursor);
    } else {
      const dec = decompressWithWasmOrJs(chunkPacked, 'lz4', rawLen);
      out.set(dec, dstCursor);
    }
    dstCursor += rawLen;
  }

  if (dstCursor !== meta.rawSize) {
    throw new Error(`lz4c size mismatch on ${meta.path}: got ${dstCursor}, expected ${meta.rawSize}`);
  }
  return out;
}

self.addEventListener('message', async (ev) => {
  const msg = ev.data || {};
  const { id, type } = msg;

  if (type === 'abort') {
    const targetId = msg.targetId;
    _abortedIds.add(targetId);
    const ctrl = _inFlightControllers.get(targetId);
    if (ctrl) {
      ctrl.abort();
    }
    return;
  }

  try {
    if (type === 'init') {
      _pakUrl = String(msg.pakUrl || '');
      if (!_pakUrl) throw new Error('Missing pakUrl');
      await ensureWasm(msg.wasmUrl || '', msg.simdWasmUrl || '');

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
        simdActive: _wasmSimdActive,
        entries: _entriesList,
      });
      return;
    }

    if (type === 'initWithManifest') {
      _pakUrl = String(msg.pakUrl || '');
      if (!_pakUrl) throw new Error('Missing pakUrl');
      await ensureWasm(msg.wasmUrl || '', msg.simdWasmUrl || '');
      const entries = Array.isArray(msg.entries) ? msg.entries : [];
      _manifest = new Map();
      _entriesList = entries;
      for (let i = 0; i < entries.length; i++) {
        _manifest.set(entries[i].path, entries[i]);
      }
      self.postMessage({
        id,
        ok: true,
        wasmActive: Boolean(_wasmExports),
        simdActive: _wasmSimdActive,
        entries: _entriesList,
      });
      return;
    }

    if (type === 'fetch') {
      if (!_manifest) throw new Error('Pak not initialized');
      if (_abortedIds.has(id)) {
        _abortedIds.delete(id);
        throw makeAbortError();
      }
      const controller = new AbortController();
      _inFlightControllers.set(id, controller);

      try {
        const cleanPath = String(msg.entryPath || '').replace(/^\/+/, '');
        const meta = _manifest.get(cleanPath);
        if (!meta) throw new Error(`Entry not found: ${cleanPath}`);

        let rawBytes;
        if (meta.codec === 'lz4c') {
          rawBytes = await fetchLz4ChunkedEntry(meta, controller.signal);
        } else {
          const packed = meta.packedSize > 0
            ? await fetchRange(_pakUrl, meta.offset, meta.offset + meta.packedSize - 1, controller.signal)
            : new Uint8Array(0);
          if (controller.signal.aborted) throw makeAbortError();
          rawBytes = decompressWithWasmOrJs(packed, meta.codec, meta.rawSize);
        }

        if (controller.signal.aborted) throw makeAbortError();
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

        self.postMessage({ id, ok: true, buffer: rawBytes.buffer, rawSize: rawBytes.length }, [rawBytes.buffer]);
        return;
      } finally {
        _inFlightControllers.delete(id);
        _abortedIds.delete(id);
      }
    }

    throw new Error(`Unknown worker command: ${type}`);
  } catch (err) {
    self.postMessage({
      id,
      ok: false,
      aborted: err?.name === 'AbortError',
      error: err?.message || String(err),
    });
  }
});
