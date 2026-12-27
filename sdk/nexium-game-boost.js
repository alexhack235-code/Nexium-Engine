/**
 * Nexium Engine Web-Game Accelerator SDK (`sdk/nexium-game-boost.js`)
 * Zero-dependency client governor connecting any HTML5 / WebGL2 / WebGPU / Canvas2D game to:
 *   - Multi-worker `.nxpak` streaming (`lz4` & chunked `lz4c`) with priority queue,
 *     `AbortSignal` cancellation, and bounded O(1) LRU `ImageBitmap` / `ArrayBuffer` caching
 *   - Auto-detected WASM SIMD128 (`nexium_physics_simd.wasm`) with scalar fallback
 *   - Native Desktop/Android `/__nex_native/pak/*`, `/__nex_native/game-governor`, CPU QoS & RAM trim
 *   - Zero-GC Structure-of-Arrays WASM 2D physics (`nex_game_step_and_collide`)
 *   - Zero-GC 3D Frustum AABB Culler & Instanced `mat4` Packer (`nex_game_cull_aabbs_frustum`,
 *     `nex_game_pack_instance_mat4s`)
 *   - Predictive `qualityTier` (`0..3`) shedding before dynamic DPR scaling & async shader warmup
 */

const GAME_MAX_BODIES = 2048;
const GAME_MAX_INSTANCES = 4096;

/** Minimal valid WASM binary containing `i32x4.splat` / `v128.const` to probe SIMD128 support. */
const WASM_SIMD_PROBE = new Uint8Array([
  0, 97, 115, 109, 1, 0, 0, 0, 1, 5, 1, 96, 0, 1, 123,
  3, 2, 1, 0, 10, 10, 1, 8, 0, 65, 0, 253, 15, 253, 98, 11,
]);

export function detectWasmSimd() {
  try {
    return typeof WebAssembly !== 'undefined' && WebAssembly.validate(WASM_SIMD_PROBE);
  } catch (_) {
    return false;
  }
}

function makeAbortError() {
  if (typeof DOMException !== 'undefined') {
    return new DOMException('Aborted', 'AbortError');
  }
  const err = new Error('Aborted');
  err.name = 'AbortError';
  return err;
}

function getNativeToken() {
  if (typeof document === 'undefined') return '';
  const meta = document.querySelector('meta[name="nex-native-token"]');
  return meta?.getAttribute('content') || '';
}

function getNativeOriginBase() {
  if (typeof window === 'undefined') return '';
  if (window.__NEX_NATIVE_BASE_URL) return String(window.__NEX_NATIVE_BASE_URL).replace(/\/+$/, '');
  return '';
}

async function postNative(path, payload = {}) {
  const token = getNativeToken();
  if (!token) return null;
  try {
    const res = await fetch(`${getNativeOriginBase()}${path}`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Nex-Native-Token': token,
      },
      body: JSON.stringify(payload),
    });
    if (!res.ok) return null;
    return await res.json();
  } catch (_) {
    return null;
  }
}

export class NexiumGameEngine {
  constructor(options = {}) {
    this.wasmUrl = options.wasmUrl || './wasm/nexium_physics.wasm';
    this.simdWasmUrl = options.simdWasmUrl || './wasm/nexium_physics_simd.wasm';
    this.simdSupported = options.disableSimd === true ? false : detectWasmSimd();
    this.workerUrl = options.workerUrl || new URL('./nexium-pak-worker.js', import.meta.url).href;
    this.canvas = null;
    this.baseDpr = typeof window !== 'undefined' ? Math.min(2, Math.max(1, window.devicePixelRatio || 1)) : 1;
    this.dprScale = 1.0;
    this.qualityTier = 0; // 0 = ultra, 1 = medium, 2 = low, 3 = potato
    this.onQualityChange = typeof options.onQualityChange === 'function' ? options.onQualityChange : null;
    this.thermalState = 'nominal';
    this.recommendedFpsCap = 60;
    this.gpuBackend = 'browser';
    this._boostActive = false;
    this._governorTimer = null;
    this._frameEwmaMs = 16.67;
    this._lastTierAdjustAt = 0;
    this._wasmExports = null;
    this._wasmSimdActive = false;
    this._wasmLoadPromise = null;
    this._physics = null;
    this._frustumCuller = null;
  }

  async _ensureWasmExports(overrideUrl) {
    if (!overrideUrl && this._wasmExports) {
      return { exports: this._wasmExports, simdActive: this._wasmSimdActive };
    }
    if (!overrideUrl && this._wasmLoadPromise) {
      return this._wasmLoadPromise;
    }

    const load = async () => {
      const candidates = overrideUrl
        ? [{ url: overrideUrl, simd: overrideUrl.includes('_simd') }]
        : this.simdSupported
          ? [
              { url: this.simdWasmUrl, simd: true },
              { url: this.wasmUrl, simd: false },
            ]
          : [{ url: this.wasmUrl, simd: false }];

      let lastErr = null;
      for (let i = 0; i < candidates.length; i++) {
        const cand = candidates[i];
        try {
          const res = await fetch(cand.url);
          if (!res.ok) {
            lastErr = new Error(`HTTP ${res.status} fetching ${cand.url}`);
            continue;
          }
          const buf = await res.arrayBuffer();
          const { instance } = await WebAssembly.instantiate(buf, {});
          if (!overrideUrl) {
            this._wasmExports = instance.exports;
            this._wasmSimdActive = cand.simd;
          }
          return { exports: instance.exports, simdActive: cand.simd };
        } catch (err) {
          lastErr = err;
        }
      }
      throw lastErr || new Error(`Failed loading WASM ${this.wasmUrl}`);
    };

    if (overrideUrl) {
      return load();
    }
    this._wasmLoadPromise = load().catch((err) => {
      this._wasmLoadPromise = null;
      throw err;
    });
    return this._wasmLoadPromise;
  }

  async enterGameBoost() {
    if (this._boostActive) return { ok: true };
    this._boostActive = true;
    if (typeof document !== 'undefined' && document.documentElement) {
      document.documentElement.classList.add('nex-game-boost-active');
    }
    const [boostRes, trimRes, gov] = await Promise.all([
      postNative('/__nex_native/boost-priority', { active: true }),
      postNative('/__nex_native/trim-memory', {}),
      postNative('/__nex_native/game-governor', {}),
    ]);
    if (gov) {
      this.thermalState = gov.thermalState || 'nominal';
      this.recommendedFpsCap = Number(gov.recommendedFpsCap) || 60;
      this.gpuBackend = gov.gpuBackend || 'browser';
      this.applyThermalScale(Number(gov.recommendedDprScale) || 1.0);
    }
    return {
      ok: true,
      nativeHost: Boolean(boostRes || trimRes || gov),
      governor: gov,
    };
  }

  async exitGameBoost() {
    this._boostActive = false;
    if (this._governorTimer) {
      clearInterval(this._governorTimer);
      this._governorTimer = null;
    }
    if (typeof document !== 'undefined' && document.documentElement) {
      document.documentElement.classList.remove('nex-game-boost-active');
    }
    await postNative('/__nex_native/boost-priority', { active: false });
  }

  mountCanvas(canvas, options = {}) {
    if (!canvas) throw new Error('NexiumGameEngine.mountCanvas requires a canvas element');
    this.canvas = canvas;
    if (typeof options.onQualityChange === 'function') {
      this.onQualityChange = options.onQualityChange;
    }
    canvas.style.touchAction = options.touchAction || 'none';
    canvas.style.userSelect = 'none';
    this._resizeCanvas();

    if (typeof window !== 'undefined' && options.autoResize !== false) {
      this._onResize = () => this._resizeCanvas();
      window.addEventListener('resize', this._onResize, { passive: true });
    }
    if (!this._governorTimer && typeof setInterval === 'function' && options.pollGovernor !== false) {
      this._governorTimer = setInterval(async () => {
        if (typeof document !== 'undefined' && document.hidden) return;
        const gov = await postNative('/__nex_native/game-governor', {});
        if (gov && typeof gov.recommendedDprScale === 'number') {
          this.thermalState = gov.thermalState || this.thermalState;
          this.applyThermalScale(gov.recommendedDprScale);
        }
      }, Number(options.governorIntervalMs) || 6000);
    }
    return this;
  }

  /**
   * Sets predictive rendering quality tier (`0..3`):
   *   0 = ultra (full shaders/particles, 1.0 DPR)
   *   1 = medium (shed heavy post-FX/shadows first while keeping 1.0 native DPR)
   *   2 = low (0.85 DPR + reduced effects)
   *   3 = potato (0.72 DPR + minimal effects)
   */
  setQualityTier(tier) {
    const clamped = Math.min(3, Math.max(0, Math.round(Number(tier) || 0)));
    if (clamped === this.qualityTier) return this.qualityTier;
    this.qualityTier = clamped;
    const targetDpr = clamped >= 3 ? 0.72 : (clamped === 2 ? 0.85 : 1.0);
    this.applyThermalScale(targetDpr);
    if (this.onQualityChange) {
      try {
        this.onQualityChange(clamped);
      } catch (_) {}
    }
    return clamped;
  }

  applyThermalScale(scale) {
    const clamped = Math.min(1.0, Math.max(0.6, Number(scale) || 1.0));
    if (Math.abs(clamped - this.dprScale) < 0.04) return;
    this.dprScale = clamped;
    this._resizeCanvas();
  }

  recordFrameMs(dtMs) {
    if (!(dtMs > 0 && dtMs < 250)) return;
    this._frameEwmaMs = this._frameEwmaMs * 0.9 + dtMs * 0.1;

    const now = typeof performance !== 'undefined' ? performance.now() : Date.now();
    if (now - this._lastTierAdjustAt < 900) return;

    const targetFrameMs = this.recommendedFpsCap >= 110 ? 10.5 : 19.5;
    const recoverFrameMs = this.recommendedFpsCap >= 110 ? 7.2 : 12.8;

    if (this._frameEwmaMs > targetFrameMs && this.qualityTier < 3) {
      this._lastTierAdjustAt = now;
      this.setQualityTier(this.qualityTier + 1);
    } else if (this._frameEwmaMs < recoverFrameMs && this.thermalState === 'nominal' && this.qualityTier > 0) {
      this._lastTierAdjustAt = now;
      this.setQualityTier(this.qualityTier - 1);
    }
  }

  _resizeCanvas() {
    const canvas = this.canvas;
    if (!canvas) return;
    const cssW = canvas.clientWidth || Number(canvas.getAttribute('width')) || 320;
    const cssH = canvas.clientHeight || Number(canvas.getAttribute('height')) || 240;
    const effectiveDpr = this.baseDpr * this.dprScale;
    const targetW = Math.max(1, Math.round(cssW * effectiveDpr));
    const targetH = Math.max(1, Math.round(cssH * effectiveDpr));
    if (canvas.width !== targetW || canvas.height !== targetH) {
      canvas.width = targetW;
      canvas.height = targetH;
    }
  }

  /**
   * Non-blocking shader pre-warm using KHR_parallel_shader_compile when available.
   */
  async warmShaders(gl, programs = []) {
    if (!gl || !Array.isArray(programs) || programs.length === 0) return { parallel: false, compiled: 0 };
    const ext = gl.getExtension('KHR_parallel_shader_compile');
    if (!ext) {
      for (let i = 0; i < programs.length; i++) {
        gl.getProgramParameter(programs[i], gl.LINK_STATUS);
      }
      return { parallel: false, compiled: programs.length };
    }
    const pending = [...programs];
    while (pending.length > 0) {
      for (let i = pending.length - 1; i >= 0; i--) {
        if (gl.getProgramParameter(pending[i], ext.COMPLETION_STATUS_KHR)) {
          pending.splice(i, 1);
        }
      }
      if (pending.length > 0) {
        await new Promise((resolve) => requestAnimationFrame(resolve));
      }
    }
    return { parallel: true, compiled: programs.length };
  }

  /**
   * Opens a `.nxpak` game bundle using a multi-worker streaming pool backed by WASM LZ4 (SIMD128 auto),
   * priority scheduling (`0` critical .. `2` prefetch), `AbortSignal` cancellation, and bounded LRU cache.
   */
  async openPak(pakUrl, options = {}) {
    if (options.nativeRelPath) {
      postNative('/__nex_native/pak/warm', { pakRelPath: options.nativeRelPath }).catch(() => {});
    }
    const hwThreads = typeof navigator !== 'undefined' && navigator.hardwareConcurrency
      ? navigator.hardwareConcurrency
      : 4;
    const poolSize = Math.max(1, Math.min(4, Number(options.concurrency) || Math.max(1, hwThreads - 1)));
    const maxCacheBytes = Number.isFinite(options.maxCacheBytes)
      ? Math.max(0, Number(options.maxCacheBytes))
      : 128 * 1024 * 1024;

    const absPakUrl = typeof location !== 'undefined' ? new URL(pakUrl, location.href).href : pakUrl;
    const absWasmUrl = typeof location !== 'undefined' ? new URL(this.wasmUrl, location.href).href : this.wasmUrl;
    const absSimdUrl = this.simdSupported
      ? (typeof location !== 'undefined' ? new URL(this.simdWasmUrl, location.href).href : this.simdWasmUrl)
      : '';

    let nextMsgId = 1;
    let closed = false;

    const createSlot = () => {
      const worker = new Worker(this.workerUrl, { type: 'module' });
      const inflight = new Map();
      const slot = { worker, inflight, busyTask: null };
      worker.addEventListener('message', (ev) => {
        const { id, ok, error, aborted, ...rest } = ev.data || {};
        const entry = inflight.get(id);
        if (!entry) return;
        inflight.delete(id);
        if (ok) {
          entry.resolve(rest);
        } else if (aborted) {
          entry.reject(makeAbortError());
        } else {
          entry.reject(new Error(error || 'Pak worker failed'));
        }
      });
      return slot;
    };

    const callSlot = (slot, payload) =>
      new Promise((resolve, reject) => {
        const id = nextMsgId++;
        slot.inflight.set(id, { resolve, reject });
        slot.worker.postMessage({ id, ...payload });
        return id;
      });

    // Primary worker fetches NXPK header + TOC once, then secondary workers reuse that parsed manifest.
    const primary = createSlot();
    const initRes = await callSlot(primary, {
      type: 'init',
      pakUrl: absPakUrl,
      wasmUrl: absWasmUrl,
      simdWasmUrl: absSimdUrl,
    });
    const entries = initRes.entries || [];

    const slots = [primary];
    const secondaryInits = [];
    for (let i = 1; i < poolSize; i++) {
      const s = createSlot();
      slots.push(s);
      secondaryInits.push(
        callSlot(s, {
          type: 'initWithManifest',
          pakUrl: absPakUrl,
          wasmUrl: absWasmUrl,
          simdWasmUrl: absSimdUrl,
          entries,
        })
      );
    }
    if (secondaryInits.length > 0) {
      await Promise.all(secondaryInits);
    }

    // Priority queue (0 = critical, 1 = normal, 2 = background prefetch)
    const pendingQueue = [];
    const lru = new Map();
    let cacheBytes = 0;

    const lruTouch = (key) => {
      if (!lru.has(key)) return null;
      const item = lru.get(key);
      lru.delete(key);
      lru.set(key, item);
      return item;
    };

    const lruEvictOldest = () => {
      const oldestKey = lru.keys().next().value;
      if (oldestKey === undefined) return false;
      const oldest = lru.get(oldestKey);
      lru.delete(oldestKey);
      cacheBytes = Math.max(0, cacheBytes - (oldest.byteSize || 0));
      if (oldest.kind === 'bitmap' && oldest.value && typeof oldest.value.close === 'function') {
        try {
          oldest.value.close();
        } catch (_) {}
      }
      return true;
    };

    const lruPut = (key, kind, value, byteSize) => {
      if (maxCacheBytes <= 0 || byteSize > maxCacheBytes) return;
      if (lru.has(key)) {
        const prev = lru.get(key);
        cacheBytes = Math.max(0, cacheBytes - (prev.byteSize || 0));
        lru.delete(key);
      }
      while (cacheBytes + byteSize > maxCacheBytes && lru.size > 0) {
        if (!lruEvictOldest()) break;
      }
      lru.set(key, { kind, value, byteSize });
      cacheBytes += byteSize;
    };

    const pumpQueue = () => {
      if (closed || pendingQueue.length === 0) return;
      for (let i = 0; i < slots.length && pendingQueue.length > 0; i++) {
        const slot = slots[i];
        if (slot.busyTask) continue;

        let bestIdx = 0;
        for (let k = 1; k < pendingQueue.length; k++) {
          if (pendingQueue[k].priority < pendingQueue[bestIdx].priority) {
            bestIdx = k;
          }
        }
        const task = pendingQueue.splice(bestIdx, 1)[0];
        if (task.signal?.aborted) {
          task.reject(makeAbortError());
          i--;
          continue;
        }

        slot.busyTask = task;
        const msgId = nextMsgId++;
        task.activeMsgId = msgId;
        task.activeSlot = slot;

        slot.inflight.set(msgId, {
          resolve: (res) => {
            slot.busyTask = null;
            task.cleanupAbort?.();
            task.resolve(res);
            pumpQueue();
          },
          reject: (err) => {
            slot.busyTask = null;
            task.cleanupAbort?.();
            task.reject(err);
            pumpQueue();
          },
        });
        slot.worker.postMessage({ id: msgId, ...task.payload });
      }
    };

    const enqueueFetch = (payload, optionsArg = {}) => {
      if (closed) return Promise.reject(new Error('Pak pool closed'));
      const signal = optionsArg.signal;
      if (signal?.aborted) return Promise.reject(makeAbortError());
      const priority = Math.min(2, Math.max(0, Number(optionsArg.priority ?? 1) || 0));

      return new Promise((resolve, reject) => {
        const task = {
          priority,
          payload,
          signal,
          resolve,
          reject,
          activeMsgId: 0,
          activeSlot: null,
          cleanupAbort: null,
        };

        if (signal && typeof signal.addEventListener === 'function') {
          const onAbort = () => {
            const qIdx = pendingQueue.indexOf(task);
            if (qIdx >= 0) {
              pendingQueue.splice(qIdx, 1);
              reject(makeAbortError());
              return;
            }
            if (task.activeSlot && task.activeMsgId) {
              task.activeSlot.worker.postMessage({ type: 'abort', targetId: task.activeMsgId });
            }
          };
          signal.addEventListener('abort', onAbort, { once: true });
          task.cleanupAbort = () => signal.removeEventListener('abort', onAbort);
        }

        pendingQueue.push(task);
        pumpQueue();
      });
    };

    return {
      wasmActive: Boolean(initRes.wasmActive),
      simdActive: Boolean(initRes.simdActive),
      poolSize: slots.length,
      entries,
      async getArrayBuffer(entryPath, optsOrVerify = true) {
        const opts = typeof optsOrVerify === 'object' && optsOrVerify !== null
          ? optsOrVerify
          : { verifyHash: optsOrVerify };
        const verifyHash = opts.verifyHash !== false;
        const useCache = opts.cache !== false && maxCacheBytes > 0;
        const cacheKey = `buf:${entryPath}`;

        if (useCache) {
          const hit = lruTouch(cacheKey);
          if (hit) return hit.value.slice(0);
        }

        const r = await enqueueFetch({ type: 'fetch', entryPath, verifyHash }, opts);
        if (useCache && r.buffer) {
          const copy = r.buffer.slice(0);
          lruPut(cacheKey, 'buffer', copy, copy.byteLength);
        }
        return r.buffer;
      },
      async getJson(entryPath, opts = {}) {
        const ab = await this.getArrayBuffer(entryPath, opts);
        return JSON.parse(new TextDecoder().decode(new Uint8Array(ab)));
      },
      async getImageBitmap(entryPath, optsOrMime = 'image/png') {
        const opts = typeof optsOrMime === 'object' && optsOrMime !== null
          ? optsOrMime
          : { mime: optsOrMime };
        const mime = String(opts.mime || 'image/png');
        const useCache = opts.cache !== false && maxCacheBytes > 0;
        const cacheKey = `bmp:${entryPath}:${mime}`;

        if (useCache) {
          const hit = lruTouch(cacheKey);
          if (hit) return hit.value;
        }

        const r = await enqueueFetch({ type: 'fetch', entryPath, asImageBitmap: true, mime }, opts);
        if (useCache && r.bitmap) {
          const estBytes = Math.max(
            r.rawSize || 0,
            (r.bitmap.width || 1) * (r.bitmap.height || 1) * 4
          );
          lruPut(cacheKey, 'bitmap', r.bitmap, estBytes);
        }
        return r.bitmap;
      },
      prefetch(paths = [], opts = {}) {
        return Promise.allSettled(
          paths.map((p) => this.getArrayBuffer(p, { ...opts, priority: 2 }))
        );
      },
      clearCache() {
        while (lru.size > 0) lruEvictOldest();
      },
      getCacheStats() {
        return {
          cacheBytes,
          maxCacheBytes,
          entryCount: lru.size,
          poolSize: slots.length,
          simdActive: Boolean(initRes.simdActive),
        };
      },
      close() {
        closed = true;
        while (pendingQueue.length > 0) {
          const t = pendingQueue.pop();
          t.cleanupAbort?.();
          t.reject(makeAbortError());
        }
        this.clearCache();
        for (let i = 0; i < slots.length; i++) {
          slots[i].worker.terminate();
          slots[i].inflight.clear();
        }
      },
    };
  }

  /**
   * Connects directly to `nexium_physics[_simd].wasm` zero-GC SoA spatial physics & collision buffer.
   */
  async connectPhysics(wasmUrl) {
    if (this._physics && !wasmUrl) return this._physics;
    const { exports: ex, simdActive } = await this._ensureWasmExports(wasmUrl);
    if (!ex?.nex_game_bodies_ptr || !ex?.nex_game_step_and_collide) {
      throw new Error('WASM binary missing Nexium game physics exports (requires ABI >= 105)');
    }
    const maxBodies = ex.nex_game_max_bodies ? ex.nex_game_max_bodies() : GAME_MAX_BODIES;
    const bodiesPtr = ex.nex_game_bodies_ptr();
    const pairsPtr = ex.nex_game_pairs_ptr();

    const getViews = () => {
      const mem = ex.memory.buffer;
      const base = new Float32Array(mem, bodiesPtr, maxBodies * 6);
      const pairs = new Uint32Array(mem, pairsPtr, 4096 * 2);
      return {
        x: base.subarray(0, maxBodies),
        y: base.subarray(maxBodies, maxBodies * 2),
        vx: base.subarray(maxBodies * 2, maxBodies * 3),
        vy: base.subarray(maxBodies * 3, maxBodies * 4),
        radius: base.subarray(maxBodies * 4, maxBodies * 5),
        invMass: base.subarray(maxBodies * 5, maxBodies * 6),
        pairs,
      };
    };

    const api = {
      abiVersion: ex.nex_physics_abi_version(),
      simdActive,
      maxBodies,
      views: getViews,
      stepAndCollide(count, dtSec, width, height, gravityY = 0, restitution = 0.85, drag = 0.05) {
        return ex.nex_game_step_and_collide(count, dtSec, width, height, gravityY, restitution, drag);
      },
    };
    if (!wasmUrl) this._physics = api;
    return api;
  }

  /**
   * Connects directly to WASM 3D frustum AABB culling and instanced `mat4` packing (ABI >= 106).
   */
  async connectFrustumCuller(wasmUrl) {
    if (this._frustumCuller && !wasmUrl) return this._frustumCuller;
    const { exports: ex, simdActive } = await this._ensureWasmExports(wasmUrl);
    if (
      !ex?.nex_game_cull_aabbs_frustum ||
      !ex?.nex_game_pack_instance_mat4s ||
      !ex?.nex_game_frustum_planes_ptr
    ) {
      throw new Error('WASM binary missing 3D frustum culler exports (requires ABI >= 106)');
    }
    const maxInstances = ex.nex_game_max_instances ? ex.nex_game_max_instances() : GAME_MAX_INSTANCES;
    const planesPtr = ex.nex_game_frustum_planes_ptr();
    const aabbsPtr = ex.nex_game_cull_aabbs_ptr();
    const visiblePtr = ex.nex_game_cull_visible_ptr();
    const inputsPtr = ex.nex_game_inst_inputs_ptr();
    const mat4sPtr = ex.nex_game_inst_mat4s_ptr();

    const api = {
      abiVersion: ex.nex_physics_abi_version(),
      simdActive,
      maxInstances,
      getPlanesView() {
        return new Float32Array(ex.memory.buffer, planesPtr, 24);
      },
      getAabbsView() {
        return new Float32Array(ex.memory.buffer, aabbsPtr, maxInstances * 6);
      },
      getInstInputsView() {
        return new Float32Array(ex.memory.buffer, inputsPtr, maxInstances * 8);
      },
      cull(count) {
        const visibleCount = ex.nex_game_cull_aabbs_frustum(count);
        return new Uint32Array(ex.memory.buffer, visiblePtr, visibleCount);
      },
      packMat4s(count) {
        const packedCount = ex.nex_game_pack_instance_mat4s(count);
        return new Float32Array(ex.memory.buffer, mat4sPtr, packedCount * 16);
      },
    };
    if (!wasmUrl) this._frustumCuller = api;
    return api;
  }
}
