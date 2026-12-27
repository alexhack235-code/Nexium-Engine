/**
 * Nexium Engine Web-Game Accelerator SDK (`sdk/nexium-game-boost.js`)
 * Zero-dependency client governor connecting any HTML5 / WebGL2 / WebGPU / Canvas2D game to:
 *   - `.nxpak` streaming decompression via `sdk/nexium-pak-worker.js` + `nexium_physics.wasm`
 *   - Native Desktop/Android `/__nex_native/pak/*`, `/__nex_native/game-governor`, CPU QoS boost & RAM trim
 *   - Zero-GC Structure-of-Arrays WASM 2D spatial physics (`nex_game_step_and_collide`)
 *   - Thermal/frame-time dynamic DPR scaling & async `KHR_parallel_shader_compile` warmup
 */

const GAME_MAX_BODIES = 2048;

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
    this.workerUrl = options.workerUrl || new URL('./nexium-pak-worker.js', import.meta.url).href;
    this.canvas = null;
    this.baseDpr = typeof window !== 'undefined' ? Math.min(2, Math.max(1, window.devicePixelRatio || 1)) : 1;
    this.dprScale = 1.0;
    this.thermalState = 'nominal';
    this.recommendedFpsCap = 60;
    this.gpuBackend = 'browser';
    this._boostActive = false;
    this._governorTimer = null;
    this._frameEwmaMs = 16.67;
    this._physics = null;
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

  applyThermalScale(scale) {
    const clamped = Math.min(1.0, Math.max(0.6, Number(scale) || 1.0));
    if (Math.abs(clamped - this.dprScale) < 0.04) return;
    this.dprScale = clamped;
    this._resizeCanvas();
  }

  recordFrameMs(dtMs) {
    if (!(dtMs > 0 && dtMs < 250)) return;
    this._frameEwmaMs = this._frameEwmaMs * 0.9 + dtMs * 0.1;
    // Dynamically step resolution down smoothly if running >20.5ms on 60Hz budget
    if (this._frameEwmaMs > 20.5 && this.dprScale > 0.72) {
      this.applyThermalScale(this.dprScale - 0.13);
    } else if (this._frameEwmaMs < 13.0 && this.thermalState === 'nominal' && this.dprScale < 1.0) {
      this.applyThermalScale(this.dprScale + 0.13);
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
   * Opens a `.nxpak` game bundle inside a dedicated Web Worker backed by WASM LZ4.
   * When hosted on Nexium Desktop (`X-Nex-Native-Token` present), also pre-warms native cache.
   */
  async openPak(pakUrl, options = {}) {
    if (options.nativeRelPath) {
      postNative('/__nex_native/pak/warm', { pakRelPath: options.nativeRelPath }).catch(() => {});
    }
    const worker = new Worker(this.workerUrl, { type: 'module' });
    let nextId = 1;
    const inflight = new Map();

    worker.addEventListener('message', (ev) => {
      const { id, ok, error, ...rest } = ev.data || {};
      const entry = inflight.get(id);
      if (!entry) return;
      inflight.delete(id);
      if (ok) entry.resolve(rest);
      else entry.reject(new Error(error || 'Pak worker failed'));
    });

    const call = (payload) =>
      new Promise((resolve, reject) => {
        const id = nextId++;
        inflight.set(id, { resolve, reject });
        worker.postMessage({ id, ...payload });
      });

    const absPakUrl = typeof location !== 'undefined' ? new URL(pakUrl, location.href).href : pakUrl;
    const absWasmUrl = typeof location !== 'undefined' ? new URL(this.wasmUrl, location.href).href : this.wasmUrl;
    const initRes = await call({ type: 'init', pakUrl: absPakUrl, wasmUrl: absWasmUrl });

    return {
      wasmActive: Boolean(initRes.wasmActive),
      entries: initRes.entries || [],
      async getArrayBuffer(entryPath, verifyHash = true) {
        const r = await call({ type: 'fetch', entryPath, verifyHash });
        return r.buffer;
      },
      async getJson(entryPath) {
        const ab = await this.getArrayBuffer(entryPath);
        return JSON.parse(new TextDecoder().decode(new Uint8Array(ab)));
      },
      async getImageBitmap(entryPath, mime = 'image/png') {
        const r = await call({ type: 'fetch', entryPath, asImageBitmap: true, mime });
        return r.bitmap;
      },
      close() {
        worker.terminate();
        inflight.clear();
      },
    };
  }

  /**
   * Connects directly to `nexium_physics.wasm` zero-GC SoA spatial physics & collision buffer.
   */
  async connectPhysics(wasmUrl = this.wasmUrl) {
    if (this._physics) return this._physics;
    const res = await fetch(wasmUrl);
    if (!res.ok) throw new Error(`Failed loading WASM ${wasmUrl}: HTTP ${res.status}`);
    const buf = await res.arrayBuffer();
    const { instance } = await WebAssembly.instantiate(buf, {});
    const ex = instance.exports;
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

    this._physics = {
      abiVersion: ex.nex_physics_abi_version(),
      maxBodies,
      views: getViews,
      stepAndCollide(count, dtSec, width, height, gravityY = 0, restitution = 0.85, drag = 0.05) {
        return ex.nex_game_step_and_collide(count, dtSec, width, height, gravityY, restitution, drag);
      },
    };
    return this._physics;
  }
}
