/* Web Worker ligero para ejecución estilo R Markdown (JS nativo + Pyodide bajo demanda) */
const PYODIDE_BASE = 'https://cdn.jsdelivr.net/pyodide/v0.26.4/full/';


let pyodideInstance = null;
let pyodideLoading = null;
const jsState = Object.create(null);

function formatJsVal(v) {
  if (typeof v === 'string') return v;
  if (v === null) return 'null';
  if (v === undefined) return 'undefined';
  if (typeof v === 'object') {
    try { return JSON.stringify(v, null, 2); } catch { return String(v); }
  }
  return String(v);
}

async function ensurePyodide() {
  if (pyodideInstance) return pyodideInstance;
  if (!pyodideLoading) {
    self.postMessage({ type: 'status', text: 'Cargando Python (Pyodide) por primera vez...' });
    importScripts(PYODIDE_BASE + 'pyodide.js');
    pyodideLoading = loadPyodide({ indexURL: PYODIDE_BASE }).then((py) => {
      pyodideInstance = py;
      return py;
    });
  }
  return pyodideLoading;
}

async function runJsChunk(code) {
  const stdoutLines = [];
  const stderrLines = [];
  const htmlParts = [];

  const printFn = (...args) => stdoutLines.push(args.map(formatJsVal).join(' '));
  const localConsole = {
    log: (...args) => stdoutLines.push(args.map(formatJsVal).join(' ')),
    info: (...args) => stdoutLines.push(args.map(formatJsVal).join(' ')),
    warn: (...args) => stderrLines.push('[warn] ' + args.map(formatJsVal).join(' ')),
    error: (...args) => stderrLines.push('[error] ' + args.map(formatJsVal).join(' ')),
    table: (data) => stdoutLines.push(formatJsVal(data))
  };
  const showHtml = (html) => { if (html != null) htmlParts.push(String(html)); };
  const showSvg = (svg) => { if (svg != null) htmlParts.push(String(svg)); };

  const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;
  const fn = new AsyncFunction('state', 'console', 'print', 'showHtml', 'showSvg', code);
  const ret = await fn(jsState, localConsole, printFn, showHtml, showSvg);

  if (ret !== undefined && !stdoutLines.length && !htmlParts.length) {
    stdoutLines.push(formatJsVal(ret));
  }

  return {
    ok: true,
    stdout: stdoutLines.join('\n'),
    stderr: stderrLines.join('\n'),
    images: [],
    html: htmlParts.join('\n')
  };
}

async function runPythonChunk(code) {
  const py = await ensurePyodide();

  // Cargar automáticamente paquetes estándar detectados en los imports (numpy, matplotlib, etc.)
  try {
    await py.loadPackagesFromImports(code, {
      messageCallback: (msg) => {
        if (/Loading /i.test(msg)) self.postMessage({ type: 'status', text: msg });
      }
    });
  } catch {
    // Si es un módulo local o no disponible en Pyodide, dejar que Python muestre el ImportError
  }

  // Preparar captura de stdout/stderr y backend sin pantalla para matplotlib
  py.runPython(`
import io, os, sys
os.environ['MPLBACKEND'] = 'AGG'
_rmd_stdout_buf = io.StringIO()
_rmd_stderr_buf = io.StringIO()
_rmd_orig_out, _rmd_orig_err = sys.stdout, sys.stderr
sys.stdout, sys.stderr = _rmd_stdout_buf, _rmd_stderr_buf
if 'matplotlib' in sys.modules:
    try:
        sys.modules['matplotlib'].use('Agg')
    except Exception:
        pass
if 'matplotlib.pyplot' in sys.modules:
    sys.modules['matplotlib.pyplot'].show = lambda *a, **k: None
`);

  let ok = true;
  let lastValStr = '';
  let errMsg = '';

  try {
    const res = await py.runPythonAsync(code);
    if (res !== undefined && res !== null) {
      lastValStr = String(res);
      if (typeof res.destroy === 'function') res.destroy();
    }
  } catch (err) {
    ok = false;
    errMsg = err && err.message ? String(err.message) : String(err);
  } finally {
    py.runPython(`
sys.stdout, sys.stderr = _rmd_orig_out, _rmd_orig_err
`);
  }

  const stdout = py.runPython('_rmd_stdout_buf.getvalue()');
  const stderr = py.runPython('_rmd_stderr_buf.getvalue()');

  // Extraer cualquier figura abierta de matplotlib en PNG base64
  let images = [];
  try {
    const pyImgs = py.runPython(`
_rmd_imgs = []
if 'matplotlib.pyplot' in sys.modules:
    import base64
    _plt = sys.modules['matplotlib.pyplot']
    for _num in _plt.get_fignums():
        _fig = _plt.figure(_num)
        _buf = io.BytesIO()
        _fig.savefig(_buf, format='png', dpi=130, bbox_inches='tight')
        _rmd_imgs.append('data:image/png;base64,' + base64.b64encode(_buf.getvalue()).decode('ascii'))
    _plt.close('all')
_rmd_imgs
`);
    images = pyImgs.toJs();
    if (typeof pyImgs.destroy === 'function') pyImgs.destroy();
  } catch {
    images = [];
  }

  const finalOut = (stdout || (!images.length && lastValStr ? lastValStr : '')).trimEnd();
  const finalErr = [stderr.trimEnd(), errMsg.trimEnd()].filter(Boolean).join('\n');

  return { ok, stdout: finalOut, stderr: finalErr, images, html: '' };
}

self.onmessage = async (e) => {
  const { id, lang, code } = e.data || {};
  const t0 = performance.now();
  try {
    const result = lang === 'python'
      ? await runPythonChunk(code)
      : await runJsChunk(code);
    self.postMessage({
      type: 'result',
      id,
      result: { ...result, durationMs: Math.round(performance.now() - t0) }
    });
  } catch (err) {
    self.postMessage({
      type: 'result',
      id,
      result: {
        ok: false,
        stdout: '',
        stderr: err && err.message ? String(err.message) : String(err),
        images: [],
        html: '',
        durationMs: Math.round(performance.now() - t0)
      }
    });
  }
};
