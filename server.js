const express = require('express');
const fs = require('node:fs');
const path = require('node:path');
const auth = require('./auth');
const crypto = require('crypto');
const webpush = require('web-push');

const app = express();
const PORT = Number(process.env.PORT || 9000);
const NODE_ENV = process.env.NODE_ENV || 'development';
const ALLOWED_ORIGIN = process.env.ALLOWED_ORIGIN || '';

const PUBLIC_DIR = path.resolve(__dirname, 'public');
const CONTENT_DIR = path.resolve(__dirname, 'content');
const IMAGES_DIR = path.resolve(__dirname, 'images');

const ALLOWED_IMG_EXT = new Set(['.png', '.jpg', '.jpeg', '.gif', '.webp']);
const MAX_IMG_BYTES = 8 * 1024 * 1024; // 8 MB

fs.mkdirSync(CONTENT_DIR, { recursive: true });
fs.mkdirSync(IMAGES_DIR, { recursive: true });

if (process.env.TRUSTED_PROXY) {
  app.set('trust proxy', process.env.TRUSTED_PROXY);
}

// ============================================================================
// 1. Migración automática de archivos legacy a usr_admin (idempotente)
// ============================================================================
function migrateLegacyToAdmin() {
  const adminContent = path.join(CONTENT_DIR, 'usr_admin');
  const adminImages = path.join(IMAGES_DIR, 'usr_admin');
  fs.mkdirSync(adminContent, { recursive: true });
  fs.mkdirSync(adminImages, { recursive: true });

  for (const entry of fs.readdirSync(CONTENT_DIR)) {
    if (entry.startsWith('usr_') || entry.startsWith('.')) continue;
    const src = path.join(CONTENT_DIR, entry);
    const dest = path.join(adminContent, entry);
    if (!fs.existsSync(dest)) {
      fs.renameSync(src, dest);
    }
  }

  for (const entry of fs.readdirSync(IMAGES_DIR)) {
    if (entry.startsWith('usr_') || entry.startsWith('.')) continue;
    const src = path.join(IMAGES_DIR, entry);
    const dest = path.join(adminImages, entry);
    if (!fs.existsSync(dest)) {
      fs.renameSync(src, dest);
    }
  }
}

// ============================================================================
// 2. Cabeceras de seguridad (CSP estricta 'self') y protección CSRF básica
// ============================================================================
app.disable('x-powered-by');

app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('Referrer-Policy', 'no-referrer');

  if (req.path === '/rmd-worker.js') {
    // CSP aislada solo para el Web Worker (JS AsyncFunction + Pyodide WASM desde jsDelivr)
    res.setHeader(
      'Content-Security-Policy',
      [
        "default-src 'none'",
        "script-src 'self' https://cdn.jsdelivr.net 'unsafe-eval' 'wasm-unsafe-eval' blob:",
        "connect-src 'self' https://cdn.jsdelivr.net data: blob:"
      ].join('; ')
    );
    return next();
  }

  res.setHeader(
    'Content-Security-Policy',
    [
      "default-src 'self'",
      "script-src 'self' 'unsafe-inline'",
      "worker-src 'self'",
      "style-src 'self' 'unsafe-inline'",
      "font-src 'self' data:",
      "img-src 'self' data: blob:",
      "connect-src 'self'",
      "frame-ancestors 'self'",
      "base-uri 'self'"
    ].join('; ')
  );
  next();
});


app.use((req, res, next) => {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
  const origin = req.headers.origin;
  if (ALLOWED_ORIGIN && origin && origin !== ALLOWED_ORIGIN) {
    return res.status(403).json({ error: 'Origen no permitido' });
  }
  next();
});

// Rate limiter en memoria para /api/auth/login y /api/auth/register
const authAttempts = new Map();
function rateLimitAuth(req, res, next) {
  const ip = req.ip || 'unknown';
  const now = Date.now();
  const windowMs = 15 * 60 * 1000;
  const maxAttempts = 20;

  const record = authAttempts.get(ip) || { count: 0, resetAt: now + windowMs };
  if (now > record.resetAt) {
    record.count = 0;
    record.resetAt = now + windowMs;
  }
  record.count += 1;
  authAttempts.set(ip, record);

  if (record.count > maxAttempts) {
    return res.status(429).json({ error: 'Demasiados intentos. Espera unos minutos.' });
  }
  next();
}

app.use(express.json({ limit: '1mb' }));
app.use(express.text({ type: 'text/plain', limit: '12mb' }));

// ============================================================================
// 3. Helpers de aislamiento de archivos por usuario (Anti-Path Traversal)
// ============================================================================
function getUserDirs(userId) {
  const safeId = String(userId || '').replace(/[^a-zA-Z0-9_-]/g, '');
  if (!safeId) throw new Error('ID de usuario inválido');
  const contentRoot = path.join(CONTENT_DIR, safeId);
  const imagesRoot = path.join(IMAGES_DIR, safeId);
  const attachmentsRoot = path.join(imagesRoot, '_attachments');
  fs.mkdirSync(contentRoot, { recursive: true });
  fs.mkdirSync(imagesRoot, { recursive: true });
  fs.mkdirSync(attachmentsRoot, { recursive: true });
  return { contentRoot, imagesRoot, attachmentsRoot };
}


function resolveSafeMdPath(userId, relPathRaw) {
  const { contentRoot } = getUserDirs(userId);
  let clean = String(relPathRaw || 'doc.md').replace(/\\/g, '/').replace(/^\/+/, '');
  if (!clean.endsWith('.md')) clean += '.md';
  const resolved = path.resolve(contentRoot, clean);
  if (resolved !== contentRoot && !resolved.startsWith(contentRoot + path.sep)) {
    return null;
  }
  return { resolved, rel: path.relative(contentRoot, resolved).replace(/\\/g, '/') };
}

function resolveSafeImgPath(userId, filenameRaw) {
  const { imagesRoot } = getUserDirs(userId);
  const base = path.basename(String(filenameRaw || ''));
  const ext = path.extname(base).toLowerCase();
  if (!base || !ALLOWED_IMG_EXT.has(ext)) return null;
  const safeName = base.replace(/[^a-zA-Z0-9._-]/g, '_');
  const resolved = path.resolve(imagesRoot, safeName);
  if (!resolved.startsWith(imagesRoot + path.sep)) return null;
  return { resolved, safeName };
}

function extractTags(mdText) {
  const match = mdText.match(/^---\n([\s\S]*?)\n---/);
  if (!match) return [];
  const tagLine = match[1].match(/^tags:\s*\[([^\]]*)\]/m);
  if (!tagLine) return [];
  return tagLine[1]
    .split(',')
    .map((t) => t.trim().replace(/^['"]|['"]$/g, ''))
    .filter(Boolean);
}

function walkMarkdownFiles(dir, baseDir) {
  const results = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name.startsWith('.')) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...walkMarkdownFiles(full, baseDir));
    } else if (entry.isFile() && entry.name.endsWith('.md')) {
      const rel = path.relative(baseDir, full).replace(/\\/g, '/');
      const folder = path.dirname(rel) === '.' ? '' : path.dirname(rel);
      let tags = [];
      try {
        tags = extractTags(fs.readFileSync(full, 'utf8'));
      } catch {}
      results.push({ path: rel, name: entry.name, folder, tags });
    }
  }
  return results;
}

function ensureUserWelcomeDoc(userId, username) {
  const { contentRoot } = getUserDirs(userId);
  const existing = walkMarkdownFiles(contentRoot, contentRoot);
  if (existing.length > 0) return;
  // Mantén aquí la creación de la nota inicial solo para cuentas recién creadas
  const target = path.join(contentRoot, 'bienvenida.md');
  if (!fs.existsSync(target)) {
    fs.writeFileSync(target, `# Bienvenido, ${username}\n\nEmpieza escribiendo aquí o usa **📑 Plantillas**.\n`, 'utf8');
  }
}


// ============================================================================
// 4. Rutas públicas (Auth, PWA icon y estáticos no sensibles)
// ============================================================================
app.post('/api/auth/login', rateLimitAuth, async (req, res) => {
  const { username, password } = req.body || {};
  const user = await auth.loginUser(username, password);
  if (!user) return res.status(401).json({ error: 'Usuario o contraseña incorrectos.' });

  ensureUserWelcomeDoc(user.id, user.username);
  const token = auth.createSession(user);
  auth.setSessionCookie(res, token);
  res.json({ ok: true, user: { username: user.username, role: user.role } });
});

app.post('/api/auth/register', rateLimitAuth, async (req, res) => {
  const { username, password, code } = req.body || {};
  const result = await auth.registerWithInvite(username, password, code);
  if (result.error) return res.status(400).json({ error: result.error });

  ensureUserWelcomeDoc(result.user.id, result.user.username);
  const token = auth.createSession(result.user);
  auth.setSessionCookie(res, token);
  res.json({ ok: true, user: { username: result.user.username, role: result.user.role } });
});

app.post('/api/auth/logout', (req, res) => {
  const session = auth.getSessionFromReq(req);
  if (session) auth.destroySession(session.token);
  auth.clearSessionCookie(res);
  res.json({ ok: true });
});

app.get('/api/auth/me', auth.requireAuth, (req, res) => {
  res.json({ username: req.user.username, role: req.user.role });
});

app.post('/api/auth/password', auth.requireAuth, rateLimitAuth, async (req, res) => {
  const { currentPassword, newPassword } = req.body || {};
  const result = await auth.changePassword(
    req.user.id,
    currentPassword,
    newPassword,
    req.sessionToken
  );
  if (result.error) return res.status(400).json({ error: result.error });
  res.json({ ok: true });
});

app.get('/api/pwa-icon', (req, res) => {
  const size = Math.min(Math.max(parseInt(req.query.size, 10) || 192, 64), 512);
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${size}" height="${size}" viewBox="0 0 100 100"><rect width="100" height="100" rx="22" fill="#16171b"/><circle cx="30" cy="50" r="10" fill="#7c6cf6"/><circle cx="72" cy="30" r="8" fill="#34d399"/><circle cx="72" cy="70" r="8" fill="#38bdf8"/><path d="M39 46 L65 33 M39 54 L65 67" stroke="#e4e6eb" stroke-width="5" stroke-linecap="round"/></svg>`;
  res.type('image/svg+xml').send(svg);
});

app.get('/favicon.ico', (req, res) => res.redirect(302, '/api/pwa-icon?size=64'));


// Proteger explícitamente la app principal antes de servir public/
app.get(['/', '/index.html'], auth.requireAuth, (req, res) => {
  res.sendFile(path.join(PUBLIC_DIR, 'index.html'));
});

app.use(express.static(PUBLIC_DIR, { index: false }));

// ============================================================================
// 5. Rutas de Administración (Códigos de invitación)
// ============================================================================
app.get('/api/admin/invites', auth.requireAuth, auth.requireAdmin, (req, res) => {
  res.json(auth.listInvites());
});

app.post('/api/admin/invites', auth.requireAuth, auth.requireAdmin, (req, res) => {
  const note = (req.body && req.body.note) || '';
  const invite = auth.createInvite(req.user.username, note);
  res.json(invite);
});

// --- Guía de demostración y Mapa-Índice dinámico del sistema de archivos ---
function ensureDemoGuide(contentRoot) {
  const guidePath = path.join(contentRoot, 'guia-mdmap.md');
  if (fs.existsSync(guidePath)) return;

  const demoContent = `---
markmap:
  colorDepth: 2
---
# Guía rápida de mdmap

## 1. Jerarquía y Anexos
- Cada encabezado (\`#\`, \`##\`, \`###\`) y cada viñeta crea una rama del mapa.
- El texto normal escrito debajo de un nodo se convierte en un **anexo** accesible desde un punto gris:
  Este párrafo aparece oculto tras el punto gris en Markmap v1 y como texto corrido en la vista Documento (Knit) y PDF.

## 2. Fórmulas Matemáticas (KaTeX)
- En línea: la equivalencia masa-energía es $E = mc^2$.
- En bloque:
$$\\int_{-\\infty}^{\\infty} e^{-x^2}\\,dx = \\sqrt{\\pi}$$

## 3. Agenda Global y Tareas
- [ ] Revisar pendientes de la semana @22-12-2026 10:00
- [ ] Entrega de proyecto @28-12-2026
- En el mapa y en Knit verás iconos discretos; en el **PDF** desaparecen por completo.

## 4. Tablas y Bloques de Código
| Vista | Uso principal |
| :--- | :--- |
| **Mapa** | Estructura visual, nodos plegables y presentación con Modo Foco |
| **Documento** | Lectura estilo RStudio Knit con índice lateral y exportación PDF |

\`\`\`javascript
// Los bloques de código respetan símbolos como $ o @ sin alterarlos
const saludo = "Hola mdmap @2026";
\`\`\`
`;
  fs.writeFileSync(guidePath, demoContent, 'utf8');
}

function buildDirectoryIndexMarkdown(baseDir, currentDir = baseDir, depth = 1) {
  let entries;
  try {
    entries = fs.readdirSync(currentDir, { withFileTypes: true });
  } catch {
    return [];
  }

  const dirs = entries
    .filter(e => e.isDirectory() && !e.name.startsWith('.'))
    .sort((a, b) => a.name.localeCompare(b.name, 'es'));

  const files = entries
    .filter(e => e.isFile() && /\.md$/i.test(e.name) && !e.name.startsWith('.'))
    .sort((a, b) => a.name.localeCompare(b.name, 'es'));

  const lines = [];
  // Hasta depth 6, el contenedor padre es un encabezado (#..######):
  // los archivos van SIN sangría para no activar bloques de código (4 espacios).
  // A partir de depth 7, el padre es una viñeta "- 📁" y se anidan con 2 espacios por nivel.
  const itemIndent = depth <= 6 ? '' : '  '.repeat(depth - 6);

  for (const f of files) {
    const rel = path.relative(baseDir, path.join(currentDir, f.name)).split(path.sep).join('/');
    const label = f.name.replace(/\.md$/i, '').replace(/([\[\]])/g, '\\$1');
    lines.push(`${itemIndent}- 📄 [${label}](?file=${encodeURIComponent(rel)})`);
  }

  for (const d of dirs) {
    const subDir = path.join(currentDir, d.name);
    const subLines = buildDirectoryIndexMarkdown(baseDir, subDir, depth + 1);
    if (!subLines.length) continue;

    if (depth <= 5) {
      const hashes = '#'.repeat(depth + 1);
      lines.push(`${hashes} 📁 ${d.name}`);
    } else {
      lines.push(`${itemIndent}- 📁 **${d.name}**`);
    }
    lines.push(...subLines);
  }

  return lines;
}


app.get('/api/index-map', auth.requireAuth, (req, res) => {
  try {
    const { contentRoot } = getUserDirs(req.user.id);
    ensureUserWelcomeDoc(req.user.id, req.user.username);
    ensureDemoGuide(contentRoot);
    const bodyLines = buildDirectoryIndexMarkdown(contentRoot);
    const md = [
      '---',
      'markmap:',
      '  colorDepth: 2',
      '---',
      '# 🗂️ Mapa de Archivos',
      ...(bodyLines.length ? bodyLines : ['- *(Sin notas todavía)*'])
    ].join('\n');
    res.type('text/markdown; charset=utf-8').send(md);
  } catch (err) {
    res.status(500).send('Error al generar el mapa de archivos');
  }
});

// ============================================================================
// 6. API de Notas e Imágenes (100% aislada por req.user.id)
// ============================================================================
app.get('/api/files', auth.requireAuth, (req, res) => {
  const { contentRoot } = getUserDirs(req.user.id);
  ensureUserWelcomeDoc(req.user.id, req.user.username);
  ensureDemoGuide(contentRoot);
  const files = walkMarkdownFiles(contentRoot, contentRoot);
  res.json(files);
});

function foldSpanishAccents(str) {
  return String(str).replace(/[ÁÀÄÂáàäâÉÈËÊéèëêÍÌÏÎíìïîÓÒÖÔóòöôÚÙÜÛúùüû]/g, ch => ({
    Á: 'A', À: 'A', Ä: 'A', Â: 'A', á: 'a', à: 'a', ä: 'a', â: 'a',
    É: 'E', È: 'E', Ë: 'E', Ê: 'E', é: 'e', è: 'e', ë: 'e', ê: 'e',
    Í: 'I', Ì: 'I', Ï: 'I', Î: 'I', í: 'i', ì: 'i', ï: 'i', î: 'i',
    Ó: 'O', Ò: 'O', Ö: 'O', Ô: 'O', ó: 'o', ò: 'o', ö: 'o', ô: 'o',
    Ú: 'U', Ù: 'U', Ü: 'U', Û: 'U', ú: 'u', ù: 'u', ü: 'u', û: 'u'
  }[ch] || ch));
}

function isSearchWordChar(ch) {
  return Boolean(ch && /[\p{L}\p{N}_]/u.test(ch));
}

app.get('/api/search', auth.requireAuth, (req, res) => {
  try {
    const rawQuery = String(req.query.q || '').trim().slice(0, 120);
    if (rawQuery.length < 2) {
      return res.json({ query: rawQuery, totalMatches: 0, totalFiles: 0, truncated: false, results: [] });
    }

    const caseSensitive = req.query.case === '1';
    const wholeWord = req.query.whole === '1';
    const normalize = (s) => caseSensitive ? s : foldSpanishAccents(s).toLowerCase();
    const needle = normalize(rawQuery);
    const needleLen = needle.length;

    const { contentRoot } = getUserDirs(req.user.id);
    const rootResolved = path.resolve(contentRoot);
    const rawFiles = walkMarkdownFiles(contentRoot, contentRoot);

    const MAX_PER_FILE = 30;
    const MAX_TOTAL = 200;
    const results = [];
    let totalMatches = 0;
    let truncated = false;

    for (const entry of rawFiles) {
      if (totalMatches >= MAX_TOTAL) {
        truncated = true;
        break;
      }

      const relPath = typeof entry === 'string' ? entry : entry.path;
      if (!relPath) continue;

      const absPath = path.resolve(rootResolved, relPath);
      if (!absPath.startsWith(rootResolved + path.sep) && absPath !== rootResolved) continue;

      let content;
      try {
        content = fs.readFileSync(absPath, 'utf8');
      } catch {
        continue;
      }

      const lines = content.split(/\r?\n/);
      const fileMatches = [];

      for (let lineIdx = 0; lineIdx < lines.length; lineIdx++) {
        if (fileMatches.length >= MAX_PER_FILE || totalMatches >= MAX_TOTAL) {
          truncated = true;
          break;
        }

        const rawLine = lines[lineIdx];
        if (!rawLine || rawLine.length < needleLen) continue;

        const haystack = normalize(rawLine);
        const hits = [];
        let from = 0;

        while (from <= haystack.length - needleLen) {
          const idx = haystack.indexOf(needle, from);
          if (idx === -1) break;

          const end = idx + needleLen;
          const okWord = !wholeWord || (!isSearchWordChar(haystack[idx - 1]) && !isSearchWordChar(haystack[end]));
          if (okWord) {
            hits.push([idx, end]);
            from = end;
          } else {
            from = idx + 1;
          }
        }

        if (!hits.length) continue;

        // Ventana de contexto compacta manteniendo offsets exactos para resaltado
        const leadSpaces = (rawLine.match(/^[\t ]*/) || [''])[0].length;
        const sliceStart = Math.max(leadSpaces, hits[0][0] - 42);
        const sliceEnd = Math.min(rawLine.length, sliceStart + 150);
        const hasPrefix = sliceStart > leadSpaces;
        const hasSuffix = sliceEnd < rawLine.length;
        const prefix = hasPrefix ? '…' : '';
        const suffix = hasSuffix ? '…' : '';
        const offset = prefix.length - sliceStart;
        const bodyEnd = prefix.length + (sliceEnd - sliceStart);

        const ranges = [];
        for (const [s, e] of hits) {
          if (e <= sliceStart || s >= sliceEnd) continue;
          const rs = Math.max(prefix.length, s + offset);
          const re = Math.min(bodyEnd, e + offset);
          if (re > rs) ranges.push([rs, re]);
        }

        fileMatches.push({
          line: lineIdx,
          snippet: prefix + rawLine.slice(sliceStart, sliceEnd) + suffix,
          ranges
        });
        totalMatches++;
      }

      if (fileMatches.length) {
        results.push({ file: relPath, matches: fileMatches });
      }
    }

    res.json({
      query: rawQuery,
      totalMatches,
      totalFiles: results.length,
      truncated,
      results
    });
  } catch (err) {
    res.status(500).json({ error: 'Error al buscar en los documentos' });
  }
});

function normalizeHeadingKey(str) {
  return foldSpanishAccents(String(str || ''))
    .replace(/^[^\p{L}\p{N}]+/u, '')
    .replace(/\s+/g, ' ')
    .trim()
    .toLowerCase();
}

function resolveTransferTargetPath(contentRoot, rawTarget) {
  let clean = String(rawTarget || '')
    .trim()
    .replace(/\\/g, '/')
    .replace(/^\/+/, '');
  if (!clean) return null;

  const segments = clean.split('/').filter(Boolean);
  if (!segments.length || segments.some(s => s === '.' || s === '..')) return null;

  let rel = segments.join('/');
  if (!/\.md$/i.test(rel)) rel += '.md';

  const existing = walkMarkdownFiles(contentRoot, contentRoot)
    .map(item => (typeof item === 'string' ? item : item.path))
    .filter(Boolean);

  const relNorm = foldSpanishAccents(rel).toLowerCase();
  const exactMatch = existing.find(p => foldSpanishAccents(p).toLowerCase() === relNorm);
  if (exactMatch) return exactMatch;

  // Si no se indicó carpeta, buscar coincidencia por nombre de archivo en todo el árbol
  if (!rel.includes('/')) {
    const baseMatch = existing.find(p => foldSpanishAccents(path.basename(p)).toLowerCase() === relNorm);
    if (baseMatch) return baseMatch;
  }

  return rel;
}

function insertBlockIntoMarkdown(content, columnName, blockLines) {
  const cleanBlock = blockLines.map(l => String(l).replace(/\r$/, ''));
  const normalized = String(content || '').replace(/\r\n/g, '\n');

  if (!columnName) {
    const trimmedEnd = normalized.replace(/\n+$/, '');
    const sep = trimmedEnd.length ? '\n' : '';
    return `${trimmedEnd}${sep}${cleanBlock.join('\n')}\n`;
  }

  const lines = normalized.length ? normalized.split('\n') : [];
  const targetKey = normalizeHeadingKey(columnName);

  // Omitir frontmatter YAML inicial
  let startRow = 0;
  if (lines.length && lines[0].trim() === '---') {
    for (let j = 1; j < lines.length; j++) {
      if (lines[j].trim() === '---') {
        startRow = j + 1;
        break;
      }
    }
  }

  // Buscar columnas ## fuera de bloques de código
  const headings = [];
  let inFence = false;
  let fenceMark = '';
  for (let i = startRow; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    const fm = trimmed.match(/^(```|~~~)/);
    if (fm) {
      if (!inFence) { inFence = true; fenceMark = fm[1]; }
      else if (fm[1] === fenceMark) { inFence = false; fenceMark = ''; }
      continue;
    }
    if (inFence) continue;
    const h = lines[i].match(/^(#{1,6})\s+(.+)$/);
    if (h) {
      headings.push({
        line: i,
        level: h[1].length,
        title: h[2].trim(),
        key: normalizeHeadingKey(h[2])
      });
    }
  }

  const h2s = headings.filter(h => h.level === 2);
  let matched = h2s.find(h => h.key === targetKey);
  if (!matched && targetKey) {
    matched = h2s.find(h => h.key.includes(targetKey));
  }

  if (!matched) {
    const trimmedEnd = normalized.replace(/\n+$/, '');
    const sep = trimmedEnd.length ? '\n\n' : '';
    return `${trimmedEnd}${sep}## ${columnName.trim()}\n${cleanBlock.join('\n')}\n`;
  }

  // Localizar el final de la sección (antes del siguiente # o ##)
  const nextSection = headings.find(h => h.line > matched.line && h.level <= 2);
  const sectionEnd = nextSection ? nextSection.line - 1 : lines.length - 1;

  let insertAt = matched.line + 1;
  for (let i = sectionEnd; i > matched.line; i--) {
    if (lines[i].trim() !== '') {
      insertAt = i + 1;
      break;
    }
  }

  lines.splice(insertAt, 0, ...cleanBlock);
  return lines.join('\n').replace(/\n*$/, '\n');
}

app.post('/api/transfer', auth.requireAuth, (req, res) => {
  try {
    const sourceFile = String(req.body?.sourceFile || '').trim();
    const items = Array.isArray(req.body?.items) ? req.body.items : [];
    if (!items.length) {
      return res.status(400).json({ error: 'No hay acciones pendientes para volcar.' });
    }

    const { contentRoot } = getUserDirs(req.user.id);
    const rootResolved = path.resolve(contentRoot);
    const results = [];

    for (const item of items) {
      const targetRel = resolveTransferTargetPath(contentRoot, item.targetFile);
      if (!targetRel) {
        results.push({ id: item.id, ok: false, error: 'Archivo destino no válido' });
        continue;
      }
      if (sourceFile && foldSpanishAccents(targetRel).toLowerCase() === foldSpanishAccents(sourceFile).toLowerCase()) {
        results.push({ id: item.id, ok: false, error: 'El destino coincide con la nota actual' });
        continue;
      }

      const absTarget = path.resolve(rootResolved, targetRel);
      if (!absTarget.startsWith(rootResolved + path.sep)) {
        results.push({ id: item.id, ok: false, error: 'Ruta fuera del directorio del usuario' });
        continue;
      }

      const blockLines = Array.isArray(item.lines) ? item.lines.filter(l => typeof l === 'string') : [];
      if (!blockLines.length) {
        results.push({ id: item.id, ok: false, error: 'Bloque vacío' });
        continue;
      }

      fs.mkdirSync(path.dirname(absTarget), { recursive: true });
      let currentContent = '';
      if (fs.existsSync(absTarget)) {
        currentContent = fs.readFileSync(absTarget, 'utf8');
      } else {
        const title = path.basename(targetRel, path.extname(targetRel));
        currentContent = `# ${title}\n`;
      }

      const columnName = String(item.column || '').trim();
      const updated = insertBlockIntoMarkdown(currentContent, columnName, blockLines);
      fs.writeFileSync(absTarget, updated, 'utf8');

      results.push({
        id: item.id,
        ok: true,
        targetFile: targetRel,
        column: columnName
      });
    }

    res.json({
      transferred: results.filter(r => r.ok).length,
      results
    });
  } catch (err) {
    res.status(500).json({ error: 'Error al volcar acciones entre archivos' });
  }
});


app.get('/api/content', auth.requireAuth, (req, res) => {
  const target = resolveSafeMdPath(req.user.id, req.query.file || 'doc.md');
  if (!target) return res.status(400).send('Ruta inválida');
  if (!fs.existsSync(target.resolved)) {
    if (target.rel === 'doc.md') {
      ensureUserWelcomeDoc(req.user.id, req.user.username);
    } else {
      return res.status(404).send('Archivo no encontrado');
    }
  }
  res.type('text/plain; charset=utf-8').send(fs.readFileSync(target.resolved, 'utf8'));
});

app.post('/api/content', auth.requireAuth, (req, res) => {
  const target = resolveSafeMdPath(req.user.id, req.query.file);
  if (!target) return res.status(400).send('Ruta inválida');
  fs.mkdirSync(path.dirname(target.resolved), { recursive: true });
  fs.writeFileSync(target.resolved, typeof req.body === 'string' ? req.body : '', 'utf8');
  res.send('OK');
});

app.delete('/api/content', auth.requireAuth, (req, res) => {
  const target = resolveSafeMdPath(req.user.id, req.query.file);
  if (!target || target.rel === 'doc.md') return res.status(400).send('No permitido');
  if (fs.existsSync(target.resolved)) fs.unlinkSync(target.resolved);
  res.send('OK');
});

app.post('/api/rename', auth.requireAuth, (req, res) => {
  const oldTarget = resolveSafeMdPath(req.user.id, req.query.old);
  const newTarget = resolveSafeMdPath(req.user.id, req.query.new);
  if (!oldTarget || !newTarget || oldTarget.rel === 'doc.md') {
    return res.status(400).send('Ruta inválida');
  }
  if (!fs.existsSync(oldTarget.resolved)) return res.status(404).send('No encontrado');
  fs.mkdirSync(path.dirname(newTarget.resolved), { recursive: true });
  fs.renameSync(oldTarget.resolved, newTarget.resolved);
  res.type('text/plain').send(newTarget.rel);
});

app.get('/api/images', auth.requireAuth, (req, res) => {
  const { imagesRoot } = getUserDirs(req.user.id);
  const imgs = fs.readdirSync(imagesRoot).filter((f) => ALLOWED_IMG_EXT.has(path.extname(f).toLowerCase()));
  res.json(imgs);
});

app.post('/api/images', auth.requireAuth, (req, res) => {
  const target = resolveSafeImgPath(req.user.id, req.query.name);
  if (!target) return res.status(400).send('Nombre o extensión de imagen no permitida');

  const dataUri = typeof req.body === 'string' ? req.body : '';
  const match = dataUri.match(/^data:image\/(png|jpeg|jpg|gif|webp);base64,([A-Za-z0-9+/=]+)$/);
  if (!match) return res.status(400).send('Formato Data URI inválido');

  const buf = Buffer.from(match[2], 'base64');
  if (buf.length > MAX_IMG_BYTES) return res.status(413).send('Imagen demasiado grande');

  fs.writeFileSync(target.resolved, buf);
  res.type('text/plain').send(target.safeName);
});

// ============================================================================
// 6b. API de Archivos Adjuntos (25 MB máx., aislado por usuario en _attachments)
// ============================================================================
const MAX_ATT_BYTES = 25 * 1024 * 1024; // 25 MB
const ALLOWED_ATT_EXT = new Set([
  // Documentos y datos
  '.pdf', '.doc', '.docx', '.odt', '.rtf', '.txt', '.md', '.csv', '.tsv',
  '.xls', '.xlsx', '.ods', '.ppt', '.pptx', '.odp', '.epub', '.tex', '.bib',
  '.json', '.xml', '.yaml', '.yml', '.ics', '.kml', '.gpx',
  // Imágenes (enlazables como archivo)
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.svg',
  // Audio y vídeo
  '.mp3', '.wav', '.ogg', '.m4a', '.flac', '.mp4', '.webm', '.mov',
  // Comprimidos
  '.zip', '.7z', '.tar', '.gz', '.rar'
]);
// Tipos seguros para abrir inline; el resto (.svg, .xml, .json, etc.) fuerza descarga
const INLINE_ATT_EXT = new Set([
  '.pdf', '.png', '.jpg', '.jpeg', '.gif', '.webp',
  '.mp3', '.wav', '.ogg', '.m4a', '.flac', '.mp4', '.webm'
]);

function sanitizeAttachmentName(rawName) {
  const base = path.basename(String(rawName || '')).trim();
  if (!base) return null;
  const ext = path.extname(base).toLowerCase();
  if (!ext || !ALLOWED_ATT_EXT.has(ext)) return null;
  const stemRaw = base.slice(0, base.length - ext.length);
  const stemClean = foldSpanishAccents(stemRaw)
    .replace(/ñ/g, 'n').replace(/Ñ/g, 'N')
    .replace(/[^a-zA-Z0-9._-]+/g, '_')
    .replace(/_+/g, '_')
    .replace(/^[._-]+|[._-]+$/g, '')
    .slice(0, 100);
  return `${stemClean || 'archivo'}${ext}`;
}

function resolveUniqueAttachmentTarget(userId, rawName) {
  const { attachmentsRoot } = getUserDirs(userId);
  const cleanName = sanitizeAttachmentName(rawName);
  if (!cleanName) return null;

  const ext = path.extname(cleanName).toLowerCase();
  const stem = cleanName.slice(0, cleanName.length - ext.length);
  let safeName = cleanName;
  let counter = 2;
  while (fs.existsSync(path.join(attachmentsRoot, safeName))) {
    safeName = `${stem}-${counter}${ext}`;
    counter++;
  }

  const resolved = path.resolve(attachmentsRoot, safeName);
  if (!resolved.startsWith(attachmentsRoot + path.sep)) return null;
  return { resolved, safeName, ext };
}

function resolveExistingAttachment(userId, rawName) {
  const { attachmentsRoot } = getUserDirs(userId);
  const base = path.basename(String(rawName || ''));
  if (!base || !/^[a-zA-Z0-9._-]+$/.test(base)) return null;
  const ext = path.extname(base).toLowerCase();
  if (!ALLOWED_ATT_EXT.has(ext)) return null;
  const resolved = path.resolve(attachmentsRoot, base);
  if (!resolved.startsWith(attachmentsRoot + path.sep)) return null;
  return { resolved, safeName: base, ext };
}

app.get('/api/attachments', auth.requireAuth, (req, res) => {
  try {
    const { attachmentsRoot } = getUserDirs(req.user.id);
    const list = fs.readdirSync(attachmentsRoot)
      .filter((f) => {
        if (f.startsWith('.tmp-')) return false;
        const ext = path.extname(f).toLowerCase();
        return ALLOWED_ATT_EXT.has(ext);
      })
      .map((name) => {
        const stat = fs.statSync(path.join(attachmentsRoot, name));
        if (!stat.isFile()) return null;
        const ext = path.extname(name).toLowerCase();
        return {
          name,
          size: stat.size,
          mtime: stat.mtimeMs,
          ext,
          isPdf: ext === '.pdf',
          url: `/api/attachments/${encodeURIComponent(name)}`
        };
      })
      .filter(Boolean)
      .sort((a, b) => b.mtime - a.mtime);
    res.json(list);
  } catch (err) {
    res.status(500).json({ error: 'Error al listar adjuntos' });
  }
});

app.post('/api/attachments', auth.requireAuth, (req, res) => {
  const target = resolveUniqueAttachmentTarget(req.user.id, req.query.name);
  if (!target) {
    return res.status(400).json({ error: 'Nombre o extensión de archivo no permitida' });
  }

  const contentType = String(req.headers['content-type'] || '').toLowerCase();
  if (contentType.startsWith('text/plain') || contentType.startsWith('application/json')) {
    return res.status(415).json({ error: 'Envía el archivo como application/octet-stream' });
  }

  const declaredLen = Number(req.headers['content-length'] || 0);
  if (declaredLen > MAX_ATT_BYTES) {
    return res.status(413).json({ error: 'El archivo supera el límite de 25 MB' });
  }

  const { attachmentsRoot } = getUserDirs(req.user.id);
  const tmpName = `.tmp-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
  const tmpPath = path.join(attachmentsRoot, tmpName);
  const ws = fs.createWriteStream(tmpPath);

  let received = 0;
  let done = false;

  const cleanupTmp = () => {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {}
  };

  const fail = (status, msg) => {
    if (done) return;
    done = true;
    try { ws.destroy(); } catch {}
    cleanupTmp();
    res.status(status).json({ error: msg });
  };

  ws.on('error', () => fail(500, 'No se pudo guardar el archivo en disco'));
  req.on('error', () => fail(400, 'Transmisión interrumpida'));
  req.on('aborted', () => fail(400, 'Subida cancelada'));

  req.on('data', (chunk) => {
    if (done) return;
    received += chunk.length;
    if (received > MAX_ATT_BYTES) {
      fail(413, 'El archivo supera el límite de 25 MB');
      try { req.destroy(); } catch {}
      return;
    }
    if (!ws.write(chunk)) {
      req.pause();
      ws.once('drain', () => { if (!done) req.resume(); });
    }
  });

  req.on('end', () => {
    if (done) return;
    ws.end(() => {
      if (done) return;
      if (received === 0) {
        fail(400, 'El archivo está vacío');
        return;
      }
      try {
        fs.renameSync(tmpPath, target.resolved);
        done = true;
        res.json({
          name: target.safeName,
          size: received,
          ext: target.ext,
          isPdf: target.ext === '.pdf',
          url: `/api/attachments/${encodeURIComponent(target.safeName)}`
        });
      } catch {
        fail(500, 'Error al finalizar el guardado del archivo');
      }
    });
  });
});

app.get('/api/attachments/:name', auth.requireAuth, (req, res) => {
  const target = resolveExistingAttachment(req.user.id, req.params.name);
  if (!target || !fs.existsSync(target.resolved)) {
    return res.status(404).send('Adjunto no encontrado');
  }

  const forceDownload = req.query.dl === '1';
  const serveInline = !forceDownload && INLINE_ATT_EXT.has(target.ext);

  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Cache-Control', 'private, max-age=300');
  res.setHeader(
    'Content-Disposition',
    `${serveInline ? 'inline' : 'attachment'}; filename="${target.safeName}"`
  );
  res.sendFile(target.resolved);
});

app.delete('/api/attachments/:name', auth.requireAuth, (req, res) => {
  const target = resolveExistingAttachment(req.user.id, req.params.name);
  if (!target || !fs.existsSync(target.resolved)) {
    return res.status(404).json({ error: 'Adjunto no encontrado' });
  }
  try {
    fs.unlinkSync(target.resolved);
    res.json({ ok: true, name: target.safeName });
  } catch {
    res.status(500).json({ error: 'No se pudo eliminar el adjunto' });
  }
});

// ============================================================================
// 6c. API de Importación de Archivos y Carpetas Markdown (aislado por usuario)
// ============================================================================
const MAX_IMPORT_BYTES = 10 * 1024 * 1024; // 10 MB por archivo Markdown
const MAX_IMPORT_DEPTH = 12;
const ALLOWED_IMPORT_EXT = new Set(['.md', '.markdown']);

function sanitizeImportRelPath(rawPath) {
  const normalized = String(rawPath || '').replace(/\\/g, '/').replace(/^\/+/, '');
  if (!normalized) return null;

  const rawSegments = normalized.split('/').filter(Boolean);
  if (!rawSegments.length || rawSegments.length > MAX_IMPORT_DEPTH) return null;

  const cleanSegments = [];
  for (let i = 0; i < rawSegments.length; i++) {
    let seg = rawSegments[i]
      .replace(/[\x00-\x1f<>:"|?*]/g, '_')
      .trim()
      .replace(/\s+/g, ' ');

    if (!seg || seg === '.' || seg === '..' || seg.startsWith('.')) return null;

    if (i === rawSegments.length - 1) {
      const ext = path.extname(seg).toLowerCase();
      if (!ALLOWED_IMPORT_EXT.has(ext)) return null;
      const stem = seg.slice(0, seg.length - ext.length).replace(/\.+$/, '').trim();
      if (!stem) return null;
      seg = `${stem}.md`;
    } else {
      seg = seg.replace(/\.+$/, '').trim();
      if (!seg) return null;
    }

    cleanSegments.push(seg);
  }

  return cleanSegments.join('/');
}

function resolveImportTarget(userId, rawPath, conflictMode = 'rename') {
  const { contentRoot } = getUserDirs(userId);
  const rootResolved = path.resolve(contentRoot);
  const cleanRel = sanitizeImportRelPath(rawPath);
  if (!cleanRel) return null;

  let finalRel = cleanRel;
  let resolved = path.resolve(rootResolved, finalRel);
  if (!resolved.startsWith(rootResolved + path.sep)) return null;

  const exists = fs.existsSync(resolved);
  if (exists && conflictMode === 'rename') {
    const dir = path.posix.dirname(cleanRel);
    const base = path.posix.basename(cleanRel, '.md');
    let counter = 2;
    do {
      const candidateName = `${base}-${counter}.md`;
      finalRel = dir === '.' ? candidateName : `${dir}/${candidateName}`;
      resolved = path.resolve(rootResolved, finalRel);
      counter++;
    } while (fs.existsSync(resolved) && counter < 10000);
    if (!resolved.startsWith(rootResolved + path.sep)) return null;
  }

  return { resolved, cleanRel, finalRel, exists };
}

app.post('/api/import', auth.requireAuth, (req, res) => {
  const conflictRaw = String(req.query.conflict || 'rename').toLowerCase();
  const conflictMode = ['rename', 'overwrite', 'skip'].includes(conflictRaw) ? conflictRaw : 'rename';

  const contentType = String(req.headers['content-type'] || '').toLowerCase();
  if (contentType.startsWith('text/plain') || contentType.startsWith('application/json')) {
    return res.status(415).json({ error: 'Envía el archivo como application/octet-stream' });
  }

  const target = resolveImportTarget(req.user.id, req.query.path, conflictMode);
  if (!target) {
    req.resume();
    return res.status(400).json({ error: 'Ruta o extensión no válida (solo .md o .markdown sin archivos ocultos)' });
  }

  if (target.exists && conflictMode === 'skip') {
    req.resume();
    return res.json({
      ok: true,
      path: target.cleanRel,
      renamed: false,
      skipped: true,
      overwritten: false,
      size: 0
    });
  }

  const declaredLen = Number(req.headers['content-length'] || 0);
  if (declaredLen > MAX_IMPORT_BYTES) {
    req.resume();
    return res.status(413).json({ error: 'El archivo Markdown supera el límite de 10 MB' });
  }

  const chunks = [];
  let received = 0;
  let done = false;

  const fail = (status, msg) => {
    if (done) return;
    done = true;
    res.status(status).json({ error: msg });
  };

  req.on('error', () => fail(400, 'Transmisión interrumpida'));
  req.on('aborted', () => fail(400, 'Subida cancelada'));

  req.on('data', (chunk) => {
    if (done) return;
    received += chunk.length;
    if (received > MAX_IMPORT_BYTES) {
      fail(413, 'El archivo Markdown supera el límite de 10 MB');
      try { req.destroy(); } catch {}
      return;
    }
    chunks.push(chunk);
  });

  req.on('end', () => {
    if (done) return;
    try {
      const buf = Buffer.concat(chunks);
      if (buf.includes(0)) {
        return fail(400, 'El archivo parece binario y no Markdown de texto');
      }
      fs.mkdirSync(path.dirname(target.resolved), { recursive: true });
      fs.writeFileSync(target.resolved, buf);
      done = true;
      res.json({
        ok: true,
        path: target.finalRel,
        renamed: target.finalRel !== target.cleanRel,
        skipped: false,
        overwritten: target.exists && conflictMode === 'overwrite',
        size: buf.length
      });
    } catch {
      fail(500, 'No se pudo guardar el archivo importado');
    }
  });
});


// Ruta protegida para servir imágenes únicamente del usuario autenticado
app.get('/images/:filename', auth.requireAuth, (req, res) => {
  const target = resolveSafeImgPath(req.user.id, req.params.filename);
  if (!target || !fs.existsSync(target.resolved)) return res.status(404).send('No encontrada');
  res.sendFile(target.resolved);
});

// --- Agenda global: extraer fechas de todas las notas .md del usuario ---
const AGENDA_DATE_RE = /@(\d{2}-\d{2}-\d{4}|\d{4}-\d{2}-\d{2})(?:\s+(\d{2}:\d{2})(?:\s*-\s*(\d{2}:\d{2}))?)?(?:\.\.(\d{2}-\d{2}-\d{4}|\d{4}-\d{2}-\d{2})(?:\s+(\d{2}:\d{2}))?)?/g;

function normalizeIsoDate(raw) {
  if (!raw) return '';
  if (/^\d{2}-\d{2}-\d{4}$/.test(raw)) {
    const [dd, mm, yyyy] = raw.split('-');
    return `${yyyy}-${mm}-${dd}`;
  }
  return raw;
}

function diffDaysUtc(startIso, endIso) {
  const [y1, m1, d1] = startIso.split('-').map(Number);
  const [y2, m2, d2] = endIso.split('-').map(Number);
  return Math.round((Date.UTC(y2, m2 - 1, d2) - Date.UTC(y1, m1 - 1, d1)) / 86400000);
}


function diffDaysUtc(startIso, endIso) {
  const [y1, m1, d1] = startIso.split('-').map(Number);
  const [y2, m2, d2] = endIso.split('-').map(Number);
  return Math.round((Date.UTC(y2, m2 - 1, d2) - Date.UTC(y1, m1 - 1, d1)) / 86400000);
}

function parseAgendaFromContent(relPath, content) {
  const events = [];
  const lines = content.split(/\r?\n/);
  let inFrontmatter = false;
  let inCodeFence = false;

  lines.forEach((rawLine, idx) => {
    const trimmed = rawLine.trim();
    if (idx === 0 && trimmed === '---') { inFrontmatter = true; return; }
    if (inFrontmatter) {
      if (trimmed === '---') inFrontmatter = false;
      return;
    }
    if (trimmed.startsWith('```')) { inCodeFence = !inCodeFence; return; }
    if (inCodeFence) return;

    AGENDA_DATE_RE.lastIndex = 0;
    const match = AGENDA_DATE_RE.exec(rawLine);
    if (!match) return;

    let startDate = normalizeIsoDate(match[1]);
    let startTime = match[2] || '';
    const sameDayEndTime = match[3] || '';
    let endDate = match[4] ? normalizeIsoDate(match[4]) : startDate;
    let endTime = match[4] ? (match[5] || '') : sameDayEndTime;

    if (endDate < startDate) {
      [startDate, endDate] = [endDate, startDate];
      [startTime, endTime] = [endTime, startTime];
    }

    const daysTotal = diffDaysUtc(startDate, endDate) + 1;
    const taskMatch = rawLine.match(/^\s*[-*+]\s+\[([ xX])\]\s*/);
    const isTask = Boolean(taskMatch);
    const done = Boolean(taskMatch && taskMatch[1].toLowerCase() === 'x');

    const cleanText = rawLine
      .replace(/^\s*[-*+]\s+\[[ xX]\]\s*/, '')
      .replace(/^\s*(?:#{1,6}|[-*+])\s+/, '')
      .replace(AGENDA_DATE_RE, '')
      .replace(/\s{2,}/g, ' ')
      .trim();

    events.push({
      file: relPath,
      lineIndex: idx,
      date: startDate,
      endDate,
      time: startTime,
      endTime,
      isRange: endDate > startDate,
      daysTotal,
      isTask,
      done,
      text: cleanText || relPath.replace(/\.md$/i, '')
    });
  });

  return events;
}

function walkMdFiles(baseDir, currentDir = baseDir, acc = []) {
  if (!fs.existsSync(currentDir)) return acc;
  for (const entry of fs.readdirSync(currentDir, { withFileTypes: true })) {
    const full = path.join(currentDir, entry.name);
    if (entry.isDirectory()) {
      walkMdFiles(baseDir, full, acc);
    } else if (entry.isFile() && entry.name.endsWith('.md')) {
      const rel = path.relative(baseDir, full).replace(/\\/g, '/');
      acc.push({ full, rel });
    }
  }
  return acc;
}

app.get('/api/agenda', auth.requireAuth, (req, res) => {
  try {
    const { contentRoot } = getUserDirs(req.user.id);
    const files = walkMdFiles(contentRoot);
    const allEvents = [];
    for (const f of files) {
      const text = fs.readFileSync(f.full, 'utf8');
      allEvents.push(...parseAgendaFromContent(f.rel, text));
    }
    allEvents.sort((a, b) => {
      if (a.date !== b.date) return a.date.localeCompare(b.date);
      return (a.time || '99:99').localeCompare(b.time || '99:99');
    });
    res.json(allEvents);
  } catch (err) {
    res.status(500).json({ error: 'Error al generar la agenda' });
  }
});

app.post('/api/agenda/toggle', auth.requireAuth, (req, res) => {
  try {
    const { file, lineIndex, done } = req.body || {};
    if (typeof file !== 'string' || typeof lineIndex !== 'number') {
      return res.status(400).json({ error: 'Parámetros inválidos' });
    }
    const target = resolveSafeMdPath(req.user.id, file);
    if (!target || !fs.existsSync(target.resolved)) {
      return res.status(404).json({ error: 'Archivo no encontrado' });
    }

    const lines = fs.readFileSync(target.resolved, 'utf8').split(/\r?\n/);
    if (lineIndex < 0 || lineIndex >= lines.length) {
      return res.status(400).json({ error: 'Línea fuera de rango' });
    }

    lines[lineIndex] = done
      ? lines[lineIndex].replace(/\[\s\]/, '[x]')
      : lines[lineIndex].replace(/\[[xX]\]/, '[ ]');

    fs.writeFileSync(target.resolved, lines.join('\n'), 'utf8');
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: 'No se pudo actualizar la tarea' });
  }
});

// --- Exportación y Suscripción de Agenda en formato iCalendar (.ics / RFC 5545) ---
const ICS_TOKENS_FILE = path.join(
  typeof DATA_DIR !== 'undefined' ? DATA_DIR : path.join(__dirname, 'data'),
  'ics-tokens.json'
);

function readIcsTokens() {
  try {
    if (!fs.existsSync(ICS_TOKENS_FILE)) return {};
    return JSON.parse(fs.readFileSync(ICS_TOKENS_FILE, 'utf8'));
  } catch {
    return {};
  }
}

function writeIcsTokens(store) {
  fs.mkdirSync(path.dirname(ICS_TOKENS_FILE), { recursive: true });
  fs.writeFileSync(ICS_TOKENS_FILE, JSON.stringify(store, null, 2), 'utf8');
}

function getOrCreateUserIcsToken(userId, contentRoot, rotate = false) {
  const store = readIcsTokens();
  let existing = null;
  for (const [tok, meta] of Object.entries(store)) {
    if (String(meta.userId) === String(userId)) {
      existing = tok;
      if (rotate) delete store[tok];
    }
  }
  if (existing && !rotate) {
    store[existing].contentRoot = contentRoot;
    writeIcsTokens(store);
    return existing;
  }
  const fresh = crypto.randomBytes(24).toString('hex');
  store[fresh] = { userId, contentRoot };
  writeIcsTokens(store);
  return fresh;
}

function findIcsTokenRecord(token) {
  if (!token || token.length < 32) return null;
  const store = readIcsTokens();
  const inBuf = Buffer.from(token, 'utf8');
  for (const [storedTok, meta] of Object.entries(store)) {
    const stBuf = Buffer.from(storedTok, 'utf8');
    if (stBuf.length === inBuf.length && crypto.timingSafeEqual(stBuf, inBuf)) {
      return meta;
    }
  }
  return null;
}

function requireAuthOrIcsToken(req, res, next) {
  const token = typeof req.query.token === 'string' ? req.query.token.trim() : '';
  if (token) {
    const rec = findIcsTokenRecord(token);
    if (!rec) return res.status(401).type('text/plain').send('Token de suscripción inválido');
    req.icsUserId = rec.userId;
    req.icsContentRoot = rec.contentRoot;
    return next();
  }
  return auth.requireAuth(req, res, () => {
    const { contentRoot } = getUserDirs(req.user.id);
    req.icsUserId = req.user.id;
    req.icsContentRoot = contentRoot;
    next();
  });
}

function escapeIcsText(str) {
  return String(str || '')
    .replace(/\\/g, '\\\\')
    .replace(/\r?\n/g, '\\n')
    .replace(/;/g, '\\;')
    .replace(/,/g, '\\,');
}

function foldIcsLine(line) {
  const chunks = [];
  let current = '';
  let bytes = 0;
  for (const ch of line) {
    const chBytes = Buffer.byteLength(ch, 'utf8');
    const limit = chunks.length === 0 ? 75 : 74;
    if (bytes + chBytes > limit) {
      chunks.push(current);
      current = ch;
      bytes = chBytes;
    } else {
      current += ch;
      bytes += chBytes;
    }
  }
  if (current) chunks.push(current);
  return chunks.join('\r\n ');
}

function addDaysIso(iso, days) {
  const [y, m, d] = iso.split('-').map(Number);
  return new Date(Date.UTC(y, m - 1, d + days)).toISOString().slice(0, 10);
}

function addMinutesToLocal(isoDate, hhmm, minutesToAdd) {
  const [y, m, d] = isoDate.split('-').map(Number);
  const [hh, mm] = hhmm.split(':').map(Number);
  const dt = new Date(Date.UTC(y, m - 1, d, hh, mm + minutesToAdd, 0));
  const yy = dt.getUTCFullYear();
  const mo = String(dt.getUTCMonth() + 1).padStart(2, '0');
  const da = String(dt.getUTCDate()).padStart(2, '0');
  const h2 = String(dt.getUTCHours()).padStart(2, '0');
  const m2 = String(dt.getUTCMinutes()).padStart(2, '0');
  return `${yy}${mo}${da}T${h2}${m2}00`;
}

function buildIcsCalendar(events, userId) {
  const nowStamp = new Date().toISOString().replace(/[-:]/g, '').replace(/\.\d{3}Z$/, 'Z');
  const tz = process.env.TZ || 'Europe/Madrid';
  const lines = [
    'BEGIN:VCALENDAR',
    'VERSION:2.0',
    'PRODID:-//mdmap//Agenda Global//ES',
    'CALSCALE:GREGORIAN',
    'METHOD:PUBLISH',
    'X-WR-CALNAME:mdmap Agenda',
    `X-WR-TIMEZONE:${tz}`,
    'REFRESH-INTERVAL;VALUE=DURATION:PT1H',
    'X-PUBLISHED-TTL:PT1H'
  ];

  for (const ev of events) {
    const startCompact = ev.date.replace(/-/g, '');
    const endDate = ev.endDate || ev.date;
    const endCompact = endDate.replace(/-/g, '');
    const isMulti = endDate > ev.date;
    const hasTime = Boolean(ev.time || ev.endTime);

    const uidHash = crypto
      .createHash('sha1')
      .update(`${userId}|${ev.file}|${ev.date}|${endDate}|${ev.time || ''}|${ev.text}`)
      .digest('hex');

    const prefix = ev.isTask ? (ev.done ? '[✓] ' : '[ ] ') : '';
    const summary = escapeIcsText(prefix + ev.text);
    const desc = escapeIcsText(`Nota: ${ev.file} (línea ${ev.lineIndex + 1})`);

    lines.push('BEGIN:VEVENT');
    lines.push(`UID:${uidHash}@mdmap`);
    lines.push(`DTSTAMP:${nowStamp}`);

    if (!hasTime) {
      // RFC 5545: DTEND en eventos de día completo es exclusivo (+1 día)
      const exclusiveEnd = addDaysIso(endDate, 1).replace(/-/g, '');
      lines.push(`DTSTART;VALUE=DATE:${startCompact}`);
      lines.push(`DTEND;VALUE=DATE:${exclusiveEnd}`);
    } else if (!isMulti) {
      const startTime = ev.time || '09:00';
      const dtStart = `${startCompact}T${startTime.replace(':', '')}00`;
      let dtEnd;
      if (ev.endTime) {
        const endIso = ev.endTime <= startTime ? addDaysIso(ev.date, 1) : ev.date;
        dtEnd = `${endIso.replace(/-/g, '')}T${ev.endTime.replace(':', '')}00`;
      } else {
        dtEnd = addMinutesToLocal(ev.date, startTime, 60);
      }
      lines.push(`DTSTART:${dtStart}`);
      lines.push(`DTEND:${dtEnd}`);
    } else {
      const startTime = ev.time || '09:00';
      const endTime = ev.endTime || '23:59';
      lines.push(`DTSTART:${startCompact}T${startTime.replace(':', '')}00`);
      lines.push(`DTEND:${endCompact}T${endTime.replace(':', '')}00`);
    }

    lines.push(`SUMMARY:${summary}`);
    lines.push(`DESCRIPTION:${desc}`);
    lines.push('STATUS:CONFIRMED');

    // Aviso nativo 15 min antes para eventos con hora y no completados
    if (hasTime && !ev.done) {
      lines.push('BEGIN:VALARM');
      lines.push('ACTION:DISPLAY');
      lines.push(`DESCRIPTION:${summary}`);
      lines.push('TRIGGER:-PT15M');
      lines.push('END:VALARM');
    }

    lines.push('END:VEVENT');
  }

  lines.push('END:VCALENDAR');
  return lines.map(foldIcsLine).join('\r\n') + '\r\n';
}

app.get('/api/agenda/ics-token', auth.requireAuth, (req, res) => {
  try {
    const { contentRoot } = getUserDirs(req.user.id);
    const token = getOrCreateUserIcsToken(req.user.id, contentRoot, false);
    res.json({ token });
  } catch {
    res.status(500).json({ error: 'No se pudo obtener el token .ics' });
  }
});

app.post('/api/agenda/ics-token/rotate', auth.requireAuth, (req, res) => {
  try {
    const { contentRoot } = getUserDirs(req.user.id);
    const token = getOrCreateUserIcsToken(req.user.id, contentRoot, true);
    res.json({ token });
  } catch {
    res.status(500).json({ error: 'No se pudo regenerar el token .ics' });
  }
});

app.get('/api/agenda.ics', requireAuthOrIcsToken, (req, res) => {
  try {
    const hideDone = req.query.hideDone === '1' || req.query.hideDone === 'true';
    const files = walkMdFiles(req.icsContentRoot);
    let allEvents = [];
    for (const f of files) {
      const text = fs.readFileSync(f.full, 'utf8');
      allEvents.push(...parseAgendaFromContent(f.rel, text));
    }
    if (hideDone) {
      allEvents = allEvents.filter(ev => !(ev.isTask && ev.done));
    }
    const ics = buildIcsCalendar(allEvents, req.icsUserId);
    res.setHeader('Content-Type', 'text/calendar; charset=utf-8');
    res.setHeader('Content-Disposition', 'inline; filename="mdmap-agenda.ics"');
    res.setHeader('Cache-Control', 'no-store');
    res.send(ics);
  } catch {
    res.status(500).type('text/plain').send('Error al generar el calendario .ics');
  }
});

// --- Notificaciones Web Push (VAPID) para Agenda Global ---
const PUSH_DATA_DIR = typeof DATA_DIR !== 'undefined' ? DATA_DIR : path.join(__dirname, 'data');
const VAPID_FILE = path.join(PUSH_DATA_DIR, 'vapid-keys.json');
const PUSH_SUBS_FILE = path.join(PUSH_DATA_DIR, 'push-subscriptions.json');
const PUSH_SENT_FILE = path.join(PUSH_DATA_DIR, 'push-sent.json');
const PUSH_TZ = process.env.TZ || 'Europe/Madrid';

function readJsonFile(filePath, fallback) {
  try {
    if (!fs.existsSync(filePath)) return fallback;
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch {
    return fallback;
  }
}

function writeJsonFile(filePath, data) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, JSON.stringify(data, null, 2), 'utf8');
}

function initVapid() {
  let keys = null;
  if (process.env.VAPID_PUBLIC_KEY && process.env.VAPID_PRIVATE_KEY) {
    keys = {
      publicKey: process.env.VAPID_PUBLIC_KEY.trim(),
      privateKey: process.env.VAPID_PRIVATE_KEY.trim()
    };
  } else {
    keys = readJsonFile(VAPID_FILE, null);
    if (!keys || !keys.publicKey || !keys.privateKey) {
      keys = webpush.generateVAPIDKeys();
      writeJsonFile(VAPID_FILE, keys);
    }
  }
  const subject = process.env.VAPID_SUBJECT || 'mailto:agenda@mdmap.app';
  webpush.setVapidDetails(subject, keys.publicKey, keys.privateKey);
  return keys;
}

const VAPID_KEYS = initVapid();

const PUSH_SNOOZE_FILE = path.join(PUSH_DATA_DIR, 'push-snoozes.json');

function signPushActionToken(payloadObj) {
  const data = { ...payloadObj, exp: Date.now() + 48 * 3600 * 1000 };
  const body = Buffer.from(JSON.stringify(data), 'utf8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', VAPID_KEYS.privateKey)
    .update(body)
    .digest('base64url');
  return `${body}.${sig}`;
}

function verifyPushActionToken(token) {
  if (typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [body, sig] = parts;
  const expected = crypto
    .createHmac('sha256', VAPID_KEYS.privateKey)
    .update(body)
    .digest('base64url');
  const sigBuf = Buffer.from(sig, 'utf8');
  const expBuf = Buffer.from(expected, 'utf8');
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }
  try {
    const parsed = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    if (!parsed.exp || Date.now() > parsed.exp) return null;
    return parsed;
  } catch {
    return null;
  }
}

function stripMarkdownForNotification(raw) {
  return String(raw || '')
    .replace(/`([^`]+)`/g, '$1')
    .replace(/!\[([^\]]*)\]\([^)]+\)/g, '$1')
    .replace(/\[([^\]]+)\]\([^)]+\)/g, '$1')
    .replace(
      /==\s*(?:(?:amarillo|yellow|am|verde|green|ve|azul|blue|az|rosa|pink|ro|naranja|orange|na|morado|violeta|purple|mo|rojo|red|rj|gris|gray|grey|gr|#[0-9a-f]{3}(?:[0-9a-f]{3})?)\s*:\s*)?([^=\n]+?)\s*==/gi,
      '$1'
    )
    .replace(/\{\{\s*x\s*:\s*([^}\n]+?)\s*\}\}/gi, '✓ $1')
    .replace(/\{\{\s*([^}\n]+?)\s*\}\}/g, '$1')
    .replace(/\*\*([^*]+)\*\*/g, '$1')
    .replace(/__([^_]+)__/g, '$1')
    .replace(/~~([^~]+)~~/g, '$1')
    .replace(/(^|[^\w])\*([^*\n]+)\*(?!\w)/g, '$1$2')
    .replace(/(^|[^\w])_([^_\n]+)_(?!\w)/g, '$1$2')
    .replace(/\s*>>\+?[^\s]+/g, '')
    .replace(/\s{2,}/g, ' ')
    .trim();
}


function buildPushPayload({ uid, file, lineIndex, text, isTask, timingDesc, tag, titleOverride, bodyOverride, isTest = false }) {
  const actionToken = signPushActionToken({
    uid,
    file: file || '',
    lineIndex: Number.isInteger(lineIndex) ? lineIndex : -1,
    text: text || '',
    isTask: Boolean(isTask),
    timingDesc: timingDesc || '',
    isTest: Boolean(isTest)
  });

  const actions = [];
  if (isTask && !isTest) {
    actions.push({ action: 'done', title: '✓ Marcar hecha' });
  }
  actions.push({ action: 'snooze', title: '⏰ +15 min' });

  const cleanText = stripMarkdownForNotification(text) || String(text || '').trim();
  return {
    title: titleOverride || `📅 ${cleanText}`,
    body: bodyOverride || `${timingDesc} · ${file}`,
    tag,
    file: file || '',
    isTask: Boolean(isTask),
    actionToken,
    actions
  };
}

function findUncheckedTaskLine(lines, lineIndex, text) {
  if (Number.isInteger(lineIndex) && lineIndex >= 0 && lineIndex < lines.length && /\[\s\]/.test(lines[lineIndex])) {
    return lineIndex;
  }
  const needle = String(text || '').trim().slice(0, 32).toLowerCase();
  if (!needle) return -1;
  return lines.findIndex(l => /^\s*[-*+]\s+\[\s\]/.test(l) && l.toLowerCase().includes(needle));
}

function isTaskAlreadyDone(uid, file, lineIndex, text) {
  try {
    const target = resolveSafeMdPath(uid, file);
    if (!target || !fs.existsSync(target.resolved)) return false;
    const lines = fs.readFileSync(target.resolved, 'utf8').split(/\r?\n/);
    if (Number.isInteger(lineIndex) && lineIndex >= 0 && lineIndex < lines.length && /\[[xX]\]/.test(lines[lineIndex])) {
      return true;
    }
    const needle = String(text || '').trim().slice(0, 32).toLowerCase();
    return Boolean(needle && lines.some(l => /^\s*[-*+]\s+\[[xX]\]/.test(l) && l.toLowerCase().includes(needle)));
  } catch {
    return false;
  }
}

app.post('/api/push/action', (req, res) => {
  try {
    const { action, token } = req.body || {};
    const data = verifyPushActionToken(token);
    if (!data) return res.status(401).json({ error: 'Token de acción inválido o caducado' });

    if (action === 'done') {
      if (!data.isTask || data.isTest || !data.file) {
        return res.status(400).json({ error: 'El aviso no corresponde a una tarea editable' });
      }
      const target = resolveSafeMdPath(data.uid, data.file);
      if (!target || !fs.existsSync(target.resolved)) {
        return res.status(404).json({ error: 'Archivo no encontrado' });
      }

      const lines = fs.readFileSync(target.resolved, 'utf8').split(/\r?\n/);
      const idx = findUncheckedTaskLine(lines, data.lineIndex, data.text);
      if (idx >= 0) {
        lines[idx] = lines[idx].replace(/\[\s\]/, '[x]');
        fs.writeFileSync(target.resolved, lines.join('\n'), 'utf8');
      }

      // Cancelar cualquier aplazamiento pendiente de esta misma tarea
      const snoozes = readJsonFile(PUSH_SNOOZE_FILE, []);
      const cleaned = snoozes.filter(
        s => !(String(s.userId) === String(data.uid) && s.file === data.file && s.text === data.text)
      );
      if (cleaned.length !== snoozes.length) writeJsonFile(PUSH_SNOOZE_FILE, cleaned);

      return res.json({ ok: true, action: 'done', file: data.file, updated: idx >= 0 });
    }

    if (action === 'snooze') {
      const snoozes = readJsonFile(PUSH_SNOOZE_FILE, []);
      snoozes.push({
        id: crypto.randomBytes(8).toString('hex'),
        userId: data.uid,
        file: data.file,
        lineIndex: data.lineIndex,
        text: data.text,
        isTask: data.isTask,
        isTest: data.isTest,
        timingDesc: data.timingDesc,
        fireAt: Date.now() + 15 * 60 * 1000
      });
      writeJsonFile(PUSH_SNOOZE_FILE, snoozes);
      return res.json({ ok: true, action: 'snooze', snoozedMinutes: 15 });
    }

    return res.status(400).json({ error: 'Acción desconocida' });
  } catch {
    return res.status(500).json({ error: 'Error procesando la acción Push' });
  }
});

function getNowInTimezone(tz = PUSH_TZ) {
  const parts = new Intl.DateTimeFormat('en-CA', {
    timeZone: tz,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    hourCycle: 'h23'
  }).formatToParts(new Date());

  const map = Object.fromEntries(parts.map(p => [p.type, p.value]));
  const isoDate = `${map.year}-${map.month}-${map.day}`;
  const minutes = Number(map.hour) * 60 + Number(map.minute);
  return { isoDate, minutes, hhmm: `${map.hour}:${map.minute}` };
}

function parseHhmmToMinutes(hhmm) {
  const m = String(hhmm || '').match(/^(\d{2}):(\d{2})$/);
  if (!m) return null;
  return Number(m[1]) * 60 + Number(m[2]);
}

async function sendPushToRecord(rec, payloadObj) {
  try {
    await webpush.sendNotification(rec.subscription, JSON.stringify(payloadObj), { TTL: 3600 });
    return { ok: true };
  } catch (err) {
    const expired = err && (err.statusCode === 404 || err.statusCode === 410);
    return { ok: false, expired, statusCode: err?.statusCode || 0, message: err?.message || 'Error push' };
  }
}

app.get('/api/push/public-key', auth.requireAuth, (req, res) => {
  res.json({ publicKey: VAPID_KEYS.publicKey });
});

app.get('/api/push/status', auth.requireAuth, (req, res) => {
  const subs = readJsonFile(PUSH_SUBS_FILE, []).filter(s => String(s.userId) === String(req.user.id));
  const first = subs[0] || {};
  res.json({
    devices: subs.length,
    leadMinutes: Number.isFinite(first.leadMinutes) ? first.leadMinutes : 15,
    allDayTime: first.allDayTime || '09:00'
  });
});

app.post('/api/push/subscribe', auth.requireAuth, (req, res) => {
  try {
    const { subscription, leadMinutes = 15, allDayTime = '09:00' } = req.body || {};
    if (!subscription || !subscription.endpoint || !subscription.keys) {
      return res.status(400).json({ error: 'Suscripción Push inválida' });
    }
    const { contentRoot } = getUserDirs(req.user.id);
    const cleanLead = Math.max(0, Math.min(180, Number(leadMinutes) || 0));
    const cleanAllDay = /^\d{2}:\d{2}$/.test(allDayTime) ? allDayTime : '09:00';

    const subs = readJsonFile(PUSH_SUBS_FILE, []);
    const idx = subs.findIndex(s => s.subscription?.endpoint === subscription.endpoint);
    const record = {
      userId: req.user.id,
      contentRoot,
      subscription,
      leadMinutes: cleanLead,
      allDayTime: cleanAllDay,
      updatedAt: new Date().toISOString()
    };

    if (idx >= 0) subs[idx] = record;
    else subs.push(record);

    // Sincronizar preferencias en los demás dispositivos del mismo usuario
    for (const s of subs) {
      if (String(s.userId) === String(req.user.id)) {
        s.leadMinutes = cleanLead;
        s.allDayTime = cleanAllDay;
      }
    }

    writeJsonFile(PUSH_SUBS_FILE, subs);
    res.json({ ok: true, leadMinutes: cleanLead, allDayTime: cleanAllDay });
  } catch {
    res.status(500).json({ error: 'No se pudo guardar la suscripción Push' });
  }
});

app.post('/api/push/unsubscribe', auth.requireAuth, (req, res) => {
  const endpoint = req.body?.endpoint;
  if (!endpoint) return res.status(400).json({ error: 'Falta endpoint' });
  const subs = readJsonFile(PUSH_SUBS_FILE, []).filter(
    s => !(String(s.userId) === String(req.user.id) && s.subscription?.endpoint === endpoint)
  );
  writeJsonFile(PUSH_SUBS_FILE, subs);
  res.json({ ok: true });
});

app.post('/api/push/test', auth.requireAuth, async (req, res) => {
  const subs = readJsonFile(PUSH_SUBS_FILE, []);
  const mine = subs.filter(s => String(s.userId) === String(req.user.id));
  if (!mine.length) return res.status(404).json({ error: 'No hay dispositivos suscritos' });

  const expiredEndpoints = new Set();
  let sent = 0;
  for (const rec of mine) {
    const testPayload = buildPushPayload({
      uid: req.user.id,
      file: 'doc.md',
      lineIndex: -1,
      text: 'Prueba de mdmap',
      isTask: false,
      timingDesc: 'Prueba',
      tag: 'mdmap-test',
      titleOverride: '🔔 Prueba de mdmap',
      bodyOverride: 'Las notificaciones y acciones rápidas funcionan en segundo plano.',
      isTest: true
    });
    const r = await sendPushToRecord(rec, testPayload);
    if (r.ok) sent++;
    else if (r.expired) expiredEndpoints.add(rec.subscription.endpoint);
  }

  if (expiredEndpoints.size) {
    writeJsonFile(
      PUSH_SUBS_FILE,
      subs.filter(s => !expiredEndpoints.has(s.subscription?.endpoint))
    );
  }
  res.json({ sent, total: mine.length });
});

let pushCheckRunning = false;
async function checkAndSendAgendaPushes() {
  if (pushCheckRunning) return;
  pushCheckRunning = true;
  try {
    const subs = readJsonFile(PUSH_SUBS_FILE, []);
    if (!subs.length) return;

    const { isoDate: todayIso, minutes: nowMin } = getNowInTimezone(PUSH_TZ);
    const sentLog = readJsonFile(PUSH_SENT_FILE, {});
    const nowTs = Date.now();
    let logChanged = false;

    // Purgar registros de hace más de 48h
    for (const [k, ts] of Object.entries(sentLog)) {
      if (nowTs - ts > 48 * 3600 * 1000) {
        delete sentLog[k];
        logChanged = true;
      }
    }

    // Agrupar dispositivos por usuario para leer sus notas una sola vez
    const byUser = new Map();
    for (const rec of subs) {
      const uid = String(rec.userId);
      if (!byUser.has(uid)) byUser.set(uid, []);
      byUser.get(uid).push(rec);
    }

    const expiredEndpoints = new Set();

    for (const [uid, userSubs] of byUser.entries()) {
      const contentRoot = userSubs[0].contentRoot;
      if (!contentRoot || !fs.existsSync(contentRoot)) continue;

      const leadMinutes = Number.isFinite(userSubs[0].leadMinutes) ? userSubs[0].leadMinutes : 15;
      const allDayTarget = parseHhmmToMinutes(userSubs[0].allDayTime || '09:00') ?? 540;

      const files = walkMdFiles(contentRoot);
      const events = [];
      for (const f of files) {
        try {
          const text = fs.readFileSync(f.full, 'utf8');
          events.push(...parseAgendaFromContent(f.rel, text));
        } catch {}
      }

      for (const ev of events) {
        if (ev.isTask && ev.done) continue;
        if (ev.date !== todayIso) continue;

        let shouldFire = false;
        let timingDesc = '';

        if (ev.time) {
          const evMin = parseHhmmToMinutes(ev.time);
          if (evMin !== null) {
            const triggerMin = Math.max(0, evMin - leadMinutes);
            if (nowMin >= triggerMin && nowMin <= evMin) {
              shouldFire = true;
              timingDesc = ev.endTime ? `${ev.time}–${ev.endTime}` : ev.time;
            }
          }
        } else {
          // Evento de día completo o inicio de intervalo: avisar en la hora matinal configurada
          if (nowMin >= allDayTarget && nowMin <= allDayTarget + 5) {
            shouldFire = true;
            timingDesc = ev.isRange ? `Del ${ev.date} al ${ev.endDate}` : 'Todo el día';
          }
        }

        if (!shouldFire) continue;

        const keyHash = crypto
          .createHash('sha1')
          .update(`${uid}|${ev.file}|${ev.date}|${ev.time || 'allday'}|${ev.text}`)
          .digest('hex');

        if (sentLog[keyHash]) continue;

        const payload = buildPushPayload({
          uid,
          file: ev.file,
          lineIndex: ev.lineIndex,
          text: ev.text,
          isTask: ev.isTask,
          timingDesc,
          tag: `mdmap-${keyHash.slice(0, 12)}`
        });

        let anyOk = false;
        for (const rec of userSubs) {
          const res = await sendPushToRecord(rec, payload);
          if (res.ok) anyOk = true;
          else if (res.expired) expiredEndpoints.add(rec.subscription.endpoint);
        }

        if (anyOk) {
          sentLog[keyHash] = nowTs;
          logChanged = true;
        }
      }
    }

    // Disparar recordatorios pospuestos que ya han vencido
    const snoozes = readJsonFile(PUSH_SNOOZE_FILE, []);
    if (snoozes.length) {
      const remainingSnoozes = [];
      let snoozeChanged = false;

      for (const s of snoozes) {
        if (nowTs < s.fireAt) {
          remainingSnoozes.push(s);
          continue;
        }
        snoozeChanged = true;
        const userSubs = byUser.get(String(s.userId));
        if (!userSubs || !userSubs.length) continue;

        if (s.isTask && !s.isTest && s.file && isTaskAlreadyDone(s.userId, s.file, s.lineIndex, s.text)) {
          continue;
        }

        const snoozePayload = buildPushPayload({
          uid: s.userId,
          file: s.file,
          lineIndex: s.lineIndex,
          text: s.text,
          isTask: s.isTask,
          timingDesc: s.timingDesc ? `${s.timingDesc} (pospuesto)` : 'Pospuesto',
          tag: `mdmap-snooze-${s.id}`,
          titleOverride: s.isTest ? '🔔 Recordatorio pospuesto (prueba)' : `⏰ ${s.text}`,
          isTest: s.isTest
        });

        for (const rec of userSubs) {
          const res = await sendPushToRecord(rec, snoozePayload);
          if (!res.ok && res.expired) expiredEndpoints.add(rec.subscription.endpoint);
        }
      }

      if (snoozeChanged) writeJsonFile(PUSH_SNOOZE_FILE, remainingSnoozes);
    }

    if (logChanged) writeJsonFile(PUSH_SENT_FILE, sentLog);
    if (expiredEndpoints.size) {
      writeJsonFile(
        PUSH_SUBS_FILE,
        subs.filter(s => !expiredEndpoints.has(s.subscription?.endpoint))
      );
    }
  } finally {
    pushCheckRunning = false;
  }
}

setTimeout(checkAndSendAgendaPushes, 15000);
setInterval(checkAndSendAgendaPushes, 60000);

// ============================================================================
// 7. Arranque
// ============================================================================
(async () => {
  try {
    migrateLegacyToAdmin();
    await auth.ensureAdminUser();
    app.listen(PORT, () => {
      console.log(`mdmap escuchando en puerto ${PORT} (${NODE_ENV})`);
    });
  } catch (err) {
    console.error('Error al iniciar mdmap:', err.message);
    process.exit(1);
  }
})();