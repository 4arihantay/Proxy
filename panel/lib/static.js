'use strict';

const fs = require('fs');
const path = require('path');

// Exact assets only. In particular, .js is not a generally safe extension:
// server.js and the flat atproxy-*.js modules live beside installed assets.
const ASSET_FILES = new Set([
  'index.html',
  'app.js',
  'styles.css',
  'sw.js',
  'manifest.webmanifest',
  'icon.svg',
  'icon-192.png',
  'icon-512.png'
]);

function resolveStaticAsset(panelDir, pathname) {
  if (typeof pathname !== 'string' || pathname.includes('\0') || pathname.includes('\\')) return null;
  let decoded;
  try { decoded = decodeURIComponent(pathname); } catch (err) { return null; }
  if (decoded.includes('\0') || decoded.includes('\\')) return null;
  const rel = decoded === '/' ? 'index.html' : decoded.replace(/^\/+/, '');
  if (!ASSET_FILES.has(rel)) return null;
  const publicDir = path.join(panelDir, 'public');
  const flat = !fs.existsSync(path.join(publicDir, 'index.html'));
  const root = path.resolve(flat ? panelDir : publicDir);
  const full = path.resolve(root, rel);
  if (path.dirname(full) !== root || path.basename(full) !== rel) return null;
  try {
    const stat = fs.lstatSync(full);
    if (!stat.isFile() || stat.isSymbolicLink()) return null;
  } catch (err) {
    return null;
  }
  return { path: full, layout: flat ? 'flat' : 'repository', relative: rel };
}

module.exports = { ASSET_FILES, resolveStaticAsset };
