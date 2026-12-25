'use strict';
const http = require('http'), https = require('https'), zlib = require('zlib');
const dns = require('dns'), net = require('net'), fs = require('fs'), path = require('path');
const crypto = require('crypto');

const PORT = process.env.SERVER_PORT || process.env.PORT || 3000;
const ALLOW_PRIVATE = process.env.ALLOW_PRIVATE === '1';
const LIMIT = +process.env.RATE_LIMIT || 3000;
const TTL = 30 * 60e3, MAX_SESSIONS = 2000, MAX_HTML = 15 * 1024 * 1024;
const CACHE_MAX = (+process.env.CACHE_MB || 64) * 1048576, ITEM_MAX = 2 * 1048576;
const cache = new Map();
let cacheSize = 0;
function drop(key) { const c = cache.get(key); if (c) { cacheSize -= c.body.length; cache.delete(key); } }
function store(key, r, out, chunks) {
  const body = Buffer.concat(chunks), cc = r.headers['cache-control'] || '';
  const age = Math.min(+/max-age=(\d+)/.exec(cc)?.[1] || 0, 3600);
  if (!age) return;
  drop(key);
  cache.set(key, { out, body, until: Date.now() + age * 1000 });
  cacheSize += body.length;
  while (cacheSize > CACHE_MAX) drop(cache.keys().next().value);
}
const cacheable = r => r.statusCode === 200 && !r.headers['set-cookie'] &&
  /^(image|font|video)\/|javascript|wasm/i.test(r.headers['content-type'] || '') &&
  !/private|no-store|no-cache/i.test(r.headers['cache-control'] || '') &&
  /^(accept-encoding)?$/i.test(r.headers.vary || '') && +r.headers['content-length'] <= ITEM_MAX;
const HOME = fs.readFileSync(path.join(__dirname, 'public/index.html'));
const sessions = new Map(), hits = new Map();
const agentOpt = { keepAlive: true, maxSockets: 64 };
const agents = { 'http:': new http.Agent(agentOpt), 'https:': new https.Agent(agentOpt) };

const blocked = new net.BlockList();
for (const [a, p] of [['0.0.0.0',8],['10.0.0.0',8],['100.64.0.0',10],['127.0.0.0',8],['169.254.0.0',16],
  ['172.16.0.0',12],['192.0.0.0',24],['192.168.0.0',16],['198.18.0.0',15],['224.0.0.0',3]]) blocked.addSubnet(a, p);
const global6 = new net.BlockList();
global6.addSubnet('2000::', 3, 'ipv6');
const isPrivate = ip => net.isIPv4(ip) ? blocked.check(ip) : !global6.check(ip, 'ipv6');
function safeLookup(host, opts, cb) {
  dns.lookup(host, { ...opts, all: true }, (err, list) => {
    if (err) return cb(err);
    if (!ALLOW_PRIVATE && list.some(x => isPrivate(x.address))) return cb(new Error('Alamat internal diblokir'));
    opts.all ? cb(null, list) : cb(null, list[0].address, list[0].family);
  });
}

function session(req, res) {
  let id = /(?:^|;\s*)nxp=([a-f0-9]{32})/.exec(req.headers.cookie || '')?.[1];
  let s = sessions.get(id);
  if (!s) {
    id = crypto.randomBytes(16).toString('hex');
    s = { jar: new Map() };
    if (sessions.size >= MAX_SESSIONS) sessions.delete(sessions.keys().next().value);
    sessions.set(id, s);
    res.setHeader('set-cookie', `nxp=${id}; Path=/; HttpOnly; SameSite=Lax`);
  }
  s.used = Date.now();
  return s;
}
function saveCookies(s, url, list = []) {
  for (const line of list) {
    const [pair, ...attrs] = line.split(';');
    const eq = pair.indexOf('=');
    if (eq < 1) continue;
    let domain = url.hostname, hostOnly = true;
    const d = attrs.map(a => a.trim()).find(a => /^domain=/i.test(a))?.slice(7).replace(/^\./, '').toLowerCase();
    if (d && d.includes('.') && !/^(co|com|or|ac|go|net|web|my)\.[a-z]{2}$/.test(d) &&
        (url.hostname === d || url.hostname.endsWith('.' + d))) { domain = d; hostOnly = false; }
    const name = pair.slice(0, eq).trim(), key = domain + '|' + name;
    s.jar.delete(key);
    if (attrs.some(a => /^\s*max-age=(0|-)/i.test(a) || /^\s*expires=.*19[79]\d/i.test(a))) continue;
    s.jar.set(key, { domain, hostOnly, pair: pair.trim().slice(0, 4096) });
    if (s.jar.size > 100) s.jar.delete(s.jar.keys().next().value);
  }
}
const cookiesFor = (s, host) => [...s.jar.values()]
  .filter(c => host === c.domain || (!c.hostOnly && host.endsWith('.' + c.domain))).map(c => c.pair).join('; ');

function prox(value, base) {
  const v = value.trim();
  if (!v || v.startsWith('#') || v.startsWith('/p/') || /^(data|blob|javascript|mailto|tel|about):/i.test(v)) return value;
  try {
    const u = new URL(v.replace(/&amp;/g, '&'), base);
    if (!/^https?:$/.test(u.protocol)) return value;
    return ('/p/' + u.href).replace(/&/g, '&amp;').replace(/"/g, '%22').replace(/'/g, '%27');
  } catch { return value; }
}
const rewriteCss = (css, base) => css
  .replace(/url\(\s*(['"]?)([^'")]+)\1\s*\)/gi, (m, q, u) => `url(${q}${prox(u, base).replace(/&amp;/g, '&')}${q})`)
  .replace(/@import\s+(['"])([^'"]+)\1/gi, (m, q, u) => `@import ${q}${prox(u, base).replace(/&amp;/g, '&')}${q}`);

function client(base) {
  const fix = u => {
    try {
      const x = new URL(u, base);
      if (x.host === location.host) {
        if (x.pathname.startsWith('/p/')) return u;
        return '/p/' + new URL(x.pathname + x.search + x.hash, base).href;
      }
      return /^https?:$/.test(x.protocol) ? '/p/' + x.href : u;
    } catch { return u; }
  };
  const W = window.WebSocket;
  if (W) window.WebSocket = class extends W {
    constructor(u, p) {
      const x = new URL(u, base);
      const real = x.host === location.host ? new URL(x.pathname + x.search, base).href.replace(/^http/, 'ws') : x.href.replace(/^http/, 'ws');
      super(location.origin.replace(/^http/, 'ws') + '/w/' + real, p);
    }
  };
  const skip = /^(#|data:|blob:|javascript:|mailto:|tel:|about:)/i;
  const safe = v => (typeof v !== 'string' && !(v instanceof URL)) || !String(v) || skip.test(v) ? v : fix(String(v));
  for (const [C, a] of [['HTMLScriptElement','src'],['HTMLImageElement','src'],['HTMLIFrameElement','src'],['HTMLMediaElement','src'],['HTMLSourceElement','src'],['HTMLLinkElement','href']]) {
    const proto = window[C]?.prototype, d = proto && Object.getOwnPropertyDescriptor(proto, a);
    if (d?.set) Object.defineProperty(proto, a, { ...d, set(v) { this.removeAttribute('integrity'); d.set.call(this, safe(v)); } });
  }
  const sa = Element.prototype.setAttribute;
  Element.prototype.setAttribute = function (n, v) {
    sa.call(this, n, /^(src|href|action|poster)$/i.test(n) && !/^BASE$/.test(this.tagName) ? safe(v) : v);
  };
  new MutationObserver(list => {
    for (const m of list) for (const n of m.addedNodes) {
      if (n.nodeType !== 1) continue;
      for (const el of [n, ...n.querySelectorAll('[src],[poster]')])
        for (const a of ['src', 'poster']) {
          const v = el.getAttribute(a);
          if (v && el.tagName !== 'SCRIPT' && safe(v) !== v) sa.call(el, a, safe(v));
        }
    }
  }).observe(document, { childList: true, subtree: true });
  for (const k of ['pushState', 'replaceState']) {
    const h = history[k];
    history[k] = function (st, t, u) { return h.call(this, st, t, u == null ? u : fix(String(u))); };
  }
  if (navigator.sendBeacon) { const sb = navigator.sendBeacon.bind(navigator); navigator.sendBeacon = (u, d) => sb(fix(u), d); }
  if (window.EventSource) { const E = window.EventSource; window.EventSource = class extends E { constructor(u, o) { super(fix(u), o); } }; }
  const f = window.fetch;
  window.fetch = (i, o) => f(i instanceof Request ? new Request(fix(i.url), i) : fix(i), o);
  const open = XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open = function (m, u, ...r) { return open.call(this, m, fix(u), ...r); };
  const wo = window.open;
  window.open = (u, ...r) => wo.call(window, u ? fix(u) : u, ...r);
  addEventListener('click', e => {
    const a = e.target.closest?.('a[href]');
    if (a && !/^(#|javascript:|mailto:|tel:)/i.test(a.getAttribute('href'))) a.setAttribute('href', fix(a.getAttribute('href')));
  }, true);
  addEventListener('submit', e => e.target.setAttribute('action', fix(e.target.getAttribute('action') || base)), true);
}
function rewriteHtml(html, url) {
  let base = url.href;
  const b = /<base\s[^>]*href\s*=\s*["']([^"']+)["'][^>]*>/i.exec(html);
  if (b) { try { base = new URL(b[1], url).href; } catch {} html = html.replace(b[0], ''); }
  const parts = html.split(/(<script\b[^>]*>[\s\S]*?<\/script>)/i).map((part, i) => {
    const cut = i % 2 ? part.indexOf('>') + 1 : part.length;
    let t = part.slice(0, cut).replace(/<[a-z][^>]*>/gi, tag => tag
      .replace(/\s(integrity|nonce)\s*=\s*("[^"]*"|'[^']*')/gi, '')
      .replace(/<meta\b[^>]*content-security-policy[^>]*>/i, '')
      .replace(/(\s(?:href|src|action|poster|formaction|data-src)\s*=\s*)("([^"]*)"|'([^']*)'|([^\s"'>]+))/gi,
        (m, a, all, d, s, n) => `${a}"${prox(d ?? s ?? n, base)}"`)
      .replace(/(\ssrcset\s*=\s*)"([^"]*)"/gi, (m, a, set) => a + '"' + set.split(/,\s+/).map(x => {
        const [u, ...size] = x.trim().split(/\s+/); return [prox(u, base), ...size].join(' ');
      }).join(', ') + '"')
      .replace(/(\sstyle\s*=\s*")([^"]*)"/gi, (m, a, css) => a + rewriteCss(css, base) + '"')
      .replace(/(content\s*=\s*["']\d+\s*;\s*url=)([^"']+)/i, (m, a, u) => a + prox(u, base)));
    if (!(i % 2)) t = t.replace(/(<style\b[^>]*>)([\s\S]*?)(<\/style>)/gi, (m, a, css, z) => a + rewriteCss(css, base) + z);
    return t + part.slice(cut);
  }).join('');
  const inject = `<script>(${client})(${JSON.stringify(base).replace(/</g, '\\u003c')})</script>`;
  const head = /<head\b[^>]*>/i.exec(parts);
  return head ? parts.replace(head[0], () => head[0] + inject) : inject + parts;
}

function fail(res, code, msg) {
  if (res.headersSent) return res.destroy();
  res.writeHead(code, { 'content-type': 'text/plain; charset=utf-8' });
  res.end('NexProxy: ' + msg);
}
function proxy(req, res, target) {
  let url;
  try { url = new URL(target); } catch { return fail(res, 400, 'URL tidak valid'); }
  const host = url.hostname.replace(/^\[|\]$/g, '');
  if (!/^https?:$/.test(url.protocol)) return fail(res, 400, 'hanya http/https');
  if (!ALLOW_PRIVATE && net.isIP(host) && isPrivate(host)) return fail(res, 403, 'alamat internal diblokir');
  const s = session(req, res);
  const headers = { host: url.host, 'accept-encoding': 'gzip, br' };
  for (const h of ['user-agent','accept','accept-language','content-type','content-length','range','authorization','x-requested-with'])
    if (req.headers[h]) headers[h] = req.headers[h];
  const cookie = cookiesFor(s, url.hostname);
  if (cookie) headers.cookie = cookie;
  const key = req.method === 'GET' && !cookie && !headers.authorization && !headers.range
    ? url.href + '|' + (req.headers['accept-encoding'] || '') : null;
  const hit = key && cache.get(key);
  if (hit && hit.until > Date.now()) { res.writeHead(200, hit.out); return res.end(hit.body); }
  if (/gzip/.test(req.headers['accept-encoding'] || '')) headers['accept-encoding'] = /br/.test(req.headers['accept-encoding']) ? 'gzip, br' : 'gzip';
  else headers['accept-encoding'] = 'identity';
  const ref = /\/p\/(https?:\/\/.*)$/.exec(req.headers.referer || '')?.[1];
  if (ref) try { const r = new URL(ref); headers.referer = r.origin === url.origin ? r.href : r.origin + '/';
    if (req.method !== 'GET') headers.origin = r.origin; } catch {}

  const lib = url.protocol === 'https:' ? https : http;
  const up = lib.request(url, { method: req.method, headers, agent: agents[url.protocol], lookup: safeLookup }, r => {
    saveCookies(s, url, r.headers['set-cookie']);
    const out = {};
    for (const h of ['content-type','content-length','content-encoding','content-disposition','content-range','accept-ranges','cache-control','etag','last-modified'])
      if (r.headers[h]) out[h] = r.headers[h];
    out['referrer-policy'] = 'same-origin';
    if (r.headers.location) out.location = prox(r.headers.location, url).replace(/&amp;/g, '&');
    const type = r.headers['content-type'] || '';
    const html = /text\/html/i.test(type), css = /text\/css/i.test(type);
    const enc = r.headers['content-encoding'];
    if ((!html && !css) || req.method === 'HEAD' || r.statusCode === 206 || r.statusCode === 304) {
      res.writeHead(r.statusCode, out);
      r.on('error', () => res.destroy());
      if (key && cacheable(r)) {
        const parts = [];
        r.on('data', c => parts.push(c));
        r.on('end', () => store(key, r, out, parts));
      }
      return r.pipe(res);
    }
    const stream = enc === 'gzip' ? r.pipe(zlib.createGunzip()) : enc === 'br' ? r.pipe(zlib.createBrotliDecompress()) : r;
    const chunks = []; let size = 0;
    r.on('error', () => fail(res, 502, 'koneksi terputus'));
    stream.on('error', () => fail(res, 502, 'gagal membaca halaman'));
    stream.on('data', c => {
      if ((size += c.length) > MAX_HTML) { up.destroy(); stream.destroy(); return fail(res, 413, 'halaman terlalu besar'); }
      chunks.push(c);
    });
    stream.on('end', () => {
      const charset = /charset=["']?([\w-]+)/i.exec(type)?.[1] || 'utf-8';
      let text;
      try { text = new TextDecoder(charset).decode(Buffer.concat(chunks)); } catch { text = Buffer.concat(chunks).toString(); }
      let body = Buffer.from(html ? rewriteHtml(text, url) : rewriteCss(text, url.href));
      delete out['content-encoding']; delete out.etag;
      out['content-type'] = (html ? 'text/html' : 'text/css') + '; charset=utf-8';
      const send = data => {
        if (res.destroyed) return;
        out['content-length'] = data.length;
        res.writeHead(r.statusCode, out);
        res.end(data);
      };
      if (!/gzip/.test(req.headers['accept-encoding'] || '')) return send(body);
      zlib.gzip(body, { level: 4 }, (err, z) => { if (err) return fail(res, 500, 'gagal kompres'); out['content-encoding'] = 'gzip'; send(z); });
    });
  });
  up.setTimeout(20000, () => up.destroy(new Error('waktu habis')));
  up.on('error', e => fail(res, 502, e.message));
  res.on('close', () => { if (!res.writableFinished) up.destroy(); });
  req.pipe(up);
}

const server = http.createServer((req, res) => {
  const ip = req.socket.remoteAddress;
  const n = (hits.get(ip) || 0) + 1; hits.set(ip, n);
  if (n > LIMIT) return fail(res, 429, 'terlalu banyak request, tunggu 1 menit');
  if (req.url.startsWith('/p/')) return proxy(req, res, req.url.slice(3).replace(/^(https?:)\/+/, '$1//'));
  if (req.url.startsWith('/go?')) {
    let q = (new URL(req.url, 'http://x').searchParams.get('q') || '').trim();
    if (!q) q = '/';
    else if (!/^https?:\/\//i.test(q)) q = /^[^\s]+\.[^\s]{2,}$/.test(q) ? 'https://' + q : 'https://duckduckgo.com/html/?q=' + encodeURIComponent(q);
    if (q !== '/') try { q = '/p/' + new URL(q).href; } catch { q = '/'; }
    res.writeHead(302, { location: q }); return res.end();
  }
  if (req.url === '/clear') {
    session(req, res).jar.clear();
    res.writeHead(302, { location: '/' }); return res.end();
  }
  const ref = /\/p\/(https?:\/\/.*)$/.exec(req.headers.referer || '')?.[1];
  if (ref) try { res.writeHead(307, { location: '/p/' + new URL(ref).origin + req.url }); return res.end(); } catch {}
  if (req.url === '/') { res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' }); return res.end(HOME); }
  fail(res, 404, 'tidak ditemukan');
});

server.on('upgrade', (req, sock, head) => {
  sock.on('error', () => sock.destroy());
  let url;
  try { url = new URL(req.url.slice(3).replace(/^ws(s?):\/+/, 'http$1://')); } catch { return sock.destroy(); }
  const host = url.hostname.replace(/^\[|\]$/g, '');
  if (!req.url.startsWith('/w/') || (!ALLOW_PRIVATE && net.isIP(host) && isPrivate(host))) return sock.destroy();
  const headers = { host: url.host, connection: 'Upgrade', upgrade: 'websocket', origin: url.origin };
  for (const h of ['user-agent', 'sec-websocket-key', 'sec-websocket-version', 'sec-websocket-protocol', 'sec-websocket-extensions'])
    if (req.headers[h]) headers[h] = req.headers[h];
  const ref = /\/p\/(https?:\/\/.*)$/.exec(req.headers.referer || '')?.[1];
  if (ref) try { headers.origin = new URL(ref).origin; } catch {}
  const s = sessions.get(/(?:^|;\s*)nxp=([a-f0-9]{32})/.exec(req.headers.cookie || '')?.[1]);
  const cookie = s && cookiesFor(s, url.hostname);
  if (cookie) headers.cookie = cookie;
  const up = (url.protocol === 'https:' ? https : http).request(url, { headers, lookup: safeLookup, timeout: 20000 });
  up.on('upgrade', (r, remote, first) => {
    up.setTimeout(0); remote.setTimeout(0);
    let out = 'HTTP/1.1 101 Switching Protocols\r\n';
    for (let i = 0; i < r.rawHeaders.length; i += 2) out += r.rawHeaders[i] + ': ' + r.rawHeaders[i + 1] + '\r\n';
    sock.write(out + '\r\n');
    if (first.length) sock.write(first);
    if (head.length) remote.write(head);
    remote.on('error', () => sock.destroy());
    remote.on('close', () => sock.destroy());
    sock.on('close', () => remote.destroy());
    remote.pipe(sock).pipe(remote);
  });
  up.on('response', () => sock.destroy());
  up.on('timeout', () => up.destroy());
  up.on('error', () => sock.destroy());
  up.end();
});

function clean(now = Date.now()) {
  for (const [id, s] of sessions) if (now - s.used > TTL) sessions.delete(id);
  for (const [key, c] of cache) if (now > c.until) drop(key);
}
setInterval(() => clean(), 60e3).unref();
setInterval(() => hits.clear(), 60e3).unref();
if (require.main === module) process.on('uncaughtException', e => console.error('error:', e.message));

function start(port, tries = 10) {
  const onError = e => {
    server.removeListener('listening', onListen);
    if (e.code === 'EADDRINUSE' && !process.env.SERVER_PORT && tries > 0) {
      console.log(`Port ${port} sedang dipakai, coba ${port + 1}...`);
      return start(port + 1, tries - 1);
    }
    console.error('Gagal start: ' + e.message);
    process.exit(1);
  };
  const onListen = () => {
    server.removeListener('error', onError);
    console.log('NexProxy jalan di port ' + server.address().port);
  };
  server.once('error', onError).once('listening', onListen).listen(port, '0.0.0.0');
}
if (require.main === module) start(Number(PORT));
module.exports = { server, clean, sessions, cache, isPrivate, rewriteHtml };
