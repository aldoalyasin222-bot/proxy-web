const http = require('http'), zlib = require('zlib'), assert = require('assert');
process.env.ALLOW_PRIVATE = '1';
const { server, clean, sessions, cache, isPrivate } = require('./server');
const origin = http.createServer((q, r) => {
  if (q.url === '/a.js') { r.writeHead(200, { 'content-type': 'text/javascript', 'content-length': 2, 'cache-control': 'max-age=60' }); return r.end('1;'); }
  if (q.url === '/go') { r.writeHead(302, { location: '/', 'set-cookie': 'a=1; Path=/' }); return r.end(); }
  if (q.url === '/c') return r.end(q.headers.cookie || '');
  if (q.method === 'POST') return q.pipe(r);
  r.writeHead(200, { 'content-type': 'text/html', 'content-encoding': 'gzip', 'content-security-policy': "default-src 'none'" });
  r.end(zlib.gzipSync('<head></head><a href="/x?a=1&amp;b=2">x</a><img src=i.png><script>var s=\'<a href="/y">\'</script>'));
});
origin.on('upgrade', (q, sock) => {
  sock.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n');
  sock.pipe(sock);
});
origin.listen(0, () => server.listen(0, async () => {
  const o = `http://127.0.0.1:${origin.address().port}`, me = `http://127.0.0.1:${server.address().port}`;
  const get = (p, opt = {}) => fetch(me + p, { redirect: 'manual', ...opt });
  const page = await get(`/p/${o}/`), html = await page.text(), cookie = page.headers.get('set-cookie').split(';')[0];
  assert.equal(page.status, 200);
  assert(html.includes(`href="/p/${o}/x?a=1&amp;b=2"`) && html.includes(`src="/p/${o}/i.png"`));
  assert(html.includes('var s=\'<a href="/y">\''), 'isi script tidak boleh diubah');
  assert(!page.headers.get('content-security-policy'));
  new Function(/<script>([\s\S]*?)<\/script>/.exec(html)[1]);
  const red = await get(`/p/${o}/go`, { headers: { cookie } });
  assert.equal(red.headers.get('location'), `/p/${o}/`);
  assert.equal(await (await get(`/p/${o}/c`, { headers: { cookie } })).text(), 'a=1');
  assert.equal(await (await get(`/p/${o}/c`)).text(), '', 'cookie tidak bocor antar sesi');
  assert.equal(await (await get(`/p/${o}/`, { method: 'POST', body: 'halo' })).text(), 'halo');
  assert.equal((await get('/api', { headers: { referer: `${me}/p/${o}/` } })).headers.get('location'), `/p/${o}/api`);
  assert.equal((await get('/go?q=example.com')).headers.get('location'), '/p/https://example.com/');
  assert((await get('/go?q=kucing lucu')).headers.get('location').includes('duckduckgo'));
  assert((await (await get('/')).text()).includes('NexProxy'));
  assert.equal((await get('/p/bukan-url')).status, 400);
  for (const ip of ['127.0.0.1', '10.1.1.1', '192.168.1.1', '169.254.169.254', '::1', '::ffff:127.0.0.1']) assert(isPrivate(ip), ip);
  assert(!isPrivate('8.8.8.8') && !isPrivate('2606:4700::1111'));
  for (let i = 0; i < 2; i++) assert.equal(await (await get(`/p/${o}/a.js`)).text(), '1;');
  assert.equal(cache.size, 1);
  const echo = await new Promise((ok, no) => {
    const r = http.request(`${me}/w/${o.replace('http', 'ws')}/ws`, { headers: { connection: 'Upgrade', upgrade: 'websocket' } });
    r.on('upgrade', (x, sock) => { sock.once('data', d => { ok(String(d)); sock.destroy(); }); sock.write('ping'); });
    r.on('error', no); r.end();
  });
  assert.equal(echo, 'ping');
  clean(Date.now() + 3600e3); assert.equal(sessions.size, 0); assert.equal(cache.size, 0);
  console.log('SEMUA TES LULUS');
  process.exit(0);
}));
