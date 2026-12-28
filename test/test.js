'use strict';
// Run: node test/test.js   (uses a throwaway data folder)
const { spawn, spawnSync } = require('child_process'), fs = require('fs'), os = require('os'), path = require('path'), http = require('http'), crypto = require('crypto'), assert = require('assert');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'brain-')), port = 17777, U = `http://localhost:${port}`, PUB = 'brain.example.test';
const env = { ...process.env, BRAIN_DATA: dir, BRAIN_PORT: String(port), BRAIN_PUBLIC_URL: 'https://' + PUB, BRAIN_PEOPLE: '' }, js = path.join(__dirname, '..', 'brain.js');
let n = 0; const t = async (name, f) => { await f(); n++; console.log('ok', name); };
const call = (m, p, b, h = {}) => new Promise((ok, no) => { const data = b ? (typeof b === 'string' ? b : JSON.stringify(b)) : ''; const r = http.request(U + p, { method: m, headers: { ...(b ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data) } : {}), ...h } }, x => { let s = ''; x.on('data', c => s += c); x.on('end', () => { let j; try { j = JSON.parse(s); } catch {} ok({ s: x.statusCode, h: x.headers, t: s, j }); }); }); r.on('error', no); r.end(data); });
const rpc = (tok, method, params, h) => call('POST', '/mcp', { jsonrpc: '2.0', id: 1, method, params }, { Authorization: 'Bearer ' + tok, ...h });
const tool = async (tok, name, a) => (await rpc(tok, 'tools/call', { name, arguments: a })).j.result;
(async () => {
  const srv = spawn(process.execPath, [js], { env, stdio: ['ignore', 'pipe', 'inherit'] }); await new Promise(r => srv.stdout.once('data', r));
  try {
    const P = { alex: 'correct horse battery', maya: 'another long password' }, ck = {}; let rec, tok, ro;
    await t('first run: names are added on the page, then only by someone signed in', async () => {
      assert.equal((await call('POST', '/api/people', { name: 'Alex' }, { Host: PUB })).s, 404);
      assert.equal((await call('POST', '/api/people', { name: 'Alex' })).s, 201); assert.equal((await call('POST', '/api/people', { name: 'Maya' })).s, 401);
      const f = path.join(dir, 'people.json'); fs.writeFileSync(f, JSON.stringify([...JSON.parse(fs.readFileSync(f)), { id: 'maya', name: 'Maya' }, { id: 'ravi', name: 'Ravi', student: true }])); });
    await t('three brains, none set up', async () => { const r = await call('GET', '/api/brains'); assert.deepEqual(r.j.brains.map(b => [b.name, b.ready]), [['Alex', false], ['Maya', false], ['Ravi', false]]); });
    await t('short password refused, setup works once', async () => {
      assert.equal((await call('POST', '/api/setup', { brain: 'alex', password: 'short' })).s, 400);
      for (const b in P) { const r = await call('POST', '/api/setup', { brain: b, password: P[b] }); assert.equal(r.s, 200); ck[b] = { Cookie: r.h['set-cookie'][0].split(';')[0] }; if (b === 'alex') rec = r.j.recovery; }
      assert.equal((await call('POST', '/api/setup', { brain: 'alex', password: 'x'.repeat(20) })).s, 409); });
    await t('the internet address opens nothing but web links; tunnels cannot pretend to be home', async () => {
      for (const [m, p, b] of [['GET', '/'], ['GET', '/api/brains'], ['GET', '/openapi.json'], ['GET', '/brain.js'], ['GET', '/mcp'], ['GET', '/authorize'], ['GET', '/.well-known/oauth-authorization-server'], ['POST', '/api/unlock', { brain: 'alex', password: P.alex }], ['POST', '/api/setup', { brain: 'ravi', password: 'x'.repeat(20) }]]) assert.equal((await call(m, p, b, { Host: PUB })).s, 404, p);
      for (const h of ['X-Forwarded-For', 'Forwarded', 'Tailscale-Funnel-Request', 'X-Forwarded-Host']) for (const host of ['localhost:' + port, '192.168.0.5:7777', 'nas']) assert.equal((await call('GET', '/api/brains', null, { Host: host, [h]: '1.2.3.4' })).s, 403);
      assert.equal((await call('GET', '/', null, { Host: 'evil.test' })).s, 403); });
    await t('locked without sign-in; other sites cannot post', async () => {
      assert.equal((await call('GET', '/api/notes')).s, 401);
      assert.equal((await call('POST', '/api/notes', { title: 'x' }, { ...ck.alex, Origin: 'https://evil.test' })).s, 403);
      assert.equal((await call('POST', '/api/notes', '{"title":"x"}', { ...ck.alex, 'Content-Type': 'text/plain' })).s, 415); });
    let id;
    await t('notes: create, edit, conflict, history, duplicate, search, bin', async () => {
      const c = await call('POST', '/api/notes', { title: 'Zebra plan', content: 'secretword see [[Goals]]', folder: 'Work' }, ck.alex); id = c.j.id; assert.equal(c.s, 201);
      assert.equal((await call('PUT', '/api/notes/' + id, { content: 'v2 secretword [[Goals]]', baseVersion: 1 }, ck.alex)).j.version, 2);
      assert.equal((await call('PUT', '/api/notes/' + id, { content: 'stale', baseVersion: 1 }, ck.alex)).s, 409);
      assert.equal((await call('GET', '/api/notes/' + id, null, ck.alex)).j.history.length, 1);
      assert.equal((await call('POST', '/api/notes', { title: 'zebra PLAN' }, ck.alex)).s, 409);
      assert.equal((await call('GET', '/api/search?q=secretword', null, ck.alex)).j.results[0].id, id);
      const g = (await call('GET', '/api/notes', null, ck.alex)).j.notes.find(x => x.title === 'Goals'); assert.ok((await call('GET', '/api/notes/' + g.id, null, ck.alex)).j.backlinks.some(b => b.id === id));
      await call('DELETE', '/api/notes/' + id, {}, ck.alex); assert.equal((await call('GET', '/api/notes/' + id, null, ck.alex)).s, 404); await call('POST', `/api/notes/${id}/restore`, {}, ck.alex); });
    await t('brains are separate', async () => { assert.equal((await call('GET', '/api/notes/' + id, null, ck.maya)).s, 404); assert.equal((await call('GET', '/api/search?q=secretword', null, ck.maya)).j.results.length, 0); });
    await t('nothing readable on disk', () => { const walk = d => fs.readdirSync(d, { withFileTypes: true }).flatMap(e => e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)]); for (const f of walk(dir)) { const s = fs.readFileSync(f, 'latin1'); assert.ok(!s.includes('secretword') && !s.includes('Zebra') && !s.includes(P.alex)); } });
    await t('damaged note is detected', async () => { const c = await call('POST', '/api/notes', { title: 'Damage' }, ck.maya), f = path.join(dir, 'maya', 'notes', c.j.id + '.enc'), b = fs.readFileSync(f); b[40] ^= 1; fs.writeFileSync(f, b); assert.equal((await call('GET', '/api/notes/' + c.j.id, null, ck.maya)).s, 500); fs.unlinkSync(f); });
    await t('connection keys: read-only is enforced; keys cannot make keys', async () => {
      tok = (await call('POST', '/api/connections', { label: 'Claude', write: true }, ck.alex)).j.token; ro = (await call('POST', '/api/connections', { label: 'Reader', write: false }, ck.alex)).j.token;
      assert.equal((await call('POST', '/api/connections', { label: 'x' }, { Authorization: 'Bearer ' + tok })).s, 404);
      assert.ok(!(await rpc(ro, 'tools/list')).j.result.tools.some(x => x.name === 'save_note')); assert.ok((await tool(ro, 'save_note', { title: 'a', content: 'b', user_confirmed: true })).isError);
      const v = path.join(dir, 'alex', 'vault.json'), o = fs.readFileSync(v, 'utf8');
      for (const change of [j => { j.conns[1].acl = j.conns[0].acl; }, j => { delete j.conns[1].acl; }, j => { delete j.conns[1].v; j.conns[1].write = true; }]) { const j = JSON.parse(o); change(j); fs.writeFileSync(v, JSON.stringify(j)); assert.equal((await rpc(ro, 'ping')).s, 401); }
      fs.writeFileSync(v, o); assert.equal((await rpc(ro, 'ping')).s, 200); });
    await t('limited key sees only the chosen folder and note, everywhere', async () => {
      const mk = async x => (await call('POST', '/api/notes', x, ck.alex)).j; await mk({ title: 'Trip', content: 'pineapple [[Hidden salary]]', folder: 'Travel' }); const h = await mk({ title: 'Hidden salary', content: 'pineapple privateword', folder: 'Money' }), one = await mk({ title: 'One note', content: 'pineapple', folder: 'Money' });
      const c = (await call('POST', '/api/connections', { label: 'Limited', mode: 'save', scope: { folders: ['Travel'], notes: [one.id] } }, ck.alex)).j, A = { Authorization: 'Bearer ' + c.token };
      const o = (await tool(c.token, 'brain_overview')).structuredContent; assert.equal(o.profile, null); assert.deepEqual(o.folders, { Travel: 1, Money: 1 }); assert.equal(o.sees_whole_brain, false);
      assert.deepEqual((await tool(c.token, 'search', { query: 'pineapple' })).structuredContent.results.map(x => x.title).sort(), ['One note', 'Trip']);
      assert.ok((await tool(c.token, 'fetch', { id: h.id })).isError); assert.ok((await tool(c.token, 'mark_reviewed', { id: h.id })).isError);
      for (const [m, p, b] of [['GET', '/api/notes/' + h.id], ['PUT', '/api/notes/' + h.id, { content: 'x' }], ['DELETE', '/api/notes/' + h.id, {}], ['POST', `/api/notes/${h.id}/restore`, {}]]) assert.equal((await call(m, p, b, A)).s, 404, m + p);
      assert.equal((await call('GET', '/api/notes', null, A)).j.notes.length, 2); assert.ok(!(await call('GET', '/api/context?q=pineapple', null, A)).t.includes('privateword')); assert.equal((await call('GET', '/api/notes', null, A)).j.waiting, undefined);
      const trip = (await call('GET', '/api/notes', null, A)).j.notes.find(x => x.title === 'Trip'); assert.equal((await call('PUT', '/api/notes/' + trip.id, { folder: 'Money' }, A)).s, 403); assert.equal((await call('POST', '/api/notes', { title: 'Out', folder: 'Work' }, A)).s, 403);
      assert.equal((await tool(c.token, 'save_note', { title: 'New trip', content: 'x', folder: 'Travel', user_confirmed: true })).structuredContent.saved, true);
      assert.equal((await tool(c.token, 'save_note', { title: 'Hidden salary', content: 'overwrite', mode: 'replace', user_confirmed: true })).structuredContent.saved, false); assert.match((await call('GET', '/api/notes/' + h.id, null, ck.alex)).j.content, /privateword/);
      assert.equal((await call('GET', '/api/pending', null, A)).s, 404); assert.equal((await call('PUT', '/api/connections/' + c.id, { scope: null }, A)).s, 404); assert.equal((await call('POST', '/api/people', { name: 'X' }, A)).s, 401);
      await call('PUT', '/api/connections/' + c.id, { paused: true }, ck.alex); assert.match((await tool(c.token, 'brain_overview')).content[0].text, /paused/); assert.equal((await call('GET', '/api/notes', null, A)).s, 403);
      const r = (await call('PUT', '/api/connections/' + c.id, { paused: false, mode: 'read' }, ck.alex)).j; assert.deepEqual(r.scope.folders, ['Travel']); assert.ok((await tool(c.token, 'save_note', { title: 'Trip', content: 'x', user_confirmed: true })).isError);
      assert.ok(!fs.readFileSync(path.join(dir, 'alex', 'vault.json'), 'utf8').includes('Travel')); });
    await t('approvals: nothing changes until the owner agrees', async () => {
      const k = (await call('POST', '/api/connections', { label: 'Helper', mode: 'suggest' }, ck.alex)).j.token, P0 = (await call('GET', '/api/pending', null, ck.alex)).j.pending; for (const x of P0) await call('DELETE', '/api/pending/' + x.id, {}, ck.alex);
      assert.ok((await rpc(k, 'tools/list')).j.result.tools.some(x => x.name === 'save_note')); assert.equal((await call('POST', '/api/notes', { title: 'direct' }, { Authorization: 'Bearer ' + k })).s, 403);
      await tool(k, 'save_note', { title: 'Garden', content: 'plant bulbs', folder: 'Home', user_confirmed: true }); await tool(k, 'save_note', { title: 'Trip', content: 'rewritten', mode: 'replace', user_confirmed: true });
      const L = async () => (await call('GET', '/api/pending', null, ck.alex)).j.pending, [g, tr] = await L(); assert.equal(g.current, null); assert.match(tr.current.content, /pineapple/); assert.equal((await call('GET', '/api/notes', null, ck.alex)).j.waiting, 2); assert.equal((await call('GET', '/api/search?q=bulbs', null, ck.alex)).j.results.length, 0);
      const go = (x, d) => call('POST', `/api/pending/${x.id}/approve`, d, ck.alex), G = (await go(g, { content: 'plant tulip bulbs' })).j, note = (await call('GET', '/api/notes/' + G.id, null, ck.alex)).j; assert.equal(note.content, 'plant tulip bulbs'); assert.equal(note.by, 'Helper, approved');
      await call('PUT', '/api/notes/' + tr.current.id, { content: 'newer pineapple' }, ck.alex); assert.equal((await go(tr, { baseVersion: tr.current.version })).s, 409);
      await call('POST', `/api/pending/${tr.id}/decline`, {}, ck.alex); assert.equal((await call('GET', '/api/notes', null, ck.alex)).j.waiting, 0); await call('POST', `/api/pending/${tr.id}/undo`, {}, ck.alex);
      const [again] = await L(); assert.equal((await go(again, { baseVersion: again.current.version })).s, 200); const f = (await call('GET', '/api/notes/' + tr.current.id, null, ck.alex)).j; assert.equal(f.content, 'rewritten'); assert.equal(f.history[0].content, 'newer pineapple'); assert.equal((await L()).length, 0); });
    await t('MCP: overview, guidance, search, fetch, save, suggestion', async () => {
      const i = (await rpc(tok, 'initialize', { protocolVersion: '2025-06-18' })).j.result; assert.equal(i.protocolVersion, '2025-06-18'); assert.match(i.instructions, /Shall I update your brain/);
      assert.equal((await tool(tok, 'brain_overview')).structuredContent.owner, 'Alex');
      const h = (await tool(tok, 'search', { query: 'secretword' })).structuredContent.results[0]; assert.equal(h.id, id); assert.match((await tool(tok, 'fetch', { id })).structuredContent.text, /v2/);
      assert.equal((await tool(tok, 'save_note', { title: 'Zebra plan', content: 'no consent', user_confirmed: false })).structuredContent.saved, false); assert.ok(!(await tool(tok, 'fetch', { id })).structuredContent.text.includes('no consent'));
      assert.equal((await tool(tok, 'save_note', { title: 'zebra plan', content: 'added line', user_confirmed: true })).structuredContent.action, 'added to'); assert.match((await tool(tok, 'fetch', { id })).structuredContent.text, /v2[\s\S]*added line/); });
    await t('imported documents wait to be organised until a note links to them', async () => {
      const mk = async x => (await call('POST', '/api/notes', x, ck.alex)).j, big = await mk({ title: 'My CV', content: 'a'.repeat(40000) + 'TAIL', tags: ['imported'], folder: 'Career' });
      const N = async () => (await call('GET', '/api/notes', null, ck.alex)).j.organise; assert.deepEqual(await N(), [big.id]);
      const o = (await tool(tok, 'brain_overview')).structuredContent; assert.equal(o.documents_to_organise[0].title, 'My CV'); assert.match(o.how_to_organise, /Source: \[\[/); assert.equal((await tool(ro, 'brain_overview')).structuredContent.documents_to_organise, undefined);
      const f = (await tool(tok, 'fetch', { id: big.id })).structuredContent; assert.equal(f.parts, 2); assert.ok(!f.text.includes('TAIL')); assert.equal((await tool(tok, 'fetch', { id: big.id, part: 2 })).structuredContent.text, 'TAIL');
      await tool(tok, 'save_note', { title: 'Career', content: 'Facts. Source: [[My CV]]', folder: 'Career', user_confirmed: true }); assert.deepEqual(await N(), []); });
    await t('due notes are listed', async () => { await call('PUT', '/api/notes/' + id, { reviewDays: 0 }, ck.alex); assert.equal((await call('GET', '/api/notes', null, ck.alex)).j.due.length, 0); });
    await t('OAuth: full sign-in, code used once, wrong verifier and return address refused', async () => {
      const L = new URL((await call('GET', '/api/connections', null, ck.alex)).j.webLink).pathname.replace(/\/mcp$/, ''), M = new URL((await call('GET', '/api/connections', null, ck.maya)).j.webLink).pathname.replace(/\/mcp$/, ''); assert.match(L, /^\/b\/alex-[0-9a-f]{20}$/);
      assert.equal((await call('POST', L.slice(0, -1) + 'x/mcp', {}, { Host: PUB })).s, 404); assert.equal((await call('GET', L + '/api/brains', null, { Host: PUB })).s, 404);
      const ping = { jsonrpc: '2.0', id: 1, method: 'ping' }, w = (await call('POST', L + '/mcp', ping, { Host: PUB })).h['www-authenticate'], meta = new URL(/"(.+)"/.exec(w)[1]); assert.equal(meta.pathname, '/.well-known/oauth-protected-resource' + L + '/mcp');
      const pr = (await call('GET', meta.pathname, null, { Host: PUB })).j; assert.equal(pr.resource, `https://${PUB}${L}/mcp`); const as = new URL(pr.authorization_servers[0]);
      for (const x of ['/.well-known/oauth-authorization-server' + as.pathname, '/.well-known/openid-configuration' + as.pathname, as.pathname + '/.well-known/openid-configuration']) assert.equal((await call('GET', x, null, { Host: PUB })).j.issuer, as.href, x);
      assert.equal((await call('POST', L + '/register', { redirect_uris: ['https://evil.test/cb'] }, { Host: PUB })).s, 400);
      const ru = 'https://claude.ai/api/mcp/auth_callback', cid = (await call('POST', L + '/register', { client_name: '<b>Claude', redirect_uris: [ru] }, { Host: PUB })).j.client_id;
      const ver = crypto.randomBytes(32).toString('base64url'), cc = crypto.createHash('sha256').update(ver).digest('base64url');
      const q = { client_id: cid, redirect_uri: ru, response_type: 'code', code_challenge: cc, code_challenge_method: 'S256', state: 's1' }, F = { Host: PUB, 'Content-Type': 'application/x-www-form-urlencoded' };
      const pg = await call('GET', L + '/authorize?' + new URLSearchParams(q), null, { Host: PUB }); assert.equal(pg.s, 200); assert.ok(!pg.t.includes('<b>Claude') && !pg.t.includes('Maya') && pg.t.includes(`action="${L}/authorize"`));
      assert.equal((await call('GET', L + '/authorize?' + new URLSearchParams({ ...q, redirect_uri: 'https://claude.ai/other' }), null, { Host: PUB })).s, 400);
      const code = async () => { const r = await call('POST', L + '/authorize', new URLSearchParams({ ...q, brain: 'maya', password: P.alex, mode: 'save', see: 'all' }).toString(), F); assert.equal(r.s, 303); const l = new URL(r.h.location); assert.equal(l.searchParams.get('state'), 's1'); assert.equal(l.searchParams.get('iss'), as.href); return l.searchParams.get('code'); };
      const ex = (c, v, l = L) => call('POST', l + '/token', new URLSearchParams({ grant_type: 'authorization_code', code: c, client_id: cid, redirect_uri: ru, code_verifier: v }).toString(), F);
      assert.equal((await ex(await code(), 'wrong')).s, 400); assert.equal((await ex(await code(), ver, M)).s, 400); const c = await code(), g = await ex(c, ver); assert.equal(g.s, 200); assert.equal((await ex(c, ver)).s, 400);
      const A = { Host: PUB, 'X-Forwarded-For': '9.9.9.9', Authorization: 'Bearer ' + g.j.access_token }; assert.equal((await call('POST', L + '/mcp', ping, A)).s, 200); assert.equal((await call('POST', M + '/mcp', ping, A)).s, 401); assert.equal((await call('POST', '/mcp', ping, A)).s, 404);
      const bad = () => call('POST', L + '/authorize', new URLSearchParams({ ...q, password: 'no' }).toString(), F); for (let i = 0; i < 5; i++) await bad(); assert.match((await bad()).t, /Too many/); assert.equal((await call('POST', '/api/unlock', { brain: 'alex', password: P.alex })).s, 200);
      await call('POST', '/api/weblink', {}, ck.alex); assert.equal((await call('POST', L + '/mcp', ping, A)).s, 404); assert.equal((await call('POST', '/api/weblink', {}, { Authorization: 'Bearer ' + g.j.access_token })).s, 404); });
    await t('password change, recovery key, and lockout after 5 misses', async () => {
      assert.equal((await call('POST', '/api/password', { current: P.alex, password: 'brand new password' }, ck.alex)).s, 200); assert.equal((await rpc(tok, 'ping')).s, 200);
      assert.equal((await call('POST', '/api/unlock', { brain: 'alex', password: P.alex })).s, 401); assert.equal((await call('POST', '/api/recover', { brain: 'alex', recovery: rec, password: 'recovered password' })).s, 200); assert.equal((await call('POST', '/api/unlock', { brain: 'alex', password: 'recovered password' })).s, 200);
      for (let i = 0; i < 5; i++) await call('POST', '/api/unlock', { brain: 'maya', password: 'no' }); assert.equal((await call('POST', '/api/unlock', { brain: 'maya', password: P.maya })).s, 429); });
    await t('command line: local model and Obsidian export', async () => {
      let got; const o = http.createServer((q, r) => { let s = ''; q.on('data', c => s += c); q.on('end', () => { got = JSON.parse(s); r.end(JSON.stringify({ message: { content: 'local answer' } })); }); }); await new Promise(r => o.listen(17778, '127.0.0.1', r));
      const a = await new Promise(r => { const c = spawn(process.execPath, [js, 'ask', 'secretword plan'], { env: { ...env, BRAIN_TOKEN: tok, OLLAMA_URL: 'http://127.0.0.1:17778' } }); let s = ''; c.stdout.on('data', d => s += d); c.on('close', () => r(s)); }); o.close(); assert.match(a, /local answer/); assert.match(got.messages[0].content, /added line/);
      const x = path.join(dir, 'export'); assert.equal(spawnSync(process.execPath, [js, 'export', x], { env: { ...env, BRAIN_TOKEN: tok } }).status, 0); assert.match(fs.readFileSync(path.join(x, 'Work', 'Zebra plan.md'), 'utf8'), /\[\[Goals\]\]/); });
    await t('removed connection stops working', async () => { const c = await call('POST', '/api/unlock', { brain: 'alex', password: 'recovered password' }), k = { Cookie: c.h['set-cookie'][0].split(';')[0] }; await call('DELETE', '/api/connections/' + tok.split('.')[2], {}, k); assert.equal((await rpc(tok, 'ping')).s, 401); });
    console.log(`\nAll ${n} tests passed`);
  } finally { srv.kill(); fs.rmSync(dir, { recursive: true, force: true }); }
})().catch(e => { console.error(e); process.exitCode = 1; });
