'use strict';

// What a hostile message, server, folder or network must not be able to do, and
// what a crash must not lose.

const test   = require('node:test');
const assert = require('node:assert/strict');
const fs     = require('node:fs');
const os     = require('node:os');
const net    = require('node:net');
const path   = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const lib  = name => require(path.join(ROOT, 'lib', name));
const { WhalibmobClient } = lib('Client');
const { createNewStore, saveStore, loadStore } = lib('Store');
const { saveWebStore, loadWebStore, createNewWebStore } = lib('WebStore');
const { SignalProtocol } = lib('signal/SignalProtocol');
const { BinaryNode } = lib('BinaryNode');
const M = lib('proto/MessageProto');
const media = lib('MediaService');

const ME = '15550000123', ANA = '15550000456@s.whatsapp.net', GROUP = '120363000000000001@g.us';
const posix = { skip: process.platform === 'win32' };
const tmp = (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wa-hardening-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
};
const modeOf = f => fs.statSync(f).mode & 0o777;

function client(t) {
  const c = new WhalibmobClient({ sessionDir: tmp(t), refreshVersion: false });
  c._store = createNewStore(ME);
  c._phoneNumber = ME;
  c._connected = true;
  c.sent = [];
  c._socket = { sendNode: n => c.sent.push(n), close() {} };
  c._scheduleReconnect = () => {};
  return c;
}

const len = (n, b) => M.field(n, 2, Buffer.from(b));
const settle = () => new Promise(r => setTimeout(r, 30));

// ─── files ───────────────────────────────────────────────────────────────────

test('session files are private whatever the umask, and old loose ones are closed', posix, (t) => {
  const dir = tmp(t), file = path.join(dir, 'new', ME + '.json');
  const old = process.umask(0);
  try { saveStore(createNewStore(ME), file); } finally { process.umask(old); }
  assert.equal(modeOf(file), 0o600);
  assert.equal(modeOf(path.dirname(file)), 0o700);
  fs.chmodSync(file, 0o644);
  saveStore(loadStore(file), file);
  assert.equal(modeOf(file), 0o600);
  assert.deepEqual(fs.readdirSync(path.dirname(file)), [ME + '.json'], 'no temporary file is left');
});

test('a damaged session is an error, and its file stays as it was', (t) => {
  const dir = tmp(t), web = path.join(dir, ME + '.web.json'), mob = path.join(dir, ME + '.json');
  saveWebStore(createNewWebStore(ME), web);
  for (const [file, load] of [[web, loadWebStore], [mob, loadStore]]) {
    fs.writeFileSync(file, '{"cut": "sho');
    assert.throws(() => load(file), { code: 'SESSION_UNREADABLE' });
    assert.equal(fs.readFileSync(file, 'utf8'), '{"cut": "sho');
  }
  assert.equal(loadWebStore(path.join(dir, 'none.json')), null);
});

test('a save under steady traffic is not put off for ever', async (t) => {
  const { SenderKeyStore } = lib('signal/SenderKey');
  const file = path.join(tmp(t), 'x.sk.json');
  const s = new SenderKeyStore();
  t.after(() => s.detach());
  s.attachFile(file);
  const until = Date.now() + 2600;
  while (Date.now() < until && !fs.existsSync(file)) { s.saveRecord('k', '{}'); await new Promise(r => setTimeout(r, 50)); }
  assert.ok(fs.existsSync(file));
});

test('the library leaves a signal the application handles to it, and ends the process otherwise', posix, () => {
  const run = (handler) => spawnSync(process.execPath, ['-e', `
    const { SignalStore } = require(${JSON.stringify(path.join(ROOT, 'lib/signal/SignalStore'))});
    new SignalStore();
    ${handler}
    setTimeout(() => process.kill(process.pid, 'SIGTERM'), 20);
    setTimeout(() => {}, 1500);`], { encoding: 'utf8' });
  const own = run(`process.once('SIGTERM', () => setTimeout(() => { console.log('finished'); process.exit(7); }, 100));`);
  assert.equal(own.stdout.trim(), 'finished');
  assert.equal(own.status, 7);
  const t0 = Date.now();
  assert.equal(run('').status, 0);
  assert.ok(Date.now() - t0 < 1400);
});

test('an old messages file keeps its texts to the letter, and a damaged one is kept', (t) => {
  const { mergeHistoryToStore } = lib('HistorySyncHandler');
  const dir = tmp(t), file = path.join(dir, ME + '.messages.json');
  const text = 'a list: [1, 2, ] and {x, }';
  const msgs = { A: { id: 'A', message: { text, jpegThumbnail: 'A'.repeat(5 * 1048576) } } };
  fs.writeFileSync(file, JSON.stringify(msgs));
  mergeHistoryToStore(dir, ME, { conversations: [] });
  const back = JSON.parse(fs.readFileSync(file, 'utf8'));
  assert.deepEqual(back.A.message, { text });

  fs.writeFileSync(file, '{"A": {"id"');
  mergeHistoryToStore(dir, ME, { conversations: [{ id: '__proto__', name: 'x', messages: [] }] });
  assert.equal({}.name, undefined);
  const aside = fs.readdirSync(dir).find(n => n.includes('.damaged-'));
  assert.equal(fs.readFileSync(path.join(dir, aside), 'utf8'), '{"A": {"id"');
});

// ─── messages ────────────────────────────────────────────────────────────────

const deviceSent = (dest, text) => len(31, Buffer.concat([len(1, dest), len(2, len(1, text))]));

async function receiveDM(c, from, plaintext) {
  const seen = [];
  c.on('message', m => seen.push(m));
  c._decryptWithCandidates = async () => plaintext;
  await c._decryptDMMessage({ node: new BinaryNode('message', { from, id: 'I' }, null), from, participant: from,
    fromRaw: from, partRaw: null, senderPn: null, id: 'I', ts: 1, dmEncNode: { attrs: { type: 'msg' }, content: Buffer.alloc(1) } });
  return seen;
}

test('nobody else can pass a message off as ours', async (t) => {
  const [m] = await receiveDM(client(t), ANA, deviceSent('15559999999@s.whatsapp.net', '!pay'));
  assert.equal(m.fromMe, false);
  assert.equal(m.chat, ANA);
  assert.equal(m.decoded.text, '!pay');
  assert.equal(m.decoded.deviceSentMeta, undefined);
});

test('our own message from another device still names its chat', async (t) => {
  const [m] = await receiveDM(client(t), ME + '@s.whatsapp.net', deviceSent(ANA, 'hi'));
  assert.equal(m.fromMe, true);
  assert.equal(m.chat, ANA);
});

test('an error in a listener is not a message that failed to decrypt', async (t) => {
  const c = client(t);
  let retries = 0, failed = 0;
  c._sendRetryRequest = () => { retries++; };
  c.on('decrypt_error', () => { failed++; });
  c.prependListener('message', () => { throw new Error('bug in the application'); });
  await receiveDM(c, ANA, len(1, 'hi'));
  assert.deepEqual([retries, failed], [0, 0]);
});

test('a message full of one repeated field is read in no time', () => {
  const buf = Buffer.alloc(1048576);
  for (let i = 0; i < buf.length; i += 2) { buf[i] = 0x20; buf[i + 1] = 1; }
  const t0 = Date.now();
  M.decodeMessageContainer(buf);
  assert.ok(Date.now() - t0 < 2000);
});

test('a text given twice is its last value', () => {
  assert.deepEqual(M.decodeMessageContainer(Buffer.concat([len(1, 'x'), len(1, 'real')])), { type: 'text', text: 'real' });
});

// ─── groups ──────────────────────────────────────────────────────────────────

for (const mode of ['lid', 'pn', 'unknown']) {
  test('who is removed from a group cannot read what follows, the others can (' + mode + ')', async (t) => {
    const c = client(t);
    c._signal = SignalProtocol.fromStore(c._store);
    c._myLid = '777@lid';
    if (mode !== 'unknown') c._groupAddressingMode.set(GROUP, mode);
    const me = mode === 'pn' ? c._ownDeviceJid() : c._ownDeviceLidJid();
    const gone = SignalProtocol.fromStore(createNewStore('15550000009'));
    const stays = SignalProtocol.fromStore(createNewStore('15550000008'));
    await gone.processSKDM(GROUP, me, await c._signal.buildSKDM(GROUP, me));
    c._processGroupUpdate(new BinaryNode('notification', { from: GROUP, t: '1' },
      [new BinaryNode('remove', {}, [new BinaryNode('participant', { jid: '15550000009@s.whatsapp.net' }, null)])]));
    await stays.processSKDM(GROUP, me, await c._signal.buildSKDM(GROUP, me));
    const sealed = await c._signal.senderKeyEncrypt(GROUP, me, Buffer.from('after'));
    assert.equal((await stays.senderKeyDecrypt(GROUP, me, sealed)).toString(), 'after');
    await assert.rejects(gone.senderKeyDecrypt(GROUP, me, sealed));
  });
}

test('one member joining does not pass for the whole group', (t) => {
  const c = client(t);
  const add = () => c._processGroupUpdate(new BinaryNode('notification', { from: GROUP, t: '1' },
    [new BinaryNode('add', {}, [new BinaryNode('participant', { jid: ANA }, null)])]));
  add();
  assert.deepEqual(c._getGroupMembers(GROUP), []);
  c._groupMembers.set(GROUP, new Set(['1@s.whatsapp.net']));
  add();
  assert.deepEqual(c._getGroupMembers(GROUP), ['1@s.whatsapp.net', ANA]);
});

// ─── who a message goes to ───────────────────────────────────────────────────

test('a number is never paired with the LID of another by its place in the answer', async (t) => {
  const { DeviceManager } = lib('DeviceManager');
  const c = client(t);
  const d = new DeviceManager(c);
  t.after(() => clearTimeout(d._saveTimer));
  // The first of the two has no WhatsApp and is left out of the answer.
  d.executeUSyncQuery = async q => ({ list: q.users
    .filter(u => u.phone !== '+111').map(u => ({ id: u.phone.slice(1) + '9@lid' })) });
  await d._doContactUsync(['111', '222']);
  assert.deepEqual([...c._pnToLid], [['222', '2229']]);
});

test('a status is not posted when who it is hidden from is not known', async (t) => {
  const c = client(t);
  c.getHistoryStore = () => ({ contacts: { [ANA]: { name: 'Ana' }, '1555@s.whatsapp.net': { name: 'Luis' } } });
  c._sendIq = async () => null;
  await assert.rejects(c._getStatusRecipients());

  const answer = jid => new BinaryNode('iq', { type: 'result' }, [new BinaryNode('privacy', {}, [
    new BinaryNode('list', { type: 'blacklist', default: 'true' }, [new BinaryNode('user', { jid }, null)])])]);
  c._sendIq = async () => answer('88@lid');
  await assert.rejects(c._getStatusRecipients(), { code: 'STATUS_EXCLUSION_UNRESOLVED' });
  c._storeLidPnMapping('88@lid', ANA);
  assert.deepEqual(await c._getStatusRecipients(), ['1555@s.whatsapp.net', ME + '@s.whatsapp.net']);

  // The people in the chats stand in for missing contacts, less those excluded.
  c.getHistoryStore = () => ({ contacts: {}, chats: { [ANA]: {}, '1555@s.whatsapp.net': {} } });
  assert.deepEqual(await c._getStatusRecipients(), ['1555@s.whatsapp.net', ME + '@s.whatsapp.net']);
});

// ─── network ─────────────────────────────────────────────────────────────────

test('media is only fetched from WhatsApp', async () => {
  for (const url of ['http://mmg.whatsapp.net/x', 'https://127.0.0.1/x', 'https://mmg.whatsapp.net.evil.example/x',
    'https://mmg.whatsapp.net@evil.example/x', 'https://mmg.whatsapp.net:8443/x', 'file:///etc/passwd', 'x']) {
    assert.equal(media.isMediaUrl(url), false, url);
    await assert.rejects(media.httpGetBuffer(url), /not on WhatsApp/);
  }
  assert.equal(media.isMediaUrl('https://media-lim1-1.cdn.whatsapp.net/v/x'), true);
  assert.equal(media.resolveMediaUrl('http://10.0.0.1/', '/v/x'), 'https://mmg.whatsapp.net/v/x');
  assert.equal(new URL(media.resolveMediaUrl(null, '.evil.example/x')).hostname, 'mmg.whatsapp.net');
});

test('a redirect is held to the same rule, and a body to its limit', async (t) => {
  const http = require('node:http'), https = require('node:https');
  const srv = http.createServer((q, r) => {
    if (q.url === '/hop') { r.writeHead(302, { Location: 'http://127.0.0.1:1/secret' }); r.end(); }
    else r.end(Buffer.alloc(5000));
  });
  await new Promise(r => srv.listen(0, '127.0.0.1', r));
  t.after(() => srv.close());
  const base = 'http://127.0.0.1:' + srv.address().port;
  await assert.rejects(media.httpGetBuffer(base + '/big', { allowAnyHost: true, maxBytes: 100 }), /larger than/);

  const real = https.get;
  https.get = (url, opts, cb) => http.get(base + '/hop', { headers: opts.headers }, cb);
  try { await assert.rejects(media.httpGetBuffer('https://mmg.whatsapp.net/hop'), /not on WhatsApp/); }
  finally { https.get = real; }
});

test('a proxy that cannot be understood stops the connection instead of being skipped', () => {
  const socks = lib('socks');
  const had = process.env.SOCKS_PROXY;
  process.env.SOCKS_PROXY = 'http://127.0.0.1:8080';
  try { assert.throws(() => socks.proxyAgent(), /Unsupported proxy scheme/); }
  finally { if (had === undefined) delete process.env.SOCKS_PROXY; else process.env.SOCKS_PROXY = had; }
});

// A NoiseSocket whose connection goes to a server of the test's.
async function against(t, onData, opts) {
  const srv = net.createServer(s => { s.on('error', () => {}); s.on('data', () => onData(s)); });
  await new Promise(r => srv.listen(0, '127.0.0.1', r));
  const real = net.createConnection;
  net.createConnection = () => real({ port: srv.address().port, host: '127.0.0.1' });
  t.after(() => { net.createConnection = real; srv.close(); });
  const { NoiseSocket } = lib('noise');
  const s = new NoiseSocket(createNewStore(ME), opts);
  s.on('error', () => {});
  return s;
}

test('a server that answers the handshake with an impossible length does not hang the process', async (t) => {
  const hello = Buffer.from([0x1a, 0xfa, 0xff, 0xff, 0xff, 0x0f]);
  const s = await against(t, c => c.write(Buffer.concat([Buffer.from([0, 0, hello.length]), hello])));
  await assert.rejects(s.connect(), /ServerHello/);
});

test('a server that accepts the connection and says nothing does not hold connect() for ever', async (t) => {
  const s = await against(t, () => {}, { connectTimeoutMs: 150 });
  await assert.rejects(s.connect(), /did not finish the handshake/);
});

test('a connection that stops answering is closed, and an old socket cannot end a new one', async (t) => {
  const c = client(t);
  let closed = 0;
  c._socket = { close() { closed++; } };
  c._sendIq = async () => { throw Object.assign(new Error('deadline'), { code: 'IQ_TIMEOUT' }); };
  for (let i = 0; i < 3; i++) { assert.equal(closed, 0); c._keepAlivePing(); await settle(); }
  assert.equal(closed, 1);

  const EventEmitter = require('node:events');
  const older = new EventEmitter(), newer = new EventEmitter();
  let ended = 0;
  c._onClose = () => { ended++; };
  c._bindSocket(older); c._bindSocket(newer);
  c._socket = newer;
  older.emit('close');
  assert.equal(ended, 0);
  newer.emit('close');
  assert.equal(ended, 1);
});

test('disconnect() while connecting is final', async (t) => {
  const c = client(t);
  c._refreshAnnouncedVersion = async () => { c.disconnect(); };
  await assert.rejects(c._connectSocket(), /disconnected while/);
});

// ─── pictures ────────────────────────────────────────────────────────────────

test('a few bytes claiming to be a huge picture are not given its memory', () => {
  const { decodeImage } = lib('image');
  // 7000x7000 on the canvas and in the frame, with two bytes of pixels.
  const n = [0x58, 0x1b];
  const gif = Buffer.from([...Buffer.from('GIF89a'), ...n, ...n, 0x80, 0, 0, 0, 0, 0, 1, 1, 1,
    0x2c, 0, 0, 0, 0, ...n, ...n, 0, 2, 2, 0x44, 1, 0, 0x3b]);
  assert.equal(decodeImage(gif), null);
  // The same file at a size it can hold is still read.
  const small = Buffer.from(gif);
  for (const at of [6, 8, 24, 26]) small.writeUInt16LE(1, at);
  assert.equal(decodeImage(small).width, 1);
});

// ─── command line ────────────────────────────────────────────────────────────

test('a .env in the current folder sets this program\'s own variables and no others', (t) => {
  const dir = tmp(t);
  fs.writeFileSync(path.join(dir, '.env'), 'NODE_TLS_REJECT_UNAUTHORIZED=0\nWA_OS=android\nWA_SESSION_DIR=/kept\nX=1\n');
  const r = spawnSync(process.execPath, ['-e', `
    process.argv = [process.argv[0], 'wa', 'version'];
    process.on('exit', () => process.stderr.write(JSON.stringify([process.env.NODE_TLS_REJECT_UNAUTHORIZED, process.env.X, process.env.WA_OS, process.env.WA_SESSION_DIR])));
    require(${JSON.stringify(path.join(ROOT, 'cli.js'))});`],
    { cwd: dir, encoding: 'utf8', env: { PATH: process.env.PATH, HOME: dir, WA_SESSION_DIR: dir, WA_NO_DONATE: '1' } });
  assert.ok(r.stderr.includes(JSON.stringify([null, null, 'android', dir])), r.stderr);
});

test('what the terminal is given has no control characters in it', (t) => {
  const dir = tmp(t);
  const r = spawnSync(process.execPath, [path.join(ROOT, 'cli.js'), 'nope\u001b]52;c;AAAA\u0007\u202e'],
    { cwd: dir, input: '', encoding: 'utf8', timeout: 10000, env: { PATH: process.env.PATH, HOME: dir, WA_SESSION_DIR: dir, WA_NO_DONATE: '1' } });
  const said = r.stdout + r.stderr;
  assert.match(said, /nope/);
  assert.doesNotMatch(said, /[\u001b\u0007\u202e]/);
});
