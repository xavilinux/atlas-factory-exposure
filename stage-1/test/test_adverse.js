'use strict';

const assert = require('assert');
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const { parseStrictJson } = require('../src/json');

function req(port, method, urlPath, { token, idemKey, body, rawBody } = {}) {
  return new Promise((resolve, reject) => {
    const payload = rawBody !== undefined ? rawBody : (body !== undefined ? JSON.stringify(body) : '');
    const headers = {};
    if (token !== undefined) headers['Authorization'] = `Bearer ${token}`;
    if (idemKey !== undefined) headers['Idempotency-Key'] = idemKey;
    if (payload.length > 0) {
      headers['Content-Type'] = 'application/json';
      headers['Content-Length'] = Buffer.byteLength(payload);
    }
    const r = http.request({ hostname: '127.0.0.1', port, method, path: urlPath, headers }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        if (text.length > 0) {
          try { json = parseStrictJson(text); } catch (_) { json = null; }
        }
        resolve({ status: res.statusCode, text, json });
      });
    });
    r.on('error', reject);
    if (payload.length > 0) r.write(payload);
    r.end();
  });
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const s = http.createServer();
    s.listen(0, '127.0.0.1', () => {
      const p = s.address().port;
      s.close(() => resolve(p));
    });
    s.on('error', reject);
  });
}

async function waitForHealth(port, timeoutMs = 10000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await req(port, 'GET', '/health');
      if (res.status === 200) return;
    } catch (_) {}
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error('Server did not become healthy within timeout');
}

function spawnServer(port, dataDir) {
  const serverPath = path.join(__dirname, '..', 'src', 'server.js');
  const child = spawn(process.execPath, [serverPath], {
    env: { ...process.env, PORT: String(port), DATA_DIR: dataDir },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  return child;
}

async function killHard(child) {
  return new Promise((resolve) => {
    if (child.exitCode !== null) return resolve();
    child.once('exit', () => resolve());
    child.kill('SIGKILL');
  });
}

async function run() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'exp-s1-adverse-'));
  let port = await getFreePort();
  let child = spawnServer(port, tmpDir);

  try {
    await waitForHealth(port);

    // Reset baseline fleet
    let res = await req(port, 'POST', '/_test/reset', {
      body: {
        teams: [{ team_id: 't1', token: 'tok-t1' }],
        deployments: [
          { deployment_id: 'd1', team_id: 't1', criticality: 5, windows: [0, 1, 2, 3, 4, 5, 6] },
        ],
        feed_token: 'tok-feed',
        scanner_token: 'tok-scan',
        ops_token: 'tok-ops',
      },
    });
    assert.strictEqual(res.status, 204);

    // 1. Strict JSON type adverse cases (1.0 float, 1e1, booleans, duplicate keys, __proto__, deep nesting)
    const badJsonCases = [
      ['float day 1.0', '{"package":"libz","version":"1.0.0","day":1.0}'],
      ['exp day 1e1', '{"package":"libz","version":"1.0.0","day":1e1}'],
      ['bool day true', '{"package":"libz","version":"1.0.0","day":true}'],
      ['string day "1"', '{"package":"libz","version":"1.0.0","day":"1"}'],
      ['negative day', '{"package":"libz","version":"1.0.0","day":-1}'],
      ['duplicate key', '{"package":"libz","version":"1.0.0","day":1,"day":2}'],
      ['proto key', '{"__proto__":{"polluted":true},"package":"libz","version":"1.0.0","day":1}'],
      ['deep nesting', '['.repeat(100) + ']'.repeat(100)],
      ['trailing garbage', '{"package":"libz","version":"1.0.0","day":1} extra'],
      ['empty body', ''],
    ];
    for (const [label, raw] of badJsonCases) {
      res = await req(port, 'POST', '/releases', { token: 'tok-feed', idemKey: 'bad-json', rawBody: raw });
      assert.strictEqual(res.status, 422, `Expected 422 for ${label}, got ${res.status}: ${res.text}`);
      assert.strictEqual(res.json.error.code, 'validation_failed');
    }

    // 2. Idempotency-Key length boundaries (200 ok, 201 -> 422, empty -> 422)
    res = await req(port, 'POST', '/releases', {
      token: 'tok-feed', idemKey: 'k'.repeat(201),
      body: { package: 'libz', version: '1.0.0', day: 0 },
    });
    assert.strictEqual(res.status, 422);
    res = await req(port, 'POST', '/releases', {
      token: 'tok-feed', idemKey: 'k'.repeat(200),
      body: { package: 'libz', version: '1.0.0', day: 0 },
    });
    assert.strictEqual(res.status, 201);

    // 3. Concurrency: 50 concurrent releases + 50 concurrent duplicate idempotency retries + mixed reads/writes
    const t0 = Date.now();
    const relPromises = [];
    for (let i = 1; i <= 50; i++) {
      relPromises.push(req(port, 'POST', '/releases', {
        token: 'tok-feed',
        idemKey: `conc-rel-${i}`,
        body: { package: 'libz', version: `1.${i}.0`, day: 1 },
      }));
    }
    const relResults = await Promise.all(relPromises);
    const concRelMs = Date.now() - t0;
    for (const r of relResults) assert.strictEqual(r.status, 201, r.text);
    console.log(`  50 concurrent POST /releases: ${concRelMs} ms`);
    assert(concRelMs < 1000, `50 concurrent writes took too long: ${concRelMs} ms`);

    // 50 concurrent identical retries on POST /advisories with SAME Idempotency-Key
    const dupPromises = [];
    for (let i = 0; i < 50; i++) {
      dupPromises.push(req(port, 'POST', '/advisories', {
        token: 'tok-feed',
        idemKey: 'conc-adv-same-key',
        body: {
          advisory_id: 'A-CONC',
          package: 'libz',
          ranges: [{ introduced: '1.0.0', fixed: '1.10.0' }],
          severity: 95,
          likelihood: 800,
          day: 2,
        },
      }));
    }
    const dupResults = await Promise.all(dupPromises);
    for (const r of dupResults) {
      assert.strictEqual(r.status, 201, r.text);
      assert.strictEqual(r.json.advisory.advisory_id, 'A-CONC');
    }

    // Scan d1 and trigger a refusal (409 unknown_release) to test durability of refusals!
    res = await req(port, 'POST', '/deployments/d1/scans', {
      token: 'tok-scan', idemKey: 'scan-d1-ok',
      body: { day: 3, packages: [{ package: 'libz', version: '1.1.0' }] },
    });
    assert.strictEqual(res.status, 200);
    res = await req(port, 'POST', '/deployments/d1/scans', {
      token: 'tok-scan', idemKey: 'scan-d1-refused',
      body: { day: 3, packages: [{ package: 'libz', version: '99.99.99' }] },
    });
    assert.strictEqual(res.status, 409);
    assert.strictEqual(res.json.error.code, 'unknown_release');

    // Rotate scanner token and make a plan
    res = await req(port, 'POST', '/tokens', {
      token: 'tok-ops', idemKey: 'rot-scan',
      body: { role: 'scanner', token: 'tok-scan-v2', day: 4 },
    });
    assert.strictEqual(res.status, 200);
    res = await req(port, 'POST', '/plans', {
      token: 'tok-ops', idemKey: 'plan-4',
      body: { day: 4, slots: 5 },
    });
    assert.strictEqual(res.status, 201);
    const planUpgradesBeforeCrash = res.json.plan.upgrades;

    // 4. REAL HARD CRASH (SIGKILL) + TORN WAL TAIL RECOVERY!
    await killHard(child);

    // Append partial garbage bytes to WAL to simulate mid-write power loss / SIGKILL
    const walFiles = fs.readdirSync(tmpDir).filter((f) => /^wal-\d+\.bin$/.test(f));
    assert(walFiles.length >= 1, 'Expected WAL file on disk');
    const latestWal = path.join(tmpDir, walFiles.sort().pop());
    fs.appendFileSync(latestWal, Buffer.from([0x00, 0x00, 0x01, 0x00, 0xde, 0xad, 0xbe, 0xef, 0x7b, 0x22]));

    // Restart server on same DATA_DIR
    port = await getFreePort();
    child = spawnServer(port, tmpDir);
    await waitForHealth(port);

    // Verify ALL state survived SIGKILL + torn tail!
    res = await req(port, 'GET', '/summary', { token: 'tok-ops' });
    assert.strictEqual(res.status, 200);
    assert.strictEqual(res.json.day, 4n);
    assert.strictEqual(res.json.open_exposures, 1n);
    assert.strictEqual(res.json.risk, 475n); // 5 * 95

    // Old scanner token still rejected; new scanner token works AND remembers old idempotency refusal!
    res = await req(port, 'POST', '/deployments/d1/scans', {
      token: 'tok-scan', idemKey: 'any', body: { day: 5, packages: [] },
    });
    assert.strictEqual(res.status, 401);
    res = await req(port, 'POST', '/deployments/d1/scans', {
      token: 'tok-scan-v2', idemKey: 'scan-d1-refused',
      body: { day: 3, packages: [{ package: 'libz', version: '99.99.99' }] },
    });
    assert.strictEqual(res.status, 409);
    assert.strictEqual(res.json.error.code, 'unknown_release');

    // Plan retry returns exact same plan; different key for day 4 returns already_planned
    res = await req(port, 'POST', '/plans', {
      token: 'tok-ops', idemKey: 'plan-4', body: { day: 4, slots: 5 },
    });
    assert.strictEqual(res.status, 201);
    assert.deepStrictEqual(res.json.plan.upgrades, planUpgradesBeforeCrash);
    res = await req(port, 'POST', '/plans', {
      token: 'tok-ops', idemKey: 'plan-4-other', body: { day: 4, slots: 1 },
    });
    assert.strictEqual(res.status, 409);
    assert.strictEqual(res.json.error.code, 'already_planned');

    // 5. Huge arbitrary-precision integer day (> Number.MAX_SAFE_INTEGER) + SIGKILL durability
    const HUGE_DAY = '9007199254740993'; // 2^53 + 1
    const HUGE_DAY_PLUS_7 = '9007199254741000';
    const HUGE_DAY_PLUS_8 = '9007199254741001';
    res = await req(port, 'POST', '/advisories', {
      token: 'tok-feed', idemKey: 'adv-huge-day',
      rawBody: `{"advisory_id":"A-HUGE","package":"libz","ranges":[{"introduced":"1.0.0","fixed":"1.5.0"}],"severity":90,"likelihood":0,"day":${HUGE_DAY}}`,
    });
    assert.strictEqual(res.status, 201, res.text);
    assert.strictEqual(res.json.advisory.published_day, BigInt(HUGE_DAY));

    // At HUGE_DAY + 7 (== fix_by): NOT overdue!
    res = await req(port, 'POST', '/plans', {
      token: 'tok-ops', idemKey: 'plan-huge-7',
      rawBody: `{"day":${HUGE_DAY_PLUS_7},"slots":0}`,
    });
    assert.strictEqual(res.status, 201);
    res = await req(port, 'GET', '/exposures?deployment_id=d1', { token: 'tok-ops' });
    const hugeExp1 = res.json.exposures.find((e) => e.advisory_id === 'A-HUGE');
    assert.strictEqual(hugeExp1.fix_by, BigInt(HUGE_DAY_PLUS_7));
    assert.strictEqual(hugeExp1.overdue, false);

    // At HUGE_DAY + 8 (> fix_by): OVERDUE!
    res = await req(port, 'POST', '/plans', {
      token: 'tok-ops', idemKey: 'plan-huge-8',
      rawBody: `{"day":${HUGE_DAY_PLUS_8},"slots":0}`,
    });
    assert.strictEqual(res.status, 201);
    res = await req(port, 'GET', '/exposures?deployment_id=d1', { token: 'tok-ops' });
    const hugeExp2 = res.json.exposures.find((e) => e.advisory_id === 'A-HUGE');
    assert.strictEqual(hugeExp2.overdue, true);

    // Export, reset, import, SIGKILL, restart -> huge BigInt day still 100% exact!
    const exp = await req(port, 'GET', '/_test/export');
    assert.strictEqual(exp.status, 200);
    await req(port, 'POST', '/_test/reset', {
      body: { teams: [], deployments: [], feed_token: 'f', scanner_token: 's', ops_token: 'o' },
    });
    res = await req(port, 'POST', '/_test/import', { rawBody: exp.text });
    assert.strictEqual(res.status, 204);

    await killHard(child);
    port = await getFreePort();
    child = spawnServer(port, tmpDir);
    await waitForHealth(port);

    res = await req(port, 'GET', '/summary', { token: 'tok-ops' });
    assert.strictEqual(res.status, 200);
    assert.strictEqual(res.json.day, BigInt(HUGE_DAY_PLUS_8));
    assert.strictEqual(res.json.overdue, 2n);

    console.log('ALL ADVERSE, CONCURRENCY, HUGE-INT, AND SIGKILL CRASH RECOVERY TESTS PASSED!');
  } finally {
    await killHard(child);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
