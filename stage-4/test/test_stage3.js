'use strict';

const assert = require('assert');
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');

const { createApp } = require('../src/server');
const { parseStrictJson, stringifyJson } = require('../src/json');
const { isDeploymentEcoValid } = require('../src/planner');

function toPlain(v) {
  if (v === null || typeof v !== 'object') return v;
  if (Array.isArray(v)) return v.map(toPlain);
  const out = {};
  for (const k of Object.keys(v)) out[k] = toPlain(v[k]);
  return out;
}

function req(port, method, urlPath, opts = {}) {
  return new Promise((resolve, reject) => {
    const headers = Object.assign({}, opts.headers || {});
    if (opts.token) headers['Authorization'] = `Bearer ${opts.token}`;
    if (opts.idemKey !== undefined) headers['Idempotency-Key'] = opts.idemKey;
    let bodyStr = null;
    if (opts.rawBody !== undefined) {
      bodyStr = opts.rawBody;
      headers['Content-Type'] = headers['Content-Type'] || 'application/json';
      headers['Content-Length'] = Buffer.byteLength(bodyStr);
    } else if (opts.body !== undefined) {
      bodyStr = stringifyJson(opts.body);
      headers['Content-Type'] = 'application/json';
      headers['Content-Length'] = Buffer.byteLength(bodyStr);
    }
    const r = http.request({ host: '127.0.0.1', port, method, path: urlPath, headers }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        if (text.length > 0) {
          try { json = toPlain(parseStrictJson(text)); } catch (_) { json = null; }
        }
        resolve({ status: res.statusCode, text, json });
      });
    });
    r.on('error', reject);
    if (bodyStr !== null) r.write(bodyStr);
    r.end();
  });
}

function assertErr(res, status, code) {
  assert.strictEqual(res.status, status, `Expected HTTP ${status}, got ${res.status}: ${res.text}`);
  assert(res.json && res.json.error, `Expected error object: ${res.text}`);
  assert.strictEqual(res.json.error.code, code, `Expected error code '${code}', got '${res.json.error.code}': ${res.text}`);
}

async function waitForHealth(port, timeoutMs = 10000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const r = await req(port, 'GET', '/health');
      if (r.status === 200) return;
    } catch (_) {}
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error('Server did not become healthy in time');
}

async function run() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'exp-s3-test-'));
  const app = createApp(tmpDir);
  await new Promise((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  const port = app.server.address().port;

  try {
    const baseReset = {
      teams: [
        { team_id: 't1', token: 'tok-t1' },
        { team_id: 't2', token: 'tok-t2' },
      ],
      deployments: [
        { deployment_id: 'd1', team_id: 't1', criticality: 3, windows: [0, 1, 2, 3, 4, 5, 6] },
        { deployment_id: 'd2', team_id: 't2', criticality: 2, windows: [0, 1, 2, 3, 4, 5, 6] },
      ],
      feed_token: 'tok-feed',
      scanner_token: 'tok-scan',
      ops_token: 'tok-ops',
    };

    // =========================================================================
    // 1. POST /releases `requires` validation & response contract
    // =========================================================================
    let res = await req(port, 'POST', '/_test/reset', { body: baseReset });
    assert.strictEqual(res.status, 204);

    // Release without requires -> returns requires: []
    res = await req(port, 'POST', '/releases', {
      token: 'tok-feed', idemKey: 'r-no-req',
      body: { ecosystem: 'wren', package: 'libz', version: '1.0.0', day: 0 },
    });
    assert.strictEqual(res.status, 201);
    assert.deepStrictEqual(res.json.release, {
      ecosystem: 'wren', package: 'libz', version: '1.0.0', day: 0n, requires: [],
    });

    // Release with empty requires: []
    res = await req(port, 'POST', '/releases', {
      token: 'tok-feed', idemKey: 'r-empty-req',
      body: { ecosystem: 'wren', package: 'libz', version: '1.1.0', day: 0, requires: [] },
    });
    assert.strictEqual(res.status, 201);
    assert.deepStrictEqual(res.json.release.requires, []);

    // Release with valid requires (referencing a package not yet released!)
    res = await req(port, 'POST', '/releases', {
      token: 'tok-feed', idemKey: 'r-valid-req',
      body: {
        ecosystem: 'wren', package: 'app', version: '1.0.0', day: 0,
        requires: [
          { package: 'libz', range: { introduced: '1.0.0', fixed: '2.0.0' } },
          { package: 'future-pkg', range: { introduced: null, fixed: '3.0.0' } },
        ],
      },
    });
    assert.strictEqual(res.status, 201);
    assert.deepStrictEqual(res.json.release.requires, [
      { package: 'libz', range: { introduced: '1.0.0', fixed: '2.0.0' } },
      { package: 'future-pkg', range: { introduced: null, fixed: '3.0.0' } },
    ]);

    // Invalid requires cases (all 422):
    const badRequiresCases = [
      // null requires
      { ecosystem: 'wren', package: 'p', version: '1.0.0', day: 0, requires: null },
      // non-array requires
      { ecosystem: 'wren', package: 'p', version: '1.0.0', day: 0, requires: {} },
      // self-requirement
      { ecosystem: 'wren', package: 'p', version: '1.0.0', day: 0, requires: [{ package: 'p', range: { introduced: null, fixed: null } }] },
      // duplicate required package
      {
        ecosystem: 'wren', package: 'p', version: '1.0.0', day: 0,
        requires: [
          { package: 'libz', range: { introduced: null, fixed: '2.0.0' } },
          { package: 'libz', range: { introduced: '1.0.0', fixed: null } },
        ],
      },
      // 11 requirements (> 10)
      {
        ecosystem: 'wren', package: 'p', version: '1.0.0', day: 0,
        requires: Array.from({ length: 11 }, (_, i) => ({
          package: `dep-${i}`, range: { introduced: null, fixed: null },
        })),
      },
      // extra field in requirement object
      { ecosystem: 'wren', package: 'p', version: '1.0.0', day: 0, requires: [{ package: 'libz', range: { introduced: null, fixed: null }, extra: 1 }] },
      // missing range
      { ecosystem: 'wren', package: 'p', version: '1.0.0', day: 0, requires: [{ package: 'libz' }] },
      // missing package
      { ecosystem: 'wren', package: 'p', version: '1.0.0', day: 0, requires: [{ range: { introduced: null, fixed: null } }] },
      // invalid range version for ecosystem (plain rejects wren prerelease)
      { ecosystem: 'plain', package: 'p', version: '1.0.0', day: 0, requires: [{ package: 'libz', range: { introduced: '1.0.0-rc.1', fixed: null } }] },
      // introduced >= fixed in heron equivalence
      { ecosystem: 'heron', package: 'p', version: '1.0', day: 0, requires: [{ package: 'libz', range: { introduced: '2.0', fixed: '2.0.0' } }] },
      // invalid package name
      { ecosystem: 'wren', package: 'p', version: '1.0.0', day: 0, requires: [{ package: 'Bad_Pkg', range: { introduced: null, fixed: null } }] },
    ];
    for (let i = 0; i < badRequiresCases.length; i++) {
      res = await req(port, 'POST', '/releases', {
        token: 'tok-feed', idemKey: `r-bad-${i}`, body: badRequiresCases[i],
      });
      assertErr(res, 422, 'validation_failed');
    }

    // Exactly 10 requirements succeeds
    res = await req(port, 'POST', '/releases', {
      token: 'tok-feed', idemKey: 'r-ten-reqs',
      body: {
        ecosystem: 'wren', package: 'big-app', version: '1.0.0', day: 0,
        requires: Array.from({ length: 10 }, (_, i) => ({
          package: `dep-${i}`, range: { introduced: null, fixed: null },
        })),
      },
    });
    assert.strictEqual(res.status, 201);
    assert.strictEqual(res.json.release.requires.length, 10);

    // =========================================================================
    // 2. Top-level packages & `via` reachability (chains, diamonds, cycles, cross-eco, broken range)
    // =========================================================================
    res = await req(port, 'POST', '/_test/reset', { body: baseReset });
    assert.strictEqual(res.status, 204);

    const viaReleases = [
      // wren graph:
      //   api -> mid1 -> libz
      //   api -> mid2 -> libz
      //   worker -> libz
      //   solo (no incoming, no outgoing)
      //   cyc-a <-> cyc-b -> cyc-leaf   (pure cycle -> via: [])
      //   top-cyc -> c2a <-> c2b -> c2leaf  (top-level feeds cycle -> via: ['top-cyc'])
      //   broken-parent (requires broken-child >= 2.0.0, dep runs 1.0.0 -> STILL via: ['broken-parent']!)
      { ecosystem: 'wren', package: 'libz', version: '1.0.0', day: 0 },
      { ecosystem: 'wren', package: 'mid1', version: '1.0.0', day: 0, requires: [{ package: 'libz', range: { introduced: null, fixed: null } }] },
      { ecosystem: 'wren', package: 'mid2', version: '1.0.0', day: 0, requires: [{ package: 'libz', range: { introduced: null, fixed: null } }] },
      { ecosystem: 'wren', package: 'api', version: '1.0.0', day: 0, requires: [
        { package: 'mid1', range: { introduced: null, fixed: null } },
        { package: 'mid2', range: { introduced: null, fixed: null } },
      ] },
      { ecosystem: 'wren', package: 'worker', version: '1.0.0', day: 0, requires: [{ package: 'libz', range: { introduced: null, fixed: null } }] },
      { ecosystem: 'wren', package: 'solo', version: '1.0.0', day: 0 },
      { ecosystem: 'wren', package: 'cyc-a', version: '1.0.0', day: 0, requires: [{ package: 'cyc-b', range: { introduced: null, fixed: null } }] },
      { ecosystem: 'wren', package: 'cyc-b', version: '1.0.0', day: 0, requires: [
        { package: 'cyc-a', range: { introduced: null, fixed: null } },
        { package: 'cyc-leaf', range: { introduced: null, fixed: null } },
      ] },
      { ecosystem: 'wren', package: 'cyc-leaf', version: '1.0.0', day: 0 },
      { ecosystem: 'wren', package: 'top-cyc', version: '1.0.0', day: 0, requires: [{ package: 'c2a', range: { introduced: null, fixed: null } }] },
      { ecosystem: 'wren', package: 'c2a', version: '1.0.0', day: 0, requires: [{ package: 'c2b', range: { introduced: null, fixed: null } }] },
      { ecosystem: 'wren', package: 'c2b', version: '1.0.0', day: 0, requires: [
        { package: 'c2a', range: { introduced: null, fixed: null } },
        { package: 'c2leaf', range: { introduced: null, fixed: null } },
      ] },
      { ecosystem: 'wren', package: 'c2leaf', version: '1.0.0', day: 0 },
      { ecosystem: 'wren', package: 'broken-child', version: '1.0.0', day: 0 },
      { ecosystem: 'wren', package: 'broken-parent', version: '1.0.0', day: 0, requires: [
        { package: 'broken-child', range: { introduced: '2.0.0', fixed: null } },
      ] },
      // plain libz: must NOT be reached by wren worker/mid1!
      { ecosystem: 'plain', package: 'libz', version: '1.0.0', day: 0 },
      // heron equivalent version spelling check: release 2.0 requires h-child, scan reports 2.0.0
      { ecosystem: 'heron', package: 'h-child', version: '1.0', day: 0 },
      { ecosystem: 'heron', package: 'h-parent', version: '2.0', day: 0, requires: [{ package: 'h-child', range: { introduced: null, fixed: null } }] },
    ];
    for (let i = 0; i < viaReleases.length; i++) {
      res = await req(port, 'POST', '/releases', { token: 'tok-feed', idemKey: `vr-${i}`, body: viaReleases[i] });
      assert.strictEqual(res.status, 201);
    }

    res = await req(port, 'POST', '/deployments/d1/scans', {
      token: 'tok-scan', idemKey: 'scan-via',
      body: {
        day: 1,
        packages: [
          { ecosystem: 'wren', package: 'libz', version: '1.0.0' },
          { ecosystem: 'wren', package: 'mid1', version: '1.0.0' },
          { ecosystem: 'wren', package: 'mid2', version: '1.0.0' },
          { ecosystem: 'wren', package: 'api', version: '1.0.0' },
          { ecosystem: 'wren', package: 'worker', version: '1.0.0' },
          { ecosystem: 'wren', package: 'solo', version: '1.0.0' },
          { ecosystem: 'wren', package: 'cyc-a', version: '1.0.0' },
          { ecosystem: 'wren', package: 'cyc-b', version: '1.0.0' },
          { ecosystem: 'wren', package: 'cyc-leaf', version: '1.0.0' },
          { ecosystem: 'wren', package: 'top-cyc', version: '1.0.0' },
          { ecosystem: 'wren', package: 'c2a', version: '1.0.0' },
          { ecosystem: 'wren', package: 'c2b', version: '1.0.0' },
          { ecosystem: 'wren', package: 'c2leaf', version: '1.0.0' },
          { ecosystem: 'wren', package: 'broken-child', version: '1.0.0' },
          { ecosystem: 'wren', package: 'broken-parent', version: '1.0.0' },
          { ecosystem: 'plain', package: 'libz', version: '1.0.0' },
          { ecosystem: 'heron', package: 'h-child', version: '1.0.0' },
          { ecosystem: 'heron', package: 'h-parent', version: '2.0.0' }, // equivalent to 2.0!
        ],
      },
    });
    assert.strictEqual(res.status, 200);

    const viaAdvs = [
      ['ADV-LIBZ', 'wren', 'libz', '2.0.0'],
      ['ADV-API', 'wren', 'api', '2.0.0'],
      ['ADV-SOLO', 'wren', 'solo', '2.0.0'],
      ['ADV-CYCA', 'wren', 'cyc-a', '2.0.0'],
      ['ADV-CYCLEAF', 'wren', 'cyc-leaf', '2.0.0'],
      ['ADV-C2LEAF', 'wren', 'c2leaf', '2.0.0'],
      ['ADV-BROKEN', 'wren', 'broken-child', '2.0.0'],
      ['ADV-PLAIN', 'plain', 'libz', '2.0.0'],
      ['ADV-HERON', 'heron', 'h-child', '2.0'],
    ];
    for (const [id, eco, pkg, fixed] of viaAdvs) {
      res = await req(port, 'POST', '/advisories', {
        token: 'tok-feed', idemKey: `adv-${id}`,
        body: { advisory_id: id, ecosystem: eco, package: pkg, ranges: [{ introduced: null, fixed }], severity: 80, likelihood: 100, day: 1 },
      });
      assert.strictEqual(res.status, 201);
    }

    res = await req(port, 'GET', '/exposures?deployment_id=d1', { token: 'tok-ops' });
    assert.strictEqual(res.status, 200);
    const byAdv = new Map(res.json.exposures.map((e) => [e.advisory_id, e]));
    assert.deepStrictEqual(byAdv.get('ADV-LIBZ').via, ['api', 'worker']);
    assert.deepStrictEqual(byAdv.get('ADV-API').via, ['api']);
    assert.deepStrictEqual(byAdv.get('ADV-SOLO').via, ['solo']);
    assert.deepStrictEqual(byAdv.get('ADV-CYCA').via, []);
    assert.deepStrictEqual(byAdv.get('ADV-CYCLEAF').via, []);
    assert.deepStrictEqual(byAdv.get('ADV-C2LEAF').via, ['top-cyc']);
    assert.deepStrictEqual(byAdv.get('ADV-BROKEN').via, ['broken-parent']);
    assert.deepStrictEqual(byAdv.get('ADV-PLAIN').via, ['libz']);
    assert.deepStrictEqual(byAdv.get('ADV-HERON').via, ['h-parent']);

    // =========================================================================
    // 3. Stage 3 Plans (spec example, chains, cycles, broken reqs, yanked helpers, shared co-upgrades)
    // =========================================================================
    // 3a. Exact Stage 3 spec example!
    res = await req(port, 'POST', '/_test/reset', { body: baseReset });
    assert.strictEqual(res.status, 204);

    const specExRels = [
      { package: 'libz', version: '1.0.0', day: 0 },
      { package: 'libz', version: '1.1.0', day: 0 },
      { package: 'libz', version: '2.0.0', day: 0 },
      { package: 'api', version: '1.0.0', day: 0, requires: [{ package: 'libz', range: { introduced: null, fixed: '1.1.0' } }] },
      { package: 'api', version: '2.0.0', day: 0, requires: [{ package: 'libz', range: { introduced: '1.1.0', fixed: null } }] },
      { package: 'worker', version: '1.0.0', day: 0, requires: [{ package: 'libz', range: { introduced: null, fixed: '1.1.0' } }] },
      { package: 'worker', version: '2.0.0', day: 0, requires: [{ package: 'libz', range: { introduced: '1.1.0', fixed: '2.0.0' } }] },
    ];
    for (let i = 0; i < specExRels.length; i++) {
      res = await req(port, 'POST', '/releases', { token: 'tok-feed', idemKey: `se-${i}`, body: specExRels[i] });
      assert.strictEqual(res.status, 201);
    }
    res = await req(port, 'POST', '/deployments/d1/scans', {
      token: 'tok-scan', idemKey: 'se-scan',
      body: {
        day: 1,
        packages: [
          { package: 'libz', version: '1.0.0' },
          { package: 'api', version: '1.0.0' },
          { package: 'worker', version: '1.0.0' },
        ],
      },
    });
    assert.strictEqual(res.status, 200);
    res = await req(port, 'POST', '/advisories', {
      token: 'tok-feed', idemKey: 'se-adv',
      body: { advisory_id: 'A-LIBZ', package: 'libz', ranges: [{ introduced: null, fixed: '1.1.0' }], severity: 90, likelihood: 500, day: 1 },
    });
    assert.strictEqual(res.status, 201);

    // With 2 slots: NO valid set fits -> empty plan!
    res = await req(port, 'POST', '/plans', {
      token: 'tok-ops', idemKey: 'se-plan-2', body: { day: 1, slots: 2 },
    });
    assert.strictEqual(res.status, 201);
    assert.deepStrictEqual(res.json.plan.upgrades, []);

    // With 3 slots on day 2: MUST upgrade api->2.0.0, libz->1.1.0 (NOT 2.0.0!), worker->2.0.0!
    res = await req(port, 'POST', '/plans', {
      token: 'tok-ops', idemKey: 'se-plan-3', body: { day: 2, slots: 3 },
    });
    assert.strictEqual(res.status, 201);
    assert.deepStrictEqual(res.json.plan.upgrades, [
      { deployment_id: 'd1', ecosystem: 'plain', package: 'api', version: '2.0.0' },
      { deployment_id: 'd1', ecosystem: 'plain', package: 'libz', version: '1.1.0' },
      { deployment_id: 'd1', ecosystem: 'plain', package: 'worker', version: '2.0.0' },
    ]);

    // 3b. Mutual cycle co-upgrade + missing-required-package rejection + yanked helper + pre-existing broken req
    res = await req(port, 'POST', '/_test/reset', { body: baseReset });
    assert.strictEqual(res.status, 204);

    const trickyRels = [
      // Mutual cycle: a 2.0 -> b >= 2.0, b 2.0 -> a >= 2.0 (a 2.0 yanked helper b 2.0? no, b 2.0 yanked, b 2.1 good!)
      { package: 'a', version: '1.0.0', day: 0 },
      { package: 'a', version: '2.0.0', day: 0, requires: [{ package: 'b', range: { introduced: '2.0.0', fixed: null } }] },
      { package: 'b', version: '1.0.0', day: 0, requires: [{ package: 'a', range: { introduced: null, fixed: '2.0.0' } }] },
      { package: 'b', version: '2.0.0', day: 0, requires: [{ package: 'a', range: { introduced: '2.0.0', fixed: null } }] },
      { package: 'b', version: '2.1.0', day: 0, requires: [{ package: 'a', range: { introduced: '2.0.0', fixed: null } }] },
      // Missing required pkg: m 2.0 requires ghost >= 1.0 (d1 does NOT run ghost)
      { package: 'm', version: '1.0.0', day: 0 },
      { package: 'm', version: '2.0.0', day: 0, requires: [{ package: 'ghost', range: { introduced: '1.0.0', fixed: null } }] },
      // Pre-existing broken requirement: brk-parent 1.0 requires brk-child >= 2.0, d1 runs brk-child 1.0
      { package: 'brk-child', version: '1.0.0', day: 0 },
      { package: 'brk-child', version: '1.5.0', day: 0 },
      { package: 'brk-child', version: '2.0.0', day: 0 },
      { package: 'brk-parent', version: '1.0.0', day: 0, requires: [{ package: 'brk-child', range: { introduced: '2.0.0', fixed: null } }] },
      // Unrelated pkg u on d1
      { package: 'u', version: '1.0.0', day: 0 },
      { package: 'u', version: '2.0.0', day: 0 },
    ];
    for (let i = 0; i < trickyRels.length; i++) {
      res = await req(port, 'POST', '/releases', { token: 'tok-feed', idemKey: `tr-${i}`, body: trickyRels[i] });
      assert.strictEqual(res.status, 201);
    }
    // Yank b 2.0.0
    res = await req(port, 'POST', '/yanks', {
      token: 'tok-feed', idemKey: 'yank-b2', body: { package: 'b', version: '2.0.0', day: 0 },
    });
    assert.strictEqual(res.status, 200);

    res = await req(port, 'POST', '/deployments/d1/scans', {
      token: 'tok-scan', idemKey: 'tr-scan',
      body: {
        day: 1,
        packages: [
          { package: 'a', version: '1.0.0' },
          { package: 'b', version: '1.0.0' },
          { package: 'm', version: '1.0.0' },
          { package: 'brk-child', version: '1.0.0' },
          { package: 'brk-parent', version: '1.0.0' },
          { package: 'u', version: '1.0.0' },
        ],
      },
    });
    assert.strictEqual(res.status, 200);

    // Advisories on a, m, brk-child (fixed at 1.5.0!), u
    for (const [id, pkg, fixed] of [
      ['ADV-A', 'a', '2.0.0'],
      ['ADV-M', 'm', '2.0.0'],
      ['ADV-BRK', 'brk-child', '1.5.0'],
      ['ADV-U', 'u', '2.0.0'],
    ]) {
      res = await req(port, 'POST', '/advisories', {
        token: 'tok-feed', idemKey: `tr-adv-${id}`,
        body: { advisory_id: id, package: pkg, ranges: [{ introduced: null, fixed }], severity: 80, likelihood: 100, day: 1 },
      });
      assert.strictEqual(res.status, 201);
    }

    res = await req(port, 'POST', '/plans', {
      token: 'tok-ops', idemKey: 'tr-plan', body: { day: 1, slots: 10 },
    });
    assert.strictEqual(res.status, 201);
    // Must include:
    // - a -> 2.0.0 & b -> 2.1.0 (NOT yanked 2.0.0!)
    // - brk-child -> 2.0.0 (NOT 1.5.0 because brk-parent 1.0 requires brk-child >= 2.0.0!)
    // - u -> 2.0.0 (allowed despite pre-existing broken req!)
    // - Must NOT include m (m 2.0.0 requires missing ghost!)
    assert.deepStrictEqual(res.json.plan.upgrades, [
      { deployment_id: 'd1', ecosystem: 'plain', package: 'a', version: '2.0.0' },
      { deployment_id: 'd1', ecosystem: 'plain', package: 'b', version: '2.1.0' },
      { deployment_id: 'd1', ecosystem: 'plain', package: 'brk-child', version: '2.0.0' },
      { deployment_id: 'd1', ecosystem: 'plain', package: 'u', version: '2.0.0' },
    ]);

    // 3c. Shared-ecosystem co-upgrade slot sharing across deployments!
    // 5 deployments all run (wren libz 1.0.0, wren api 1.0.0) with slots = 2 -> ALL 5 upgraded in 2 slots!
    const sharedReset = {
      teams: [{ team_id: 't1', token: 'tok-t1' }],
      deployments: Array.from({ length: 5 }, (_, i) => ({
        deployment_id: `sd${i}`, team_id: 't1', criticality: 4, windows: [0, 1, 2, 3, 4, 5, 6],
      })),
      feed_token: 'tok-feed', scanner_token: 'tok-scan', ops_token: 'tok-ops',
    };
    res = await req(port, 'POST', '/_test/reset', { body: sharedReset });
    assert.strictEqual(res.status, 204);
    for (const r of [
      { ecosystem: 'wren', package: 'libz', version: '1.0.0', day: 0 },
      { ecosystem: 'wren', package: 'libz', version: '1.1.0', day: 0 },
      { ecosystem: 'wren', package: 'api', version: '1.0.0', day: 0, requires: [{ package: 'libz', range: { introduced: null, fixed: '1.1.0' } }] },
      { ecosystem: 'wren', package: 'api', version: '2.0.0', day: 0, requires: [{ package: 'libz', range: { introduced: '1.1.0', fixed: null } }] },
    ]) {
      res = await req(port, 'POST', '/releases', { token: 'tok-feed', idemKey: `sh-${r.package}-${r.version}`, body: r });
      assert.strictEqual(res.status, 201);
    }
    for (let i = 0; i < 5; i++) {
      res = await req(port, 'POST', `/deployments/sd${i}/scans`, {
        token: 'tok-scan', idemKey: `sh-scan-${i}`,
        body: { day: 1, packages: [{ ecosystem: 'wren', package: 'libz', version: '1.0.0' }, { ecosystem: 'wren', package: 'api', version: '1.0.0' }] },
      });
      assert.strictEqual(res.status, 200);
    }
    res = await req(port, 'POST', '/advisories', {
      token: 'tok-feed', idemKey: 'sh-adv',
      body: { advisory_id: 'ADV-SH', ecosystem: 'wren', package: 'libz', ranges: [{ introduced: null, fixed: '1.1.0' }], severity: 90, likelihood: 500, day: 1 },
    });
    assert.strictEqual(res.status, 201);

    res = await req(port, 'POST', '/plans', {
      token: 'tok-ops', idemKey: 'sh-plan', body: { day: 1, slots: 2 },
    });
    assert.strictEqual(res.status, 201);
    // 10 upgrades across 5 deployments, taking ONLY 2 shared slots!
    assert.strictEqual(res.json.plan.upgrades.length, 10);

    // 3d. Rule 4 negative-savings co-upgrade + two conflicting exposed packages on same deployment
    res = await req(port, 'POST', '/_test/reset', { body: baseReset });
    assert.strictEqual(res.status, 204);
    for (const r of [
      // target libz: 1.0 -> 2.0 closes minor exposure (sev 30), requires helper >= 2.0
      // helper: 1.0 (clean) -> 2.0 (has sev 95 advisory!)
      // With slots = 5 and nothing else closeable, Rule 4 STILL requires upgrading {libz->2.0, helper->2.0}!
      { package: 'helper', version: '1.0.0', day: 0 },
      { package: 'helper', version: '2.0.0', day: 0 },
      { package: 'libz', version: '1.0.0', day: 0 },
      { package: 'libz', version: '2.0.0', day: 0, requires: [{ package: 'helper', range: { introduced: '2.0.0', fixed: null } }] },
    ]) {
      res = await req(port, 'POST', '/releases', { token: 'tok-feed', idemKey: `neg-${r.package}-${r.version}`, body: r });
      assert.strictEqual(res.status, 201);
    }
    res = await req(port, 'POST', '/deployments/d1/scans', {
      token: 'tok-scan', idemKey: 'neg-scan',
      body: { day: 1, packages: [{ package: 'helper', version: '1.0.0' }, { package: 'libz', version: '1.0.0' }] },
    });
    assert.strictEqual(res.status, 200);
    res = await req(port, 'POST', '/advisories', {
      token: 'tok-feed', idemKey: 'neg-adv1',
      body: { advisory_id: 'A-LOW', package: 'libz', ranges: [{ introduced: null, fixed: '2.0.0' }], severity: 30, likelihood: 0, day: 1 },
    });
    assert.strictEqual(res.status, 201);
    res = await req(port, 'POST', '/advisories', {
      token: 'tok-feed', idemKey: 'neg-adv2',
      body: { advisory_id: 'A-TRAP', package: 'helper', ranges: [{ introduced: '2.0.0', fixed: null }], severity: 95, likelihood: 500, day: 1 },
    });
    assert.strictEqual(res.status, 201);
    res = await req(port, 'POST', '/plans', {
      token: 'tok-ops', idemKey: 'neg-plan', body: { day: 1, slots: 5 },
    });
    assert.strictEqual(res.status, 201);
    assert.deepStrictEqual(res.json.plan.upgrades, [
      { deployment_id: 'd1', ecosystem: 'plain', package: 'helper', version: '2.0.0' },
      { deployment_id: 'd1', ecosystem: 'plain', package: 'libz', version: '2.0.0' },
    ]);

    // 3e. Two exposed packages on the SAME deployment with conflicting individual best releases:
    // libz has clean 1.1.0 and clean 2.0.0; worker is exposed (< 2.0.0) and worker 2.0.0 requires libz [1.1.0, 2.0.0)!
    // Must jointly choose libz->1.1.0 + worker->2.0.0 (both Rule-3 valid and closing BOTH exposures)!
    res = await req(port, 'POST', '/_test/reset', { body: baseReset });
    assert.strictEqual(res.status, 204);
    for (const r of [
      { package: 'libz', version: '1.0.0', day: 0 },
      { package: 'libz', version: '1.1.0', day: 0 },
      { package: 'libz', version: '2.0.0', day: 0 },
      { package: 'worker', version: '1.0.0', day: 0, requires: [{ package: 'libz', range: { introduced: null, fixed: '1.1.0' } }] },
      { package: 'worker', version: '2.0.0', day: 0, requires: [{ package: 'libz', range: { introduced: '1.1.0', fixed: '2.0.0' } }] },
    ]) {
      res = await req(port, 'POST', '/releases', { token: 'tok-feed', idemKey: `conf-${r.package}-${r.version}`, body: r });
      assert.strictEqual(res.status, 201);
    }
    res = await req(port, 'POST', '/deployments/d1/scans', {
      token: 'tok-scan', idemKey: 'conf-scan',
      body: { day: 1, packages: [{ package: 'libz', version: '1.0.0' }, { package: 'worker', version: '1.0.0' }] },
    });
    assert.strictEqual(res.status, 200);
    res = await req(port, 'POST', '/advisories', {
      token: 'tok-feed', idemKey: 'conf-adv1',
      body: { advisory_id: 'C-LIBZ', package: 'libz', ranges: [{ introduced: null, fixed: '1.1.0' }], severity: 90, likelihood: 100, day: 1 },
    });
    assert.strictEqual(res.status, 201);
    res = await req(port, 'POST', '/advisories', {
      token: 'tok-feed', idemKey: 'conf-adv2',
      body: { advisory_id: 'C-WRK', package: 'worker', ranges: [{ introduced: null, fixed: '2.0.0' }], severity: 90, likelihood: 100, day: 1 },
    });
    assert.strictEqual(res.status, 201);
    res = await req(port, 'POST', '/plans', {
      token: 'tok-ops', idemKey: 'conf-plan', body: { day: 1, slots: 2 },
    });
    assert.strictEqual(res.status, 201);
    assert.deepStrictEqual(res.json.plan.upgrades, [
      { deployment_id: 'd1', ecosystem: 'plain', package: 'libz', version: '1.1.0' },
      { deployment_id: 'd1', ecosystem: 'plain', package: 'worker', version: '2.0.0' },
    ]);

    // =========================================================================
    // 4. Reading the past (`as_of`) — full timeline across days 0..12
    // =========================================================================
    res = await req(port, 'POST', '/_test/reset', { body: baseReset });
    assert.strictEqual(res.status, 204);

    // Day 0: releases
    for (const r of [
      { ecosystem: 'wren', package: 'libz', version: '1.0.0', day: 0 },
      { ecosystem: 'wren', package: 'libz', version: '1.1.0', day: 0 },
      { ecosystem: 'wren', package: 'libz', version: '2.0.0', day: 0 },
      { ecosystem: 'wren', package: 'app', version: '1.0.0', day: 0, requires: [{ package: 'libz', range: { introduced: null, fixed: null } }] },
      { ecosystem: 'wren', package: 'app', version: '2.0.0', day: 0 }, // drops libz requirement!
    ]) {
      res = await req(port, 'POST', '/releases', { token: 'tok-feed', idemKey: `hist-r-${r.package}-${r.version}`, body: r });
      assert.strictEqual(res.status, 201);
    }

    // Day 1: scan d1 running app 1.0.0 + libz 1.0.0
    res = await req(port, 'POST', '/deployments/d1/scans', {
      token: 'tok-scan', idemKey: 'h-s1',
      body: { day: 1, packages: [{ ecosystem: 'wren', package: 'app', version: '1.0.0' }, { ecosystem: 'wren', package: 'libz', version: '1.0.0' }] },
    });
    assert.strictEqual(res.status, 200);

    // Day 2: publish advisory A1 (sev 90 -> fix_by = 2 + 7 = 9, ranges [< 2.0.0]) -> opens on d1
    res = await req(port, 'POST', '/advisories', {
      token: 'tok-feed', idemKey: 'h-a1',
      body: { advisory_id: 'A1', ecosystem: 'wren', package: 'libz', ranges: [{ introduced: null, fixed: '2.0.0' }], severity: 90, likelihood: 200, day: 2 },
    });
    assert.strictEqual(res.status, 201);

    // Day 3: scan d1 updating libz to 1.1.0 (still vulnerable!) and app to 2.0.0 (via changes from ["app"] to ["libz"]!)
    // Also change d1 criticality 3 -> 4 -> 5 twice on day 3!
    res = await req(port, 'POST', '/deployments/d1/scans', {
      token: 'tok-scan', idemKey: 'h-s3',
      body: { day: 3, packages: [{ ecosystem: 'wren', package: 'app', version: '2.0.0' }, { ecosystem: 'wren', package: 'libz', version: '1.1.0' }] },
    });
    assert.strictEqual(res.status, 200);
    res = await req(port, 'POST', '/deployments/d1/changes', {
      token: 'tok-ops', idemKey: 'h-c3a', body: { day: 3, criticality: 4, windows: [1, 3] },
    });
    assert.strictEqual(res.status, 200);
    res = await req(port, 'POST', '/deployments/d1/changes', {
      token: 'tok-ops', idemKey: 'h-c3b', body: { day: 3, criticality: 5 },
    });
    assert.strictEqual(res.status, 200);

    // Day 4: d2 scans vulnerable libz 1.0.0 AND then rescans fixed libz 2.0.0 on the SAME day 4!
    // Must NEVER appear open at end of day 4!
    res = await req(port, 'POST', '/deployments/d2/scans', {
      token: 'tok-scan', idemKey: 'h-d2-4a',
      body: { day: 4, packages: [{ ecosystem: 'wren', package: 'libz', version: '1.0.0' }] },
    });
    assert.strictEqual(res.status, 200);
    res = await req(port, 'POST', '/deployments/d2/scans', {
      token: 'tok-scan', idemKey: 'h-d2-4b',
      body: { day: 4, packages: [{ ecosystem: 'wren', package: 'libz', version: '2.0.0' }] },
    });
    assert.strictEqual(res.status, 200);

    // Day 6: flag A1 exploited!
    res = await req(port, 'POST', '/advisories/A1/exploited', {
      token: 'tok-feed', idemKey: 'h-exp6', body: { day: 6 },
    });
    assert.strictEqual(res.status, 200);

    // Day 10: d1 is now overdue (10 > fix_by=9). Keep it open on day 10 by advancing day via plan or scan on d2.
    // Then on Day 11: close A1 on d1 (scan libz 2.0.0), and on Day 12: REOPEN A1 on d1 (scan libz 1.0.0)!
    res = await req(port, 'POST', '/deployments/d1/scans', {
      token: 'tok-scan', idemKey: 'h-s11',
      body: { day: 11, packages: [{ ecosystem: 'wren', package: 'libz', version: '2.0.0' }] },
    });
    assert.strictEqual(res.status, 200);
    res = await req(port, 'POST', '/deployments/d1/scans', {
      token: 'tok-scan', idemKey: 'h-s12',
      body: { day: 12, packages: [{ ecosystem: 'wren', package: 'libz', version: '1.0.0' }] },
    });
    assert.strictEqual(res.status, 200);

    // Verify EVERY historical day 0..12!
    // Day 0: d1 has no scans yet, crit 3, windows [0..6]
    res = await req(port, 'GET', '/deployments/d1?as_of=0', { token: 'tok-ops' });
    assert.strictEqual(res.status, 200);
    assert.strictEqual(res.json.deployment.criticality, 3n);
    assert.strictEqual(res.json.deployment.last_scan_day, null);
    assert.deepStrictEqual(res.json.deployment.packages, []);

    // Day 1: d1 scanned, no advisory yet
    res = await req(port, 'GET', '/deployments/d1?as_of=1', { token: 'tok-t1' });
    assert.strictEqual(res.status, 200);
    assert.strictEqual(res.json.deployment.last_scan_day, 1n);
    assert.strictEqual(res.json.deployment.packages.length, 2);
    res = await req(port, 'GET', '/summary?as_of=1', { token: 'tok-ops' });
    assert.deepStrictEqual(res.json, { day: 1n, open_exposures: 0n, overdue: 0n, exploited_open: 0n, risk: 0n });

    // Day 2: A1 open on d1 (version 1.0.0, via ["app"], crit 3, sev 90 -> risk 270, not exploited, not overdue)
    res = await req(port, 'GET', '/exposures?as_of=2', { token: 'tok-ops' });
    assert.strictEqual(res.status, 200);
    assert.strictEqual(res.json.exposures.length, 1);
    assert.deepStrictEqual(res.json.exposures[0], {
      deployment_id: 'd1', advisory_id: 'A1', ecosystem: 'wren', package: 'libz',
      version: '1.0.0', via: ['app'], opened_day: 2n, fix_by: 9n, exploited: false, overdue: false, accepted_until: null,
    });
    res = await req(port, 'GET', '/summary?as_of=2', { token: 'tok-ops' });
    assert.deepStrictEqual(res.json, { day: 2n, open_exposures: 1n, overdue: 0n, exploited_open: 0n, risk: 270n });

    // Day 3: d1 updated to crit 5, windows [1,3], version 1.1.0, via ["libz"], opened_day still 2, fix_by still 9 -> risk 5*90 = 450
    res = await req(port, 'GET', '/deployments/d1?as_of=3', { token: 'tok-ops' });
    assert.strictEqual(res.json.deployment.criticality, 5n);
    assert.deepStrictEqual(res.json.deployment.windows, [1n, 3n]);
    res = await req(port, 'GET', '/exposures?as_of=3', { token: 'tok-ops' });
    assert.deepStrictEqual(res.json.exposures[0], {
      deployment_id: 'd1', advisory_id: 'A1', ecosystem: 'wren', package: 'libz',
      version: '1.1.0', via: ['libz'], opened_day: 2n, fix_by: 9n, exploited: false, overdue: false, accepted_until: null,
    });
    res = await req(port, 'GET', '/summary?as_of=3', { token: 'tok-ops' });
    assert.deepStrictEqual(res.json, { day: 3n, open_exposures: 1n, overdue: 0n, exploited_open: 0n, risk: 450n });

    // Day 4: d2 opened and closed A1 on day 4 -> only d1 open!
    res = await req(port, 'GET', '/exposures?as_of=4', { token: 'tok-ops' });
    assert.strictEqual(res.json.exposures.length, 1);
    assert.strictEqual(res.json.exposures[0].deployment_id, 'd1');
    res = await req(port, 'GET', '/deployments/d2?as_of=4', { token: 'tok-t2' });
    assert.strictEqual(res.json.deployment.last_scan_day, 4n);
    assert.deepStrictEqual(res.json.deployment.packages, [{ ecosystem: 'wren', package: 'libz', version: '2.0.0' }]);

    // Day 5: still not exploited
    res = await req(port, 'GET', '/summary?as_of=5', { token: 'tok-ops' });
    assert.deepStrictEqual(res.json, { day: 5n, open_exposures: 1n, overdue: 0n, exploited_open: 0n, risk: 450n });

    // Day 6: exploited! risk = 5 * 90 * 10 = 4500
    res = await req(port, 'GET', '/summary?as_of=6', { token: 'tok-ops' });
    assert.deepStrictEqual(res.json, { day: 6n, open_exposures: 1n, overdue: 0n, exploited_open: 1n, risk: 4500n });

    // Day 9: fix_by === 9 -> NOT overdue yet (overdue is d > fix_by)
    res = await req(port, 'GET', '/exposures?as_of=9', { token: 'tok-ops' });
    assert.strictEqual(res.json.exposures[0].exploited, true);
    assert.strictEqual(res.json.exposures[0].overdue, false);
    res = await req(port, 'GET', '/summary?as_of=9', { token: 'tok-ops' });
    assert.deepStrictEqual(res.json, { day: 9n, open_exposures: 1n, overdue: 0n, exploited_open: 1n, risk: 4500n });

    // Day 10: OVERDUE (10 > 9) AND exploited! risk = 5 * 90 * 10 * 5 = 22500
    res = await req(port, 'GET', '/exposures?as_of=10', { token: 'tok-ops' });
    assert.strictEqual(res.json.exposures[0].exploited, true);
    assert.strictEqual(res.json.exposures[0].overdue, true);
    res = await req(port, 'GET', '/summary?as_of=10', { token: 'tok-ops' });
    assert.deepStrictEqual(res.json, { day: 10n, open_exposures: 1n, overdue: 1n, exploited_open: 1n, risk: 22500n });

    // Day 11: CLOSED!
    res = await req(port, 'GET', '/exposures?as_of=11', { token: 'tok-ops' });
    assert.strictEqual(res.json.exposures.length, 0);
    res = await req(port, 'GET', '/summary?as_of=11', { token: 'tok-ops' });
    assert.deepStrictEqual(res.json, { day: 11n, open_exposures: 0n, overdue: 0n, exploited_open: 0n, risk: 0n });

    // Day 12: REOPENED as a NEW exposure (opened_day: 12, fix_by: 19, exploited: true, overdue: false, risk: 4500)
    res = await req(port, 'GET', '/exposures?as_of=12', { token: 'tok-ops' });
    assert.deepStrictEqual(res.json.exposures[0], {
      deployment_id: 'd1', advisory_id: 'A1', ecosystem: 'wren', package: 'libz',
      version: '1.0.0', via: ['libz'], opened_day: 12n, fix_by: 19n, exploited: true, overdue: false, accepted_until: null,
    });
    res = await req(port, 'GET', '/summary?as_of=12', { token: 'tok-ops' });
    assert.deepStrictEqual(res.json, { day: 12n, open_exposures: 1n, overdue: 0n, exploited_open: 1n, risk: 4500n });

    // as_of validation & precedence checks!
    for (const bad of ['-1', '13', 'abc', '1.0', '01', '', '+1', ' 1']) {
      res = await req(port, 'GET', `/summary?as_of=${encodeURIComponent(bad)}`, { token: 'tok-ops' });
      assertErr(res, 422, 'validation_failed');
      res = await req(port, 'GET', `/exposures?as_of=${encodeURIComponent(bad)}`, { token: 'tok-ops' });
      assertErr(res, 422, 'validation_failed');
      res = await req(port, 'GET', `/deployments/d1?as_of=${encodeURIComponent(bad)}`, { token: 'tok-ops' });
      assertErr(res, 422, 'validation_failed');
    }
    // Duplicate as_of -> 422
    res = await req(port, 'GET', '/summary?as_of=1&as_of=2', { token: 'tok-ops' });
    assertErr(res, 422, 'validation_failed');

    // Precedence: path id (404) BEFORE as_of (422) on GET /deployments/{id}!
    res = await req(port, 'GET', '/deployments/no-such-dep?as_of=bad', { token: 'tok-ops' });
    assertErr(res, 404, 'not_found');
    res = await req(port, 'GET', '/deployments/d2?as_of=bad', { token: 'tok-t1' });
    assertErr(res, 404, 'not_found');

    // Precedence on GET /exposures: limit/after/ecosystem/as_of (422) BEFORE deployment_id state lookup (404)
    res = await req(port, 'GET', '/exposures?as_of=999&deployment_id=no-such-dep', { token: 'tok-ops' });
    assertErr(res, 422, 'validation_failed');
    res = await req(port, 'GET', '/exposures?as_of=2&deployment_id=d2', { token: 'tok-t1' });
    assertErr(res, 404, 'not_found');

    // Auth / role precedence BEFORE as_of
    res = await req(port, 'GET', '/summary?as_of=bad', { token: 'tok-t1' });
    assertErr(res, 403, 'forbidden');
    res = await req(port, 'GET', '/summary?as_of=bad');
    assertErr(res, 401, 'unauthenticated');

    // Paginated + filtered + team-scoped GET /exposures?as_of=... + BigInt huge day as_of
    res = await req(port, 'GET', '/exposures?as_of=2&ecosystem=wren&limit=1', { token: 'tok-t1' });
    assert.strictEqual(res.status, 200);
    assert.strictEqual(res.json.exposures.length, 1);
    assert.strictEqual(res.json.has_more, false);
    res = await req(port, 'GET', '/exposures?as_of=2&ecosystem=plain&limit=1', { token: 'tok-t1' });
    assert.strictEqual(res.status, 200);
    assert.strictEqual(res.json.exposures.length, 0);
    res = await req(port, 'GET', '/exposures?as_of=2&after=d1/A1', { token: 'tok-ops' });
    assert.strictEqual(res.status, 200);
    assert.strictEqual(res.json.exposures.length, 0);

    // Huge BigInt day as_of test (> Number.MAX_SAFE_INTEGER)
    const hugeDay1 = '9007199254740995';
    const hugeDay2 = '9007199254740996';
    res = await req(port, 'POST', '/deployments/d1/changes', {
      token: 'tok-ops', idemKey: 'huge-ch1',
      rawBody: `{"day":${hugeDay1},"criticality":2}`,
    });
    assert.strictEqual(res.status, 200);
    res = await req(port, 'POST', '/deployments/d1/changes', {
      token: 'tok-ops', idemKey: 'huge-ch2',
      rawBody: `{"day":${hugeDay2},"criticality":4}`,
    });
    assert.strictEqual(res.status, 200);
    res = await req(port, 'GET', `/deployments/d1?as_of=${hugeDay1}`, { token: 'tok-ops' });
    assert.strictEqual(res.status, 200);
    assert.strictEqual(res.json.deployment.criticality, 2n);
    res = await req(port, 'GET', `/deployments/d1?as_of=${hugeDay2}`, { token: 'tok-ops' });
    assert.strictEqual(res.status, 200);
    assert.strictEqual(res.json.deployment.criticality, 4n);
    res = await req(port, 'GET', '/deployments/d1?as_of=9007199254740997', { token: 'tok-ops' });
    assertErr(res, 422, 'validation_failed');

    // =========================================================================
    // 5. Stage-3 Export/Import & Stage-2 -> Stage-3 and Stage-1 -> Stage-3 Upgrades
    // =========================================================================
    // 5a. Stage-3 export -> import roundtrip preserves FULL as_of history!
    const expS3 = await req(port, 'GET', '/_test/export');
    assert.strictEqual(expS3.status, 200);
    assert.strictEqual(expS3.json.format, 'exposure-stage4-state-v1');

    // Tampered checksum rejected with 422, leaving state intact
    const tampered = expS3.text.replace('"risk":', '"risk":').replace('exposure-stage4-state-v1', 'exposure-stage4-state-v9');
    res = await req(port, 'POST', '/_test/import', { rawBody: tampered });
    assertErr(res, 422, 'validation_failed');

    // Reset then import Stage-3 export -> day 2, 10, 11, 12 all restored!
    res = await req(port, 'POST', '/_test/reset', { body: baseReset });
    assert.strictEqual(res.status, 204);
    res = await req(port, 'POST', '/_test/import', { rawBody: expS3.text });
    assert.strictEqual(res.status, 204);

    res = await req(port, 'GET', '/summary?as_of=2', { token: 'tok-ops' });
    assert.deepStrictEqual(res.json, { day: 2n, open_exposures: 1n, overdue: 0n, exploited_open: 0n, risk: 270n });
    res = await req(port, 'GET', '/summary?as_of=10', { token: 'tok-ops' });
    assert.deepStrictEqual(res.json, { day: 10n, open_exposures: 1n, overdue: 1n, exploited_open: 1n, risk: 22500n });
    res = await req(port, 'GET', '/summary?as_of=11', { token: 'tok-ops' });
    assert.deepStrictEqual(res.json, { day: 11n, open_exposures: 0n, overdue: 0n, exploited_open: 0n, risk: 0n });

    // 5b. Genuine Stage-2 -> Stage-3 upgrade import!
    const { State: Stage2State } = require('../../stage-2/src/state');
    const s2 = new Stage2State();
    s2.applyReset(baseReset);
    const s2RelCanon = '{"day":5,"ecosystem":"heron","package":"libz","version":"1.9"}';
    s2.handlePostReleases(
      { role: 'feed', callerKey: 'role:feed' }, 's2-rel-k1', '/releases', s2RelCanon,
      { ecosystem: 'heron', package: 'libz', version: '1.9', parsed: require('../src/versions').parseVersion('heron', '1.9'), day: 5n }
    );
    s2.handlePostScan(
      { role: 'scanner', callerKey: 'role:scanner' }, 'd1', 's2-scan-k1', '/deployments/d1/scans', '{"day":10,"packages":[{"ecosystem":"heron","package":"libz","version":"1.9"}]}',
      { day: 10n, packages: [{ ecosystem: 'heron', package: 'libz', version: '1.9', parsed: require('../src/versions').parseVersion('heron', '1.9') }] }
    );
    s2.handlePostAdvisories(
      { role: 'feed', callerKey: 'role:feed' }, 's2-adv-k1', '/advisories', '{"advisory_id":"S2A1","day":15,"ecosystem":"heron","likelihood":100,"package":"libz","ranges":[{"fixed":"2.0","introduced":null}],"severity":80}',
      { advisory_id: 'S2A1', ecosystem: 'heron', package: 'libz', ranges: [{ introduced: null, fixed: '2.0' }], severity: 80, likelihood: 100, day: 15n }
    );
    const s2ExportJson = s2.toExportJson();

    res = await req(port, 'POST', '/_test/import', { rawBody: s2ExportJson });
    assert.strictEqual(res.status, 204);

    // After Stage-2 import (highest_day = 15): as_of < 15 MUST be 422!
    res = await req(port, 'GET', '/summary?as_of=14', { token: 'tok-ops' });
    assertErr(res, 422, 'validation_failed');
    res = await req(port, 'GET', '/exposures?as_of=0', { token: 'tok-ops' });
    assertErr(res, 422, 'validation_failed');
    res = await req(port, 'GET', '/deployments/d1?as_of=14', { token: 'tok-ops' });
    assertErr(res, 422, 'validation_failed');

    // as_of = 15 succeeds!
    res = await req(port, 'GET', '/summary?as_of=15', { token: 'tok-ops' });
    assert.strictEqual(res.status, 200);
    assert.deepStrictEqual(res.json, { day: 15n, open_exposures: 1n, overdue: 0n, exploited_open: 0n, risk: 240n });
    res = await req(port, 'GET', '/exposures?as_of=15', { token: 'tok-ops' });
    assert.strictEqual(res.status, 200);
    assert.deepStrictEqual(res.json.exposures[0].via, ['libz']);
    assert.strictEqual(res.json.exposures[0].ecosystem, 'heron');

    // Pre-export Stage-2 idempotent response MUST repeat EXACTLY as it was (NO `requires` field)!
    res = await req(port, 'POST', '/releases', {
      token: 'tok-feed', idemKey: 's2-rel-k1',
      body: { ecosystem: 'heron', package: 'libz', version: '1.9', day: 5 },
    });
    assert.strictEqual(res.status, 201);
    assert.strictEqual(Object.prototype.hasOwnProperty.call(res.json.release, 'requires'), false);

    // Continue quarter from day 15 -> day 18, then re-export/re-import in Stage-3: minAsOfDay=15 must persist!
    res = await req(port, 'POST', '/releases', {
      token: 'tok-feed', idemKey: 's3-after-s2-rel',
      body: { ecosystem: 'heron', package: 'libz', version: '2.0', day: 16 },
    });
    assert.strictEqual(res.status, 201);
    assert.deepStrictEqual(res.json.release.requires, []);
    res = await req(port, 'POST', '/deployments/d1/scans', {
      token: 'tok-scan', idemKey: 's3-after-s2-scan',
      body: { day: 18, packages: [{ ecosystem: 'heron', package: 'libz', version: '2.0' }] },
    });
    assert.strictEqual(res.status, 200);

    const expAfterUpgrade = await req(port, 'GET', '/_test/export');
    res = await req(port, 'POST', '/_test/import', { rawBody: expAfterUpgrade.text });
    assert.strictEqual(res.status, 204);
    res = await req(port, 'GET', '/summary?as_of=14', { token: 'tok-ops' });
    assertErr(res, 422, 'validation_failed');
    res = await req(port, 'GET', '/summary?as_of=15', { token: 'tok-ops' });
    assert.strictEqual(res.json.open_exposures, 1n);
    res = await req(port, 'GET', '/summary?as_of=18', { token: 'tok-ops' });
    assert.strictEqual(res.json.open_exposures, 0n);

    // 5c. Genuine Stage-1 -> Stage-3 upgrade import!
    const { State: Stage1State } = require('../../stage-1/src/state');
    const s1 = new Stage1State();
    s1.applyReset(baseReset);
    s1.handlePostReleases(
      { role: 'feed', callerKey: 'role:feed' }, 's1-rel-k1', '/releases', '{"day":3,"package":"libz","version":"1.0.0"}',
      { package: 'libz', version: '1.0.0', day: 3n }
    );
    const s1ExportJson = s1.toExportJson();
    res = await req(port, 'POST', '/_test/import', { rawBody: s1ExportJson });
    assert.strictEqual(res.status, 204);
    res = await req(port, 'GET', '/summary?as_of=2', { token: 'tok-ops' });
    assertErr(res, 422, 'validation_failed');
    res = await req(port, 'GET', '/summary?as_of=3', { token: 'tok-ops' });
    assert.strictEqual(res.status, 200);
    // Pre-export Stage-1 idempotent response repeats verbatim (no ecosystem, no requires)
    res = await req(port, 'POST', '/releases', {
      token: 'tok-feed', idemKey: 's1-rel-k1',
      body: { package: 'libz', version: '1.0.0', day: 3 },
    });
    assert.strictEqual(res.status, 201);
    assert.deepStrictEqual(res.json.release, { package: 'libz', version: '1.0.0', day: 3n });

    // =========================================================================
    // 6. Crash / Ungraceful Restart Durability (requires, via, as_of, minAsOfDay)
    // =========================================================================
    const crashDir = fs.mkdtempSync(path.join(os.tmpdir(), 'exp-s3-crash-'));
    const serverPath = path.join(__dirname, '..', 'src', 'server.js');
    const crashPort = 18000 + Math.floor(Math.random() * 10000);

    let child = spawn(process.execPath, [serverPath], {
      env: Object.assign({}, process.env, { PORT: String(crashPort), DATA_DIR: crashDir }),
      stdio: 'ignore',
    });
    try {
      await waitForHealth(crashPort);
      res = await req(crashPort, 'POST', '/_test/reset', { body: baseReset });
      assert.strictEqual(res.status, 204);
      res = await req(crashPort, 'POST', '/releases', {
        token: 'tok-feed', idemKey: 'c-r1',
        body: { ecosystem: 'wren', package: 'libz', version: '1.0.0', day: 0 },
      });
      assert.strictEqual(res.status, 201);
      res = await req(crashPort, 'POST', '/releases', {
        token: 'tok-feed', idemKey: 'c-r2',
        body: { ecosystem: 'wren', package: 'app', version: '1.0.0', day: 0, requires: [{ package: 'libz', range: { introduced: '1.0.0', fixed: null } }] },
      });
      assert.strictEqual(res.status, 201);
      res = await req(crashPort, 'POST', '/deployments/d1/scans', {
        token: 'tok-scan', idemKey: 'c-s1',
        body: { day: 2, packages: [{ ecosystem: 'wren', package: 'app', version: '1.0.0' }, { ecosystem: 'wren', package: 'libz', version: '1.0.0' }] },
      });
      assert.strictEqual(res.status, 200);
      res = await req(crashPort, 'POST', '/advisories', {
        token: 'tok-feed', idemKey: 'c-a1',
        body: { advisory_id: 'CA1', ecosystem: 'wren', package: 'libz', ranges: [{ introduced: null, fixed: '2.0.0' }], severity: 75, likelihood: 100, day: 2 },
      });
      assert.strictEqual(res.status, 201);
      res = await req(crashPort, 'POST', '/deployments/d1/changes', {
        token: 'tok-ops', idemKey: 'c-ch1', body: { day: 5, criticality: 5 },
      });
      assert.strictEqual(res.status, 200);

      // Kill ungracefully!
      child.kill('SIGKILL');
      await new Promise((resolve) => child.once('exit', resolve));

      // Restart on the same crashDir
      child = spawn(process.execPath, [serverPath], {
        env: Object.assign({}, process.env, { PORT: String(crashPort), DATA_DIR: crashDir }),
        stdio: 'ignore',
      });
      await waitForHealth(crashPort);

      // Verify historical as_of=2 vs current day 5 and `via` survived SIGKILL!
      res = await req(crashPort, 'GET', '/summary?as_of=2', { token: 'tok-ops' });
      assert.deepStrictEqual(res.json, { day: 2n, open_exposures: 1n, overdue: 0n, exploited_open: 0n, risk: 225n });
      res = await req(crashPort, 'GET', '/summary?as_of=5', { token: 'tok-ops' });
      assert.deepStrictEqual(res.json, { day: 5n, open_exposures: 1n, overdue: 0n, exploited_open: 0n, risk: 375n });
      res = await req(crashPort, 'GET', '/exposures?as_of=2', { token: 'tok-ops' });
      assert.deepStrictEqual(res.json.exposures[0].via, ['app']);
      res = await req(crashPort, 'POST', '/releases', {
        token: 'tok-feed', idemKey: 'c-r2',
        body: { ecosystem: 'wren', package: 'app', version: '1.0.0', day: 0, requires: [{ package: 'libz', range: { introduced: '1.0.0', fixed: null } }] },
      });
      assert.strictEqual(res.status, 201);
      assert.strictEqual(res.json.release.requires.length, 1);
    } finally {
      if (child && child.exitCode === null) {
        child.kill('SIGKILL');
        await new Promise((resolve) => child.once('exit', resolve));
      }
      fs.rmSync(crashDir, { recursive: true, force: true });
    }

    console.log('ALL STAGE 3 CONTRACT, ADVERSE, UPGRADE & CRASH TESTS PASSED!');
  } finally {
    await app.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
