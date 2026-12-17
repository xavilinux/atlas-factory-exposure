'use strict';

const assert = require('assert');
const {
  acquireStage3Target,
  httpRequest,
  assertError,
  nextKey,
  resetFleet,
} = require('./lib/client');

const TOK = {
  feed: 'tok-feed-s3-core',
  scanner: 'tok-scanner-s3-core',
  ops: 'tok-ops-s3-core',
  t1: 'tok-t1-s3-core',
  t2: 'tok-t2-s3-core',
};

const BASE_RESET = {
  teams: [
    { team_id: 't1', token: TOK.t1 },
    { team_id: 't2', token: TOK.t2 },
  ],
  deployments: [
    { deployment_id: 'd1', team_id: 't1', criticality: 3, windows: [0, 1, 2, 3, 4, 5, 6] },
    { deployment_id: 'd2', team_id: 't1', criticality: 2, windows: [0, 1, 2, 3, 4, 5, 6] },
    { deployment_id: 'd3', team_id: 't2', criticality: 4, windows: [0, 2, 4] },
  ],
  feed_token: TOK.feed,
  scanner_token: TOK.scanner,
  ops_token: TOK.ops,
};

async function testCheckOrderAndRequiresValidation(baseUrl) {
  console.log('1. Check order & POST /releases requires validation...');
  await resetFleet(baseUrl, BASE_RESET);

  // Release without requires must emit requires: []
  let res = await httpRequest(baseUrl, 'POST', '/releases', {
    token: TOK.feed,
    idemKey: 'rel-base-1',
    body: { package: 'libz', version: '1.0.0', day: 10 },
  });
  assert.strictEqual(res.status, 201, res.text);
  assert.deepStrictEqual(res.json, {
    release: { ecosystem: 'plain', package: 'libz', version: '1.0.0', day: 10, requires: [] },
  });

  // Check order: 401 -> 403 -> 404 -> 422 -> idem -> stale_time -> state
  assertError(
    await httpRequest(baseUrl, 'GET', '/exposures', {
      token: 'no-such-token',
      query: { limit: 0, as_of: 'bad' },
    }),
    401,
    'unauthenticated',
    'GET /exposures 401 before query validation'
  );
  assertError(
    await httpRequest(baseUrl, 'GET', '/summary', {
      token: TOK.t1,
      query: { as_of: 'bad' },
    }),
    403,
    'forbidden',
    'GET /summary 403 before as_of validation'
  );
  assertError(
    await httpRequest(baseUrl, 'GET', '/deployments/unknown-dep', {
      token: TOK.ops,
      query: { as_of: 'bad' },
    }),
    404,
    'not_found',
    'GET /deployments/unknown 404 before as_of validation'
  );
  assertError(
    await httpRequest(baseUrl, 'GET', '/deployments/d3', {
      token: TOK.t1,
      query: { as_of: 'bad' },
    }),
    404,
    'not_found',
    'GET /deployments/other-team 404 before as_of validation'
  );

  // Invalid requires cases (all 422, checked before stale_time day 1 < 10)
  const badRequiresBodies = [
    { package: 'app', version: '1.0.0', day: 1, requires: null },
    { package: 'app', version: '1.0.0', day: 1, requires: {} },
    { package: 'app', version: '1.0.0', day: 1, requires: [{ package: 'app', range: { introduced: null, fixed: null } }] }, // self
    {
      package: 'app',
      version: '1.0.0',
      day: 1,
      requires: [
        { package: 'libz', range: { introduced: null, fixed: '2.0.0' } },
        { package: 'libz', range: { introduced: '1.0.0', fixed: null } },
      ],
    }, // duplicate
    {
      package: 'app',
      version: '1.0.0',
      day: 1,
      requires: [{ package: 'libz', range: { introduced: '1.0.0', fixed: '2.0.0' }, extra: 1 }],
    }, // extra field on req
    {
      package: 'app',
      version: '1.0.0',
      day: 1,
      requires: [{ ecosystem: 'plain', package: 'libz', range: { introduced: '1.0.0', fixed: '2.0.0' } }],
    }, // ecosystem field on req not allowed
    {
      package: 'app',
      version: '1.0.0',
      day: 1,
      requires: [{ package: 'libz', range: { introduced: '2.0.0', fixed: '1.0.0' } }],
    }, // introduced > fixed
    {
      package: 'app',
      version: '1.0.0',
      day: 1,
      requires: [{ package: 'libz', range: { introduced: '1.0.0', fixed: '1.0.0' } }],
    }, // introduced == fixed
    {
      ecosystem: 'wren',
      package: 'app',
      version: '1.0.0',
      day: 1,
      requires: [{ package: 'libz', range: { introduced: '1.0.0+a', fixed: '1.0.0+b' } }],
    }, // equivalent wren versions -> introduced not older than fixed
    {
      ecosystem: 'heron',
      package: 'app',
      version: '1.0',
      day: 1,
      requires: [{ package: 'libz', range: { introduced: '1.0.0', fixed: '1.0' } }],
    }, // equivalent heron versions
    {
      package: 'app',
      version: '1.0.0',
      day: 1,
      requires: [{ package: 'BAD_PKG', range: { introduced: null, fixed: null } }],
    }, // invalid package name
    {
      package: 'app',
      version: '1.0.0',
      day: 1,
      requires: [{ package: 'libz' }],
    }, // missing range
    {
      package: 'app',
      version: '1.0.0',
      day: 1,
      requires: Array.from({ length: 11 }, (_, i) => ({
        package: `dep-${i}`,
        range: { introduced: null, fixed: null },
      })),
    }, // 11 requirements (> 10)
  ];

  for (let i = 0; i < badRequiresBodies.length; i++) {
    assertError(
      await httpRequest(baseUrl, 'POST', '/releases', {
        token: TOK.feed,
        idemKey: nextKey(`bad-req-${i}`),
        body: badRequiresBodies[i],
      }),
      422,
      'validation_failed',
      `bad requires case #${i}`
    );
  }

  // Boundary: 10 requirements, naming unreleased packages -> 201
  const tenReqs = Array.from({ length: 10 }, (_, i) => ({
    package: `unreleased-${i}`,
    range: { introduced: '1.0.0', fixed: null },
  }));
  res = await httpRequest(baseUrl, 'POST', '/releases', {
    token: TOK.feed,
    idemKey: nextKey('ten-reqs'),
    body: { ecosystem: 'wren', package: 'mega-app', version: '1.0.0', day: 10, requires: tenReqs },
  });
  assert.strictEqual(res.status, 201, res.text);
  assert.strictEqual(res.json.release.requires.length, 10);

  // Stale time still checked after valid body
  assertError(
    await httpRequest(baseUrl, 'POST', '/releases', {
      token: TOK.feed,
      idemKey: nextKey('stale-after-valid'),
      body: { package: 'app', version: '1.0.0', day: 9, requires: [] },
    }),
    409,
    'stale_time',
    'stale_time after valid requires'
  );
}

async function testViaTopLevelAndGraphs(baseUrl) {
  console.log('2. Testing via top-level reachability (chains, diamonds, cycles, cross-eco, unmet, yanks)...');
  await resetFleet(baseUrl, BASE_RESET);

  const releases = [
    // Wren packages for diamond + top->cycle + pure cycle + unrun intermediate + unmet req
    { ecosystem: 'wren', package: 'libz', version: '1.0.0+rel', day: 0 },
    { ecosystem: 'wren', package: 'mid', version: '1.0.0', day: 0, requires: [{ package: 'libz', range: { introduced: '1.0.0', fixed: '2.0.0' } }] },
    {
      ecosystem: 'wren',
      package: 'top-b',
      version: '1.0.0',
      day: 0,
      requires: [
        { package: 'mid', range: { introduced: '1.0.0', fixed: null } },
        { package: 'libz', range: { introduced: '1.0.0', fixed: null } },
      ],
    },
    { ecosystem: 'wren', package: 'top-a', version: '1.0.0', day: 0, requires: [{ package: 'mid', range: { introduced: '1.0.0', fixed: null } }] },
    // Pure cycle: cyc-a <-> cyc-b
    { ecosystem: 'wren', package: 'cyc-a', version: '1.0.0', day: 0, requires: [{ package: 'cyc-b', range: { introduced: null, fixed: null } }] },
    { ecosystem: 'wren', package: 'cyc-b', version: '1.0.0', day: 0, requires: [{ package: 'cyc-a', range: { introduced: null, fixed: null } }] },
    // Top feeding cycle: feed-top -> c1 <-> c2
    { ecosystem: 'wren', package: 'feed-top', version: '1.0.0', day: 0, requires: [{ package: 'c1', range: { introduced: null, fixed: null } }] },
    { ecosystem: 'wren', package: 'c1', version: '1.0.0', day: 0, requires: [{ package: 'c2', range: { introduced: null, fixed: null } }] },
    { ecosystem: 'wren', package: 'c2', version: '1.0.0', day: 0, requires: [{ package: 'c1', range: { introduced: null, fixed: null } }] },
    // Unrun intermediate: ghost-top -> ghost-mid (not scanned) -> isolated-leaf (scanned)
    { ecosystem: 'wren', package: 'ghost-top', version: '1.0.0', day: 0, requires: [{ package: 'ghost-mid', range: { introduced: null, fixed: null } }] },
    { ecosystem: 'wren', package: 'ghost-mid', version: '1.0.0', day: 0, requires: [{ package: 'isolated-leaf', range: { introduced: null, fixed: null } }] },
    { ecosystem: 'wren', package: 'isolated-leaf', version: '1.0.0', day: 0 },
    // Unmet requirement range: unmet-top requires unmet-leaf >= 2.0.0, scan runs unmet-leaf 1.0.0
    { ecosystem: 'wren', package: 'unmet-top', version: '1.0.0', day: 0, requires: [{ package: 'unmet-leaf', range: { introduced: '2.0.0', fixed: null } }] },
    { ecosystem: 'wren', package: 'unmet-leaf', version: '1.0.0', day: 0 },
    // Equivalent version on yanked release: yank-top 1.0.0+rel requires yank-leaf
    { ecosystem: 'wren', package: 'yank-top', version: '1.0.0+rel', day: 0, requires: [{ package: 'yank-leaf', range: { introduced: null, fixed: null } }] },
    { ecosystem: 'wren', package: 'yank-leaf', version: '1.0.0', day: 0 },
    // Crane libz: same name as wren libz, must stay independent!
    { ecosystem: 'crane', package: 'libz', version: '1.0', day: 0 },
  ];

  for (const r of releases) {
    const res = await httpRequest(baseUrl, 'POST', '/releases', {
      token: TOK.feed,
      idemKey: nextKey('rel-via'),
      body: r,
    });
    assert.strictEqual(res.status, 201, res.text);
  }

  // Yank yank-top 1.0.0+rel (by equivalent text 1.0.0+other)
  let res = await httpRequest(baseUrl, 'POST', '/yanks', {
    token: TOK.feed,
    idemKey: nextKey('yank-top'),
    body: { ecosystem: 'wren', package: 'yank-top', version: '1.0.0+other', day: 0 },
  });
  assert.strictEqual(res.status, 200, res.text);

  // Advisories on libz (wren), cyc-b, c2, isolated-leaf, unmet-leaf, yank-leaf, crane libz
  const advs = [
    { advisory_id: 'A-libz', ecosystem: 'wren', package: 'libz', ranges: [{ introduced: null, fixed: '2.0.0' }], severity: 50, likelihood: 100, day: 0 },
    { advisory_id: 'A-cycb', ecosystem: 'wren', package: 'cyc-b', ranges: [{ introduced: null, fixed: '2.0.0' }], severity: 50, likelihood: 100, day: 0 },
    { advisory_id: 'A-c2', ecosystem: 'wren', package: 'c2', ranges: [{ introduced: null, fixed: '2.0.0' }], severity: 50, likelihood: 100, day: 0 },
    { advisory_id: 'A-iso', ecosystem: 'wren', package: 'isolated-leaf', ranges: [{ introduced: null, fixed: '2.0.0' }], severity: 50, likelihood: 100, day: 0 },
    { advisory_id: 'A-unmet', ecosystem: 'wren', package: 'unmet-leaf', ranges: [{ introduced: null, fixed: '2.0.0' }], severity: 50, likelihood: 100, day: 0 },
    { advisory_id: 'A-yank', ecosystem: 'wren', package: 'yank-leaf', ranges: [{ introduced: null, fixed: '2.0.0' }], severity: 50, likelihood: 100, day: 0 },
    { advisory_id: 'A-crane', ecosystem: 'crane', package: 'libz', ranges: [{ introduced: null, fixed: '2.0' }], severity: 50, likelihood: 100, day: 0 },
  ];
  for (const a of advs) {
    res = await httpRequest(baseUrl, 'POST', '/advisories', {
      token: TOK.feed,
      idemKey: nextKey('adv-via'),
      body: a,
    });
    assert.strictEqual(res.status, 201, res.text);
  }

  // Scan d1 with all running packages (using equivalent build metadata spellings)
  res = await httpRequest(baseUrl, 'POST', '/deployments/d1/scans', {
    token: TOK.scanner,
    idemKey: nextKey('scan-via'),
    body: {
      day: 1,
      packages: [
        { ecosystem: 'wren', package: 'libz', version: '1.0.0+scan' },
        { ecosystem: 'wren', package: 'mid', version: '1.0.0' },
        { ecosystem: 'wren', package: 'top-b', version: '1.0.0' },
        { ecosystem: 'wren', package: 'top-a', version: '1.0.0' },
        { ecosystem: 'wren', package: 'cyc-a', version: '1.0.0' },
        { ecosystem: 'wren', package: 'cyc-b', version: '1.0.0' },
        { ecosystem: 'wren', package: 'feed-top', version: '1.0.0' },
        { ecosystem: 'wren', package: 'c1', version: '1.0.0' },
        { ecosystem: 'wren', package: 'c2', version: '1.0.0' },
        { ecosystem: 'wren', package: 'ghost-top', version: '1.0.0' },
        { ecosystem: 'wren', package: 'isolated-leaf', version: '1.0.0' },
        { ecosystem: 'wren', package: 'unmet-top', version: '1.0.0' },
        { ecosystem: 'wren', package: 'unmet-leaf', version: '1.0.0' },
        { ecosystem: 'wren', package: 'yank-top', version: '1.0.0+scan' },
        { ecosystem: 'wren', package: 'yank-leaf', version: '1.0.0' },
        { ecosystem: 'crane', package: 'libz', version: '1.0-0' },
      ],
    },
  });
  assert.strictEqual(res.status, 200, res.text);

  res = await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.ops, query: { deployment_id: 'd1' } });
  assert.strictEqual(res.status, 200, res.text);
  const byAdv = Object.fromEntries(res.json.exposures.map((e) => [e.advisory_id, e]));

  assert.deepStrictEqual(byAdv['A-libz'].via, ['top-a', 'top-b'], 'diamond + direct sorted without repeats');
  assert.deepStrictEqual(byAdv['A-cycb'].via, [], 'pure cycle has empty via');
  assert.deepStrictEqual(byAdv['A-c2'].via, ['feed-top'], 'top feeding cycle reaches c2');
  assert.deepStrictEqual(byAdv['A-iso'].via, ['isolated-leaf'], 'unrun intermediate leaves leaf top-level');
  assert.deepStrictEqual(byAdv['A-unmet'].via, ['unmet-top'], 'unmet requirement still counts as requires for top-level/via');
  assert.deepStrictEqual(byAdv['A-yank'].via, ['yank-top'], 'yanked release scanned on deployment still supplies requires');
  assert.deepStrictEqual(byAdv['A-crane'].via, ['libz'], 'crane libz isolated from wren requires');
}

async function testAsOfReadingThePast(baseUrl) {
  console.log('3. Testing as_of historical queries across /exposures, /summary, /deployments/{id}...');
  await resetFleet(baseUrl, BASE_RESET);

  // Day 0: fresh reset -> as_of=0 valid, as_of=1 invalid
  let res = await httpRequest(baseUrl, 'GET', '/summary', { token: TOK.ops, query: { as_of: 0 } });
  assert.strictEqual(res.status, 200, res.text);
  assert.deepStrictEqual(res.json, { day: 0, open_exposures: 0, overdue: 0, exploited_open: 0, risk: 0 });

  res = await httpRequest(baseUrl, 'GET', '/deployments/d1', { token: TOK.t1, query: { as_of: 0 } });
  assert.strictEqual(res.status, 200, res.text);
  assert.deepStrictEqual(res.json, {
    deployment: { deployment_id: 'd1', team_id: 't1', criticality: 3, windows: [0, 1, 2, 3, 4, 5, 6], packages: [], last_scan_day: null },
  });

  // Invalid as_of check order: limit/after checked before as_of
  assertError(
    await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.ops, query: { limit: 0, as_of: 'bad' } }),
    422,
    'validation_failed',
    'limit invalid with bad as_of'
  );
  for (const badAsOf of ['', '-1', '1.5', 'abc', '1', '01']) {
    if (badAsOf === '01') {
      // Check how leading-zero integer query param behaves; spec says "an integer from 0 to the highest accepted day"
      // Do not assert 01 specifically unless negative/float/non-int/out-of-range
      continue;
    }
    assertError(
      await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.ops, query: { as_of: badAsOf } }),
      422,
      'validation_failed',
      `invalid as_of=${JSON.stringify(badAsOf)} on /exposures`
    );
    assertError(
      await httpRequest(baseUrl, 'GET', '/summary', { token: TOK.ops, query: { as_of: badAsOf } }),
      422,
      'validation_failed',
      `invalid as_of=${JSON.stringify(badAsOf)} on /summary`
    );
    assertError(
      await httpRequest(baseUrl, 'GET', '/deployments/d1', { token: TOK.t1, query: { as_of: badAsOf } }),
      422,
      'validation_failed',
      `invalid as_of=${JSON.stringify(badAsOf)} on /deployments/d1`
    );
  }

  // Timeline setup:
  // Day 2: releases & advisories & initial scan on d1 (wren app 1.0.0, libz 1.0.0)
  for (const body of [
    { ecosystem: 'wren', package: 'app', version: '1.0.0', day: 2 },
    { ecosystem: 'wren', package: 'app', version: '2.0.0', day: 2, requires: [{ package: 'libz', range: { introduced: '1.0.0', fixed: '3.0.0' } }] },
    { ecosystem: 'wren', package: 'libz', version: '1.0.0', day: 2 },
    { ecosystem: 'wren', package: 'libz', version: '1.5.0', day: 2 },
    { ecosystem: 'wren', package: 'libz', version: '2.0.0', day: 2 },
    { ecosystem: 'heron', package: 'tls', version: '1.0', day: 2 },
    { ecosystem: 'heron', package: 'tls', version: '2.0', day: 2 },
  ]) {
    const r = await httpRequest(baseUrl, 'POST', '/releases', { token: TOK.feed, idemKey: nextKey('r'), body });
    assert.strictEqual(r.status, 201, r.text);
  }
  // A1 (sev 80 -> +30), A2 (sev 95 -> +7)
  assert.strictEqual(
    (await httpRequest(baseUrl, 'POST', '/advisories', {
      token: TOK.feed,
      idemKey: nextKey('a1'),
      body: { advisory_id: 'A1', ecosystem: 'wren', package: 'libz', ranges: [{ introduced: '1.0.0', fixed: '2.0.0' }], severity: 80, likelihood: 100, day: 2 },
    })).status,
    201
  );
  assert.strictEqual(
    (await httpRequest(baseUrl, 'POST', '/advisories', {
      token: TOK.feed,
      idemKey: nextKey('a2'),
      body: { advisory_id: 'A2', ecosystem: 'heron', package: 'tls', ranges: [{ introduced: '1.0', fixed: '2.0' }], severity: 95, likelihood: 500, day: 2 },
    })).status,
    201
  );
  // Day 2 scan on d1: app 1.0.0, libz 1.0.0 -> A1 opens (opened_day=2, fix_by=32, via=["libz"])
  assert.strictEqual(
    (await httpRequest(baseUrl, 'POST', '/deployments/d1/scans', {
      token: TOK.scanner,
      idemKey: nextKey('s1'),
      body: { day: 2, packages: [{ ecosystem: 'wren', package: 'app', version: '1.0.0' }, { ecosystem: 'wren', package: 'libz', version: '1.0.0' }] },
    })).status,
    200
  );

  // Day 4:
  // - d1 scan 1 closes A1 (libz 2.0.0), d1 scan 2 reopens A1 with app 2.0.0 & libz 1.5.0 (opened_day=4, fix_by=34, via=["app"])
  // - d2 scan 1 opens A2, d2 scan 2 closes A2 on SAME day 4!
  assert.strictEqual(
    (await httpRequest(baseUrl, 'POST', '/deployments/d1/scans', {
      token: TOK.scanner,
      idemKey: nextKey('s2'),
      body: { day: 4, packages: [{ ecosystem: 'wren', package: 'app', version: '2.0.0' }, { ecosystem: 'wren', package: 'libz', version: '2.0.0' }] },
    })).status,
    200
  );
  assert.strictEqual(
    (await httpRequest(baseUrl, 'POST', '/deployments/d1/scans', {
      token: TOK.scanner,
      idemKey: nextKey('s3'),
      body: { day: 4, packages: [{ ecosystem: 'wren', package: 'app', version: '2.0.0' }, { ecosystem: 'wren', package: 'libz', version: '1.5.0' }] },
    })).status,
    200
  );
  assert.strictEqual(
    (await httpRequest(baseUrl, 'POST', '/deployments/d2/scans', {
      token: TOK.scanner,
      idemKey: nextKey('s4'),
      body: { day: 4, packages: [{ ecosystem: 'heron', package: 'tls', version: '1.0' }] },
    })).status,
    200
  );
  assert.strictEqual(
    (await httpRequest(baseUrl, 'POST', '/deployments/d2/scans', {
      token: TOK.scanner,
      idemKey: nextKey('s5'),
      body: { day: 4, packages: [{ ecosystem: 'heron', package: 'tls', version: '2.0' }] },
    })).status,
    200
  );

  // Day 6: multiple changes on d1 (final: criticality=5, windows=[1,4]) and scan on d3 (team t2) opening A2
  assert.strictEqual(
    (await httpRequest(baseUrl, 'POST', '/deployments/d1/changes', {
      token: TOK.ops,
      idemKey: nextKey('c1'),
      body: { day: 6, criticality: 4, windows: [0] },
    })).status,
    200
  );
  assert.strictEqual(
    (await httpRequest(baseUrl, 'POST', '/deployments/d1/changes', {
      token: TOK.ops,
      idemKey: nextKey('c2'),
      body: { day: 6, criticality: 5, windows: [1, 4] },
    })).status,
    200
  );
  assert.strictEqual(
    (await httpRequest(baseUrl, 'POST', '/deployments/d3/scans', {
      token: TOK.scanner,
      idemKey: nextKey('s6'),
      body: { day: 6, packages: [{ ecosystem: 'heron', package: 'tls', version: '1.0' }] },
    })).status,
    200
  );

  // Day 10: A1 exploited
  assert.strictEqual(
    (await httpRequest(baseUrl, 'POST', '/advisories/A1/exploited', {
      token: TOK.feed,
      idemKey: nextKey('ex1'),
      body: { day: 10 },
    })).status,
    200
  );

  // Day 35: advance highest accepted day via release (exceeds A1 fix_by=34 and A2 fix_by=13)
  assert.strictEqual(
    (await httpRequest(baseUrl, 'POST', '/releases', {
      token: TOK.feed,
      idemKey: nextKey('r-adv'),
      body: { package: 'marker', version: '1.0.0', day: 35 },
    })).status,
    201
  );

  // Verify snapshots across days
  // Day 1: still before any scans
  res = await httpRequest(baseUrl, 'GET', '/summary', { token: TOK.ops, query: { as_of: 1 } });
  assert.deepStrictEqual(res.json, { day: 1, open_exposures: 0, overdue: 0, exploited_open: 0, risk: 0 });

  // Day 2: d1 A1 (crit=3, sev=80, via=["libz"], version="1.0.0")
  res = await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.t1, query: { as_of: 2 } });
  assert.strictEqual(res.status, 200, res.text);
  assert.deepStrictEqual(res.json, {
    exposures: [{
      deployment_id: 'd1',
      advisory_id: 'A1',
      ecosystem: 'wren',
      package: 'libz',
      version: '1.0.0',
      via: ['libz'],
      opened_day: 2,
      fix_by: 32,
      exploited: false,
      overdue: false,
    }],
    has_more: false,
  });
  res = await httpRequest(baseUrl, 'GET', '/summary', { token: TOK.ops, query: { as_of: 2 } });
  assert.deepStrictEqual(res.json, { day: 2, open_exposures: 1, overdue: 0, exploited_open: 0, risk: 240 });

  // Day 4: A1 reopened with opened_day=4, fix_by=34, via=["app"], version="1.5.0"; d2 A2 opened & closed same day
  res = await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.ops, query: { as_of: 4 } });
  assert.strictEqual(res.json.exposures.length, 1);
  assert.deepStrictEqual(res.json.exposures[0], {
    deployment_id: 'd1',
    advisory_id: 'A1',
    ecosystem: 'wren',
    package: 'libz',
    version: '1.5.0',
    via: ['app'],
    opened_day: 4,
    fix_by: 34,
    exploited: false,
    overdue: false,
  });
  res = await httpRequest(baseUrl, 'GET', '/deployments/d2', { token: TOK.t1, query: { as_of: 4 } });
  assert.deepStrictEqual(res.json.deployment.packages, [{ ecosystem: 'heron', package: 'tls', version: '2.0' }]);
  assert.strictEqual(res.json.deployment.last_scan_day, 4);

  // Day 5: d1 still criticality 3 before day 6 change
  res = await httpRequest(baseUrl, 'GET', '/deployments/d1', { token: TOK.t1, query: { as_of: 5 } });
  assert.strictEqual(res.json.deployment.criticality, 3);
  assert.deepStrictEqual(res.json.deployment.windows, [0, 1, 2, 3, 4, 5, 6]);

  // Day 6: d1 crit=5, windows=[1,4]; d3 (crit=4) A2 open (sev=95 -> risk += 4*95 = 380); d1 A1 risk=400 -> total 780
  res = await httpRequest(baseUrl, 'GET', '/deployments/d1', { token: TOK.t1, query: { as_of: 6 } });
  assert.strictEqual(res.json.deployment.criticality, 5);
  assert.deepStrictEqual(res.json.deployment.windows, [1, 4]);
  res = await httpRequest(baseUrl, 'GET', '/summary', { token: TOK.ops, query: { as_of: 6 } });
  assert.deepStrictEqual(res.json, { day: 6, open_exposures: 2, overdue: 0, exploited_open: 0, risk: 780 });

  // Team t1 only sees d1, not d3
  res = await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.t1, query: { as_of: 6 } });
  assert.strictEqual(res.json.exposures.length, 1);
  assert.strictEqual(res.json.exposures[0].deployment_id, 'd1');

  // Pagination & ecosystem filter with as_of=6
  res = await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.ops, query: { as_of: 6, limit: 1 } });
  assert.strictEqual(res.json.exposures.length, 1);
  assert.strictEqual(res.json.exposures[0].deployment_id, 'd1');
  assert.strictEqual(res.json.has_more, true);
  res = await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.ops, query: { as_of: 6, limit: 1, after: 'd1/A1' } });
  assert.strictEqual(res.json.exposures.length, 1);
  assert.strictEqual(res.json.exposures[0].deployment_id, 'd3');
  assert.strictEqual(res.json.has_more, false);
  res = await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.ops, query: { as_of: 6, ecosystem: 'heron' } });
  assert.strictEqual(res.json.exposures.length, 1);
  assert.strictEqual(res.json.exposures[0].deployment_id, 'd3');

  // Day 9 vs Day 10: exploited boundary
  assert.strictEqual((await httpRequest(baseUrl, 'GET', '/summary', { token: TOK.ops, query: { as_of: 9 } })).json.exploited_open, 0);
  res = await httpRequest(baseUrl, 'GET', '/summary', { token: TOK.ops, query: { as_of: 10 } });
  // d1 A1: 5*80*10 = 4000; d3 A2: 4*95 = 380 -> 4380
  assert.deepStrictEqual(res.json, { day: 10, open_exposures: 2, overdue: 0, exploited_open: 1, risk: 4380 });

  // Day 13 vs Day 14: A2 fix_by=13 overdue boundary
  res = await httpRequest(baseUrl, 'GET', '/summary', { token: TOK.ops, query: { as_of: 13 } });
  assert.strictEqual(res.json.overdue, 0);
  res = await httpRequest(baseUrl, 'GET', '/summary', { token: TOK.ops, query: { as_of: 14 } });
  // d3 A2 overdue -> 4*95*5 = 1900; + 4000 = 5900
  assert.deepStrictEqual(res.json, { day: 14, open_exposures: 2, overdue: 1, exploited_open: 1, risk: 5900 });

  // Day 34 vs Day 35: A1 fix_by=34 overdue boundary
  res = await httpRequest(baseUrl, 'GET', '/summary', { token: TOK.ops, query: { as_of: 34 } });
  assert.strictEqual(res.json.overdue, 1);
  res = await httpRequest(baseUrl, 'GET', '/summary', { token: TOK.ops, query: { as_of: 35 } });
  // d1 A1: 5*80*10*5 = 20000; d3 A2: 1900 -> 21900
  assert.deepStrictEqual(res.json, { day: 35, open_exposures: 2, overdue: 2, exploited_open: 1, risk: 21900 });

  // Large day > 32-bit integer (e.g. 5000000000)
  assert.strictEqual(
    (await httpRequest(baseUrl, 'POST', '/releases', {
      token: TOK.feed,
      idemKey: nextKey('big-day'),
      body: { package: 'marker', version: '2.0.0', day: 5000000000 },
    })).status,
    201
  );
  res = await httpRequest(baseUrl, 'GET', '/summary', { token: TOK.ops, query: { as_of: '5000000000' } });
  assert.strictEqual(res.status, 200, res.text);
  assert.strictEqual(res.json.day, 5000000000);
  assert.strictEqual(res.json.open_exposures, 2);
}

async function testStage3PlansRule3AndRule4(baseUrl) {
  console.log('4. Testing Stage 3 Plans Rule 3 & Rule 4 contracts...');

  // 4a. Spec exact example: libz, api, worker at 1.0.0; 2 slots -> 0, 3 slots -> 3 upgrades
  await resetFleet(baseUrl, BASE_RESET);
  const specReleases = [
    { package: 'libz', version: '1.0.0', day: 0 },
    { package: 'libz', version: '1.1.0', day: 0 },
    { package: 'libz', version: '2.0.0', day: 0 },
    { package: 'api', version: '1.0.0', day: 0, requires: [{ package: 'libz', range: { introduced: null, fixed: '1.1.0' } }] },
    { package: 'api', version: '2.0.0', day: 0, requires: [{ package: 'libz', range: { introduced: '1.1.0', fixed: null } }] },
    { package: 'worker', version: '1.0.0', day: 0, requires: [{ package: 'libz', range: { introduced: null, fixed: '1.1.0' } }] },
    { package: 'worker', version: '2.0.0', day: 0, requires: [{ package: 'libz', range: { introduced: '1.1.0', fixed: '2.0.0' } }] },
  ];
  for (const body of specReleases) {
    assert.strictEqual(
      (await httpRequest(baseUrl, 'POST', '/releases', { token: TOK.feed, idemKey: nextKey('sr'), body })).status,
      201
    );
  }
  assert.strictEqual(
    (await httpRequest(baseUrl, 'POST', '/advisories', {
      token: TOK.feed,
      idemKey: nextKey('sa'),
      body: { advisory_id: 'A-spec', package: 'libz', ranges: [{ introduced: null, fixed: '1.1.0' }], severity: 90, likelihood: 500, day: 0 },
    })).status,
    201
  );
  assert.strictEqual(
    (await httpRequest(baseUrl, 'POST', '/deployments/d1/scans', {
      token: TOK.scanner,
      idemKey: nextKey('ss'),
      body: {
        day: 0,
        packages: [
          { package: 'api', version: '1.0.0' },
          { package: 'libz', version: '1.0.0' },
          { package: 'worker', version: '1.0.0' },
        ],
      },
    })).status,
    200
  );

  let plan2 = await httpRequest(baseUrl, 'POST', '/plans', {
    token: TOK.ops,
    idemKey: nextKey('p2'),
    body: { day: 0, slots: 2 },
  });
  assert.strictEqual(plan2.status, 201, plan2.text);
  assert.deepStrictEqual(plan2.json.plan.upgrades, [], 'with 2 slots, no valid set fits');

  let plan3 = await httpRequest(baseUrl, 'POST', '/plans', {
    token: TOK.ops,
    idemKey: nextKey('p3'),
    body: { day: 1, slots: 3 },
  });
  assert.strictEqual(plan3.status, 201, plan3.text);
  const upgByPkg = Object.fromEntries(plan3.json.plan.upgrades.map((u) => [u.package, u.version]));
  assert.deepStrictEqual(upgByPkg, { api: '2.0.0', libz: '1.1.0', worker: '2.0.0' }, 'must co-upgrade to libz 1.1.0 (not 2.0.0)');

  // 4b. Pre-existing broken req on unrelated package must NOT block upgrading another package;
  //     Upgrading a package with unmet req on an unrun package MUST be blocked;
  //     Slot-sharing + Rule 4 co-upgrade must use remaining 1 slot when shared pkg already in plan!
  await resetFleet(baseUrl, BASE_RESET);
  for (const body of [
    { ecosystem: 'heron', package: 'broken-a', version: '1.0', day: 0, requires: [{ package: 'broken-b', range: { introduced: '2.0', fixed: null } }] },
    { ecosystem: 'heron', package: 'broken-b', version: '1.0', day: 0 },
    { ecosystem: 'heron', package: 'unrun-req', version: '1.0', day: 0 },
    { ecosystem: 'heron', package: 'unrun-req', version: '2.0', day: 0, requires: [{ package: 'ghost', range: { introduced: null, fixed: null } }] },
    { ecosystem: 'heron', package: 'libz', version: '1.0', day: 0 },
    { ecosystem: 'heron', package: 'libz', version: '2.0', day: 0 },
    { ecosystem: 'heron', package: 'api', version: '1.0', day: 0, requires: [{ package: 'libz', range: { introduced: null, fixed: '2.0' } }] },
    { ecosystem: 'heron', package: 'api', version: '2.0', day: 0, requires: [{ package: 'libz', range: { introduced: '2.0', fixed: null } }] },
  ]) {
    assert.strictEqual(
      (await httpRequest(baseUrl, 'POST', '/releases', { token: TOK.feed, idemKey: nextKey('r4b'), body })).status,
      201
    );
  }
  assert.strictEqual(
    (await httpRequest(baseUrl, 'POST', '/advisories', {
      token: TOK.feed,
      idemKey: nextKey('a4b1'),
      body: { advisory_id: 'A-libz', ecosystem: 'heron', package: 'libz', ranges: [{ introduced: null, fixed: '2.0' }], severity: 80, likelihood: 500, day: 0 },
    })).status,
    201
  );
  assert.strictEqual(
    (await httpRequest(baseUrl, 'POST', '/advisories', {
      token: TOK.feed,
      idemKey: nextKey('a4b2'),
      body: { advisory_id: 'A-unrun', ecosystem: 'heron', package: 'unrun-req', ranges: [{ introduced: null, fixed: '2.0' }], severity: 99, likelihood: 900, day: 0 },
    })).status,
    201
  );

  // d1 runs broken-a 1.0, broken-b 1.0 (pre-existing broken req!), unrun-req 1.0 (2.0 requires unrun ghost!), libz 1.0
  assert.strictEqual(
    (await httpRequest(baseUrl, 'POST', '/deployments/d1/scans', {
      token: TOK.scanner,
      idemKey: nextKey('s4b1'),
      body: {
        day: 0,
        packages: [
          { ecosystem: 'heron', package: 'broken-a', version: '1.0' },
          { ecosystem: 'heron', package: 'broken-b', version: '1.0' },
          { ecosystem: 'heron', package: 'unrun-req', version: '1.0' },
          { ecosystem: 'heron', package: 'libz', version: '1.0' },
        ],
      },
    })).status,
    200
  );
  // d2 runs api 1.0 + libz 1.0 (needs 2 upgrades: libz->2.0 + api->2.0, sharing libz->2.0 slot with d1!)
  assert.strictEqual(
    (await httpRequest(baseUrl, 'POST', '/deployments/d2/scans', {
      token: TOK.scanner,
      idemKey: nextKey('s4b2'),
      body: {
        day: 0,
        packages: [
          { ecosystem: 'heron', package: 'api', version: '1.0' },
          { ecosystem: 'heron', package: 'libz', version: '1.0' },
        ],
      },
    })).status,
    200
  );

  const plan = await httpRequest(baseUrl, 'POST', '/plans', {
    token: TOK.ops,
    idemKey: nextKey('p4b'),
    body: { day: 0, slots: 2 },
  });
  assert.strictEqual(plan.status, 201, plan.text);
  const upgs = plan.json.plan.upgrades;
  assert(!upgs.some((u) => u.package === 'unrun-req'), 'cannot upgrade unrun-req to 2.0 because ghost is not run');
  assert(upgs.some((u) => u.deployment_id === 'd1' && u.package === 'libz' && u.version === '2.0'), 'unrelated broken req must not block d1 libz->2.0');
  assert(upgs.some((u) => u.deployment_id === 'd2' && u.package === 'libz' && u.version === '2.0'), 'd2 shares libz->2.0 slot');
  assert(upgs.some((u) => u.deployment_id === 'd2' && u.package === 'api' && u.version === '2.0'), 'd2 co-upgrades api->2.0 using 2nd slot');
}

async function main() {
  const target = await acquireStage3Target();
  try {
    await testCheckOrderAndRequiresValidation(target.baseUrl);
    await testViaTopLevelAndGraphs(target.baseUrl);
    await testAsOfReadingThePast(target.baseUrl);
    await testStage3PlansRule3AndRule4(target.baseUrl);
    console.log('ALL STAGE 3 CORE VERIFICATION TESTS PASSED');
  } finally {
    await target.stop();
    target.cleanupDataDir();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
