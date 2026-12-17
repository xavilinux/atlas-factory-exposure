'use strict';

const assert = require('assert');
const {
  acquireStage2Target,
  httpRequest,
  assertError,
  nextKey,
  resetFleet,
} = require('./lib/client');

const TOK = {
  feed: 'tok-feed-core',
  scanner: 'tok-scanner-core',
  ops: 'tok-ops-core',
  t1: 'tok-t1-core',
  t2: 'tok-t2-core',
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

async function runTests(baseUrl) {
  console.log('1. Reset & check order (401 -> 403 -> 404 -> 422 -> idem -> stale_time -> state)...');
  await resetFleet(baseUrl, BASE_RESET);

  // Advance day to 10 via a release
  let res = await httpRequest(baseUrl, 'POST', '/releases', {
    token: TOK.feed,
    idemKey: 'rel-init',
    body: { package: 'libz', version: '1.0.0', day: 10 },
  });
  assert.strictEqual(res.status, 201, res.text);
  assert.deepStrictEqual(res.json, {
    release: { ecosystem: 'plain', package: 'libz', version: '1.0.0', day: 10 },
  });

  // Check order on POST /deployments/{id}/freezes or /scans:
  // 1) Missing/unknown token -> 401 (even if path unknown, body invalid, stale day)
  assertError(
    await httpRequest(baseUrl, 'POST', '/deployments/no-such/scans', {
      token: 'bad-token',
      body: { bad: true, day: 1 },
    }),
    401,
    'unauthenticated',
    'check order 401'
  );
  // 2) Forbidden role -> 403 (even if deployment unknown, body invalid, stale day)
  assertError(
    await httpRequest(baseUrl, 'POST', '/deployments/no-such/scans', {
      token: TOK.t1,
      body: { bad: true, day: 1 },
    }),
    403,
    'forbidden',
    'check order 403 on scan'
  );
  assertError(
    await httpRequest(baseUrl, 'POST', '/yanks', {
      token: TOK.ops,
      body: { bad: true, day: 1 },
    }),
    403,
    'forbidden',
    'check order 403 on yank'
  );
  // 3) Path 404 before body 422 / missing Idempotency-Key / stale_time
  assertError(
    await httpRequest(baseUrl, 'POST', '/deployments/no-such/scans', {
      token: TOK.scanner,
      body: { bad: true, day: 1 },
    }),
    404,
    'not_found',
    'check order 404 before 422'
  );
  // Team accessing another team's deployment -> 404
  assertError(
    await httpRequest(baseUrl, 'GET', '/deployments/d3', { token: TOK.t1 }),
    404,
    'not_found',
    'other team deployment 404'
  );
  // 4) Body 422 before stale_time 409
  assertError(
    await httpRequest(baseUrl, 'POST', '/releases', {
      token: TOK.feed,
      idemKey: nextKey('badbody'),
      body: { ecosystem: 'invalid_eco', package: 'libz', version: '1.0.0', day: 1 },
    }),
    422,
    'validation_failed',
    'check order 422 invalid ecosystem before stale_time'
  );
  assertError(
    await httpRequest(baseUrl, 'POST', '/releases', {
      token: TOK.feed,
      idemKey: nextKey('extra'),
      body: { package: 'libz', version: '1.0.1', day: 10, extra: 1 },
    }),
    422,
    'validation_failed',
    'extra field rejected'
  );
  // 5) Idempotency replay recognized BEFORE stale_time (day 10 when day is later 20)
  res = await httpRequest(baseUrl, 'POST', '/releases', {
    token: TOK.feed,
    idemKey: 'rel-day20',
    body: { ecosystem: 'heron', package: 'libz', version: '2.0', day: 20 },
  });
  assert.strictEqual(res.status, 201, res.text);
  // Stale day fails with 409 stale_time
  assertError(
    await httpRequest(baseUrl, 'POST', '/releases', {
      token: TOK.feed,
      idemKey: nextKey('stale'),
      body: { ecosystem: 'heron', package: 'libz', version: '2.1', day: 10 },
    }),
    409,
    'stale_time',
    'stale day'
  );
  // Replay of 'rel-day20' with day 10? No, exact same body has day 20, let's advance to day 25 and replay day 20!
  res = await httpRequest(baseUrl, 'POST', '/releases', {
    token: TOK.feed,
    idemKey: 'rel-day25',
    body: { ecosystem: 'heron', package: 'libz', version: '2.1', day: 25 },
  });
  assert.strictEqual(res.status, 201);
  res = await httpRequest(baseUrl, 'POST', '/releases', {
    token: TOK.feed,
    idemKey: 'rel-day20',
    body: { ecosystem: 'heron', package: 'libz', version: '2.0', day: 20 },
  });
  assert.strictEqual(res.status, 201, 'idempotency replay before stale_time');
  assert.strictEqual(res.json.release.version, '2.0');

  console.log('2. Ecosystems isolation, sorting, and /exposures filter...');
  await resetFleet(baseUrl, BASE_RESET);
  // Release 'libz' across all 4 ecosystems
  for (const [eco, ver] of [
    ['crane', '1.0'],
    ['wren', '1.0.0'],
    ['heron', '1.0'],
    [undefined, '1.0.0'], // omitted -> plain
  ]) {
    const body = eco
      ? { ecosystem: eco, package: 'libz', version: ver, day: 1 }
      : { package: 'libz', version: ver, day: 1 };
    res = await httpRequest(baseUrl, 'POST', '/releases', {
      token: TOK.feed,
      idemKey: nextKey('rel-eco'),
      body,
    });
    assert.strictEqual(res.status, 201, res.text);
    assert.strictEqual(res.json.release.ecosystem, eco || 'plain');
  }

  // Publish advisory only on heron libz
  res = await httpRequest(baseUrl, 'POST', '/advisories', {
    token: TOK.feed,
    idemKey: nextKey('adv-heron'),
    body: {
      advisory_id: 'A-heron',
      ecosystem: 'heron',
      package: 'libz',
      ranges: [{ introduced: '0.1', fixed: '2.0' }],
      severity: 80,
      likelihood: 500,
      day: 1,
    },
  });
  assert.strictEqual(res.status, 201, res.text);
  assert.strictEqual(res.json.advisory.ecosystem, 'heron');

  // Scan d1 with all 4 ecosystems (out of order input) -> output must sort by ecosystem, then package
  res = await httpRequest(baseUrl, 'POST', '/deployments/d1/scans', {
    token: TOK.scanner,
    idemKey: nextKey('scan-all'),
    body: {
      day: 1,
      packages: [
        { ecosystem: 'wren', package: 'libz', version: '1.0.0' },
        { package: 'libz', version: '1.0.0' }, // plain
        { ecosystem: 'heron', package: 'libz', version: '1.0' },
        { ecosystem: 'crane', package: 'libz', version: '1.0' },
      ],
    },
  });
  assert.strictEqual(res.status, 200, res.text);
  assert.deepStrictEqual(
    res.json.deployment.packages.map((p) => `${p.ecosystem}:${p.package}`),
    ['crane:libz', 'heron:libz', 'plain:libz', 'wren:libz']
  );

  // Duplicate (ecosystem, package) in scan -> 422
  assertError(
    await httpRequest(baseUrl, 'POST', '/deployments/d2/scans', {
      token: TOK.scanner,
      idemKey: nextKey('scan-dup'),
      body: {
        day: 1,
        packages: [
          { ecosystem: 'plain', package: 'libz', version: '1.0.0' },
          { package: 'libz', version: '1.0.0' },
        ],
      },
    }),
    422,
    'validation_failed',
    'duplicate omitted plain and explicit plain'
  );

  // Only heron exposure opened (plain/wren/crane libz not exposed!)
  res = await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.ops });
  assert.strictEqual(res.status, 200);
  assert.strictEqual(res.json.exposures.length, 1);
  assert.strictEqual(res.json.exposures[0].ecosystem, 'heron');
  assert.strictEqual(res.json.exposures[0].advisory_id, 'A-heron');

  // Filter /exposures?ecosystem=...
  res = await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.ops, query: { ecosystem: 'wren' } });
  assert.strictEqual(res.status, 200);
  assert.strictEqual(res.json.exposures.length, 0);
  assertError(
    await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.ops, query: { ecosystem: 'npm' } }),
    422,
    'validation_failed',
    'invalid ecosystem query param'
  );
  assertError(
    await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.ops, query: { ecosystem: '' } }),
    422,
    'validation_failed',
    'empty ecosystem query param'
  );

  console.log('3. Version syntax, ordering, equivalence, and text preservation...');
  await resetFleet(baseUrl, BASE_RESET);

  // 3a. Length > 64 rejected
  const longVer = '1.0.0+' + 'a'.repeat(59); // 6 + 59 = 65 chars
  assert.strictEqual(longVer.length, 65);
  assertError(
    await httpRequest(baseUrl, 'POST', '/releases', {
      token: TOK.feed,
      idemKey: nextKey('longv'),
      body: { ecosystem: 'wren', package: 'p', version: longVer, day: 0 },
    }),
    422,
    'validation_failed',
    'version > 64 chars'
  );

  // 3b. WREN syntax and ordering traps
  // Invalid wren versions
  for (const badWren of ['1.0', '01.0.0', '1.0.0-01', '1.0.0-1000000000', '1.0.0-', '1.0.0+', '1.0.0-a..b']) {
    assertError(
      await httpRequest(baseUrl, 'POST', '/releases', {
        token: TOK.feed,
        idemKey: nextKey('bad-wren'),
        body: { ecosystem: 'wren', package: 'pw', version: badWren, day: 0 },
      }),
      422,
      'validation_failed',
      `bad wren ${badWren}`
    );
  }
  // Valid wren: numeric pre-release is NEWER than alphanumeric! Build metadata leading zeros allowed & ignored in equality!
  // Range [1.0.0-alpha, 1.0.0-1): '1.0.0-alpha' < '1.0.0-alpha.1' < '1.0.0-01a' < '1.0.0-1' < '1.0.0'
  // Wait: '0' (ASCII 48) < 'a' (ASCII 97), so '01a' < 'alpha'! Let's test exact ordering:
  // 1.0.0-01a < 1.0.0-alpha < 1.0.0-alpha.1 < 1.0.0-1 < 1.0.0-2 < 1.0.0
  res = await httpRequest(baseUrl, 'POST', '/releases', {
    token: TOK.feed,
    idemKey: nextKey('wren-r1'),
    body: { ecosystem: 'wren', package: 'pw', version: '1.0.0-alpha+001', day: 0 },
  });
  assert.strictEqual(res.status, 201);
  // Same version with different build metadata -> 409 already_released!
  assertError(
    await httpRequest(baseUrl, 'POST', '/releases', {
      token: TOK.feed,
      idemKey: nextKey('wren-dup'),
      body: { ecosystem: 'wren', package: 'pw', version: '1.0.0-alpha+build99', day: 0 },
    }),
    409,
    'already_released',
    'wren build metadata equivalence'
  );
  // Range with introduced == fixed (via build metadata) -> 422!
  assertError(
    await httpRequest(baseUrl, 'POST', '/advisories', {
      token: TOK.feed,
      idemKey: nextKey('wren-bad-range'),
      body: {
        advisory_id: 'A-wren-bad',
        ecosystem: 'wren',
        package: 'pw',
        ranges: [{ introduced: '1.0.0+a', fixed: '1.0.0+b' }],
        severity: 50,
        likelihood: 100,
        day: 0,
      },
    }),
    422,
    'validation_failed',
    'wren introduced == fixed'
  );
  // Range with numeric fixed < alphanumeric introduced -> 422! (In wren, numeric 1 > alphanumeric alpha!)
  assertError(
    await httpRequest(baseUrl, 'POST', '/advisories', {
      token: TOK.feed,
      idemKey: nextKey('wren-bad-order'),
      body: {
        advisory_id: 'A-wren-bad2',
        ecosystem: 'wren',
        package: 'pw',
        ranges: [{ introduced: '1.0.0-1', fixed: '1.0.0-alpha' }],
        severity: 50,
        likelihood: 100,
        day: 0,
      },
    }),
    422,
    'validation_failed',
    'wren numeric > alphanumeric means 1 !< alpha'
  );
  // Valid wren advisory [1.0.0-alpha, 1.0.0-1)
  res = await httpRequest(baseUrl, 'POST', '/advisories', {
    token: TOK.feed,
    idemKey: nextKey('wren-adv'),
    body: {
      advisory_id: 'A-wren',
      ecosystem: 'wren',
      package: 'pw',
      ranges: [{ introduced: '1.0.0-alpha', fixed: '1.0.0-1' }],
      severity: 70,
      likelihood: 200,
      day: 0,
    },
  });
  assert.strictEqual(res.status, 201, res.text);
  // Scan with equivalent version written differently ('1.0.0-alpha+scan2')
  res = await httpRequest(baseUrl, 'POST', '/deployments/d1/scans', {
    token: TOK.scanner,
    idemKey: nextKey('wren-scan'),
    body: { day: 0, packages: [{ ecosystem: 'wren', package: 'pw', version: '1.0.0-alpha+scan2' }] },
  });
  assert.strictEqual(res.status, 200, res.text);
  // Text preserved as scan wrote it
  assert.strictEqual(res.json.deployment.packages[0].version, '1.0.0-alpha+scan2');
  // Release 1.0.0-1+relmeta (closes range since 1.0.0-1 == fixed)
  res = await httpRequest(baseUrl, 'POST', '/releases', {
    token: TOK.feed,
    idemKey: nextKey('wren-fix'),
    body: { ecosystem: 'wren', package: 'pw', version: '1.0.0-1+relmeta', day: 0 },
  });
  assert.strictEqual(res.status, 201);

  // 3c. HERON syntax, equivalence, ordering
  for (const badHeron of ['1.2.3.4.5.6', '01.0', '2.0.rc1', '2.0post1', '2.0dev1', '2.0a', '2.0a1b2', '1!']) {
    assertError(
      await httpRequest(baseUrl, 'POST', '/releases', {
        token: TOK.feed,
        idemKey: nextKey('bad-heron'),
        body: { ecosystem: 'heron', package: 'ph', version: badHeron, day: 0 },
      }),
      422,
      'validation_failed',
      `bad heron ${badHeron}`
    );
  }
  // Release 2.0.dev0, 2.0a1, 2.0b1, 2.0rc1, 2.0, 2.0.post1, 1!0.1
  for (const v of ['2.0.dev0', '2.0a1', '2.0b1', '2.0rc1', '2.0', '2.0.post1', '1!0.1']) {
    res = await httpRequest(baseUrl, 'POST', '/releases', {
      token: TOK.feed,
      idemKey: nextKey('heron-rel'),
      body: { ecosystem: 'heron', package: 'ph', version: v, day: 0 },
    });
    assert.strictEqual(res.status, 201, `heron release ${v}: ${res.text}`);
  }
  // 0!2.0.0 == 2.0 -> 409 already_released
  assertError(
    await httpRequest(baseUrl, 'POST', '/releases', {
      token: TOK.feed,
      idemKey: nextKey('heron-eq'),
      body: { ecosystem: 'heron', package: 'ph', version: '0!2.0.0', day: 0 },
    }),
    409,
    'already_released',
    'heron 0!2.0.0 == 2.0'
  );
  // Check order: .dev < a < b < rc < (none) < .post < 1!0.1
  assertError(
    await httpRequest(baseUrl, 'POST', '/advisories', {
      token: TOK.feed,
      idemKey: nextKey('heron-bad-range'),
      body: {
        advisory_id: 'A-heron-bad',
        ecosystem: 'heron',
        package: 'ph',
        ranges: [{ introduced: '2.0', fixed: '2.0rc1' }],
        severity: 50,
        likelihood: 100,
        day: 0,
      },
    }),
    422,
    'validation_failed',
    'heron 2.0 > 2.0rc1'
  );

  // 3d. CRANE syntax, equivalence, ordering
  for (const badCrane of ['~1.0', 'a1.0', '01:1.0', '1.0-', '1.0-a-b', '1.1234567890', ':1.0']) {
    assertError(
      await httpRequest(baseUrl, 'POST', '/releases', {
        token: TOK.feed,
        idemKey: nextKey('bad-crane'),
        body: { ecosystem: 'crane', package: 'pc', version: badCrane, day: 0 },
      }),
      422,
      'validation_failed',
      `bad crane ${badCrane}`
    );
  }
  // Valid crane with leading zeros in upstream/revision and ~, letters, ., +
  // Order: 1.0~~ < 1.0~rc1 < 1.0 < 1.0a < 1.0.0 < 1.0+dfsg < 1.0-1 < 1:0.1
  for (const v of ['1.0~~', '1.0~rc1', '1.0', '1.0a', '1.0.0', '1.0+dfsg', '1.0-1', '1:0.1']) {
    res = await httpRequest(baseUrl, 'POST', '/releases', {
      token: TOK.feed,
      idemKey: nextKey('crane-rel'),
      body: { ecosystem: 'crane', package: 'pc', version: v, day: 0 },
    });
    assert.strictEqual(res.status, 201, `crane release ${v}: ${res.text}`);
  }
  // Equivalence: 0:01.00-00 == 1.0 -> 409 already_released
  assertError(
    await httpRequest(baseUrl, 'POST', '/releases', {
      token: TOK.feed,
      idemKey: nextKey('crane-eq'),
      body: { ecosystem: 'crane', package: 'pc', version: '0:01.00-00', day: 0 },
    }),
    409,
    'already_released',
    'crane 0:01.00-00 == 1.0'
  );
  // Check order traps in crane ranges:
  // 1.0~rc1 < 1.0 -> valid; 1.0 < 1.0~rc1 -> 422
  assertError(
    await httpRequest(baseUrl, 'POST', '/advisories', {
      token: TOK.feed,
      idemKey: nextKey('crane-bad1'),
      body: {
        advisory_id: 'A-crane-bad1',
        ecosystem: 'crane',
        package: 'pc',
        ranges: [{ introduced: '1.0', fixed: '1.0~rc1' }],
        severity: 50,
        likelihood: 100,
        day: 0,
      },
    }),
    422,
    'validation_failed',
    'crane ~ sorts before end'
  );
  // 1.0a < 1.0.0 < 1.0+dfsg: reverse must fail
  assertError(
    await httpRequest(baseUrl, 'POST', '/advisories', {
      token: TOK.feed,
      idemKey: nextKey('crane-bad2'),
      body: {
        advisory_id: 'A-crane-bad2',
        ecosystem: 'crane',
        package: 'pc',
        ranges: [{ introduced: '1.0.0', fixed: '1.0a' }],
        severity: 50,
        likelihood: 100,
        day: 0,
      },
    }),
    422,
    'validation_failed',
    'crane letter < dot'
  );
  assertError(
    await httpRequest(baseUrl, 'POST', '/advisories', {
      token: TOK.feed,
      idemKey: nextKey('crane-bad3'),
      body: {
        advisory_id: 'A-crane-bad3',
        ecosystem: 'crane',
        package: 'pc',
        ranges: [{ introduced: '1.0+dfsg', fixed: '1.0.0' }],
        severity: 50,
        likelihood: 100,
        day: 0,
      },
    }),
    422,
    'validation_failed',
    'crane dot < plus'
  );

  // Plan picks release text as released ('1.0.0-1+relmeta')
  res = await httpRequest(baseUrl, 'POST', '/plans', {
    token: TOK.ops,
    idemKey: nextKey('wren-plan'),
    body: { day: 0, slots: 1 },
  });
  assert.strictEqual(res.status, 201, res.text);
  assert.strictEqual(res.json.plan.upgrades.length, 1);
  assert.strictEqual(res.json.plan.upgrades[0].version, '1.0.0-1+relmeta');

  console.log('4. Yanks, Freezes, and Multi-Ecosystem Slot Sharing...');
  await resetFleet(baseUrl, BASE_RESET);

  // Releases for heron libh: 1.0, 2.0, 3.0
  for (const v of ['1.0', '2.0', '3.0']) {
    res = await httpRequest(baseUrl, 'POST', '/releases', {
      token: TOK.feed,
      idemKey: nextKey('h-rel'),
      body: { ecosystem: 'heron', package: 'libh', version: v, day: 1 },
    });
    assert.strictEqual(res.status, 201);
  }
  // Releases for plain libp: 1.0.0, 2.0.0
  for (const v of ['1.0.0', '2.0.0']) {
    res = await httpRequest(baseUrl, 'POST', '/releases', {
      token: TOK.feed,
      idemKey: nextKey('p-rel'),
      body: { package: 'libp', version: v, day: 1 },
    });
    assert.strictEqual(res.status, 201);
  }

  // Advisory on heron libh < 2.0, and plain libp < 2.0.0
  res = await httpRequest(baseUrl, 'POST', '/advisories', {
    token: TOK.feed,
    idemKey: nextKey('adv-h'),
    body: {
      advisory_id: 'A-h',
      ecosystem: 'heron',
      package: 'libh',
      ranges: [{ introduced: null, fixed: '2.0' }],
      severity: 80,
      likelihood: 500,
      day: 1,
    },
  });
  assert.strictEqual(res.status, 201);
  res = await httpRequest(baseUrl, 'POST', '/advisories', {
    token: TOK.feed,
    idemKey: nextKey('adv-p'),
    body: {
      advisory_id: 'A-p',
      package: 'libp',
      ranges: [{ introduced: null, fixed: '2.0.0' }],
      severity: 80,
      likelihood: 500,
      day: 1,
    },
  });
  assert.strictEqual(res.status, 201);

  // Yank heron libh 2.0 using equivalent '0!2.0.0' -> returns released text '2.0'!
  res = await httpRequest(baseUrl, 'POST', '/yanks', {
    token: TOK.feed,
    idemKey: 'yank-h-2',
    body: { ecosystem: 'heron', package: 'libh', version: '0!2.0.0', day: 2 },
  });
  assert.strictEqual(res.status, 200, res.text);
  assert.deepStrictEqual(res.json, {
    yank: { ecosystem: 'heron', package: 'libh', version: '2.0', day: 2 },
  });
  // Already yanked -> 409 already_yanked (with new key)
  assertError(
    await httpRequest(baseUrl, 'POST', '/yanks', {
      token: TOK.feed,
      idemKey: nextKey('yank-dup'),
      body: { ecosystem: 'heron', package: 'libh', version: '2.0', day: 2 },
    }),
    409,
    'already_yanked',
    'already yanked'
  );
  // Unknown release yank -> 409 unknown_release
  assertError(
    await httpRequest(baseUrl, 'POST', '/yanks', {
      token: TOK.feed,
      idemKey: nextKey('yank-unk'),
      body: { ecosystem: 'heron', package: 'libh', version: '9.9', day: 2 },
    }),
    409,
    'unknown_release',
    'unknown release yank'
  );

  // Scan d1 and d2 with heron libh 1.0 and plain libp 1.0.0; d3 with heron libh 2.0 (yanked scan allowed!)
  for (const d of ['d1', 'd2']) {
    res = await httpRequest(baseUrl, 'POST', `/deployments/${d}/scans`, {
      token: TOK.scanner,
      idemKey: nextKey('sc'),
      body: {
        day: 2,
        packages: [
          { ecosystem: 'heron', package: 'libh', version: '1.0' },
          { package: 'libp', version: '1.0.0' },
        ],
      },
    });
    assert.strictEqual(res.status, 200);
  }
  res = await httpRequest(baseUrl, 'POST', '/deployments/d3/scans', {
    token: TOK.scanner,
    idemKey: nextKey('sc-d3'),
    body: {
      day: 2,
      packages: [{ ecosystem: 'heron', package: 'libh', version: '2.0' }],
    },
  });
  assert.strictEqual(res.status, 200, 'scan may still report yanked release');

  // Freeze tests:
  // t2 cannot freeze t1's deployment d1 -> 404
  assertError(
    await httpRequest(baseUrl, 'POST', '/freezes', {
      token: TOK.t2,
      idemKey: nextKey('frz-other'),
      body: { deployment_id: 'd1', from: 3, until: 4, day: 2 },
    }),
    404,
    'not_found',
    'team cannot freeze other team deployment'
  );
  // feed/scanner cannot freeze -> 403
  assertError(
    await httpRequest(baseUrl, 'POST', '/freezes', {
      token: TOK.feed,
      idemKey: nextKey('frz-feed'),
      body: { deployment_id: 'd1', from: 3, until: 4, day: 2 },
    }),
    403,
    'forbidden',
    'feed cannot freeze'
  );
  // Invalid freeze dates -> 422
  assertError(
    await httpRequest(baseUrl, 'POST', '/freezes', {
      token: TOK.t1,
      idemKey: nextKey('frz-bad1'),
      body: { deployment_id: 'd1', from: 1, until: 4, day: 2 },
    }),
    422,
    'validation_failed',
    'freeze from < day'
  );
  assertError(
    await httpRequest(baseUrl, 'POST', '/freezes', {
      token: TOK.t1,
      idemKey: nextKey('frz-bad2'),
      body: { deployment_id: 'd1', from: 5, until: 4, day: 2 },
    }),
    422,
    'validation_failed',
    'freeze until < from'
  );

  // Team t1 freezes d1 for days [3, 4]
  res = await httpRequest(baseUrl, 'POST', '/freezes', {
    token: TOK.t1,
    idemKey: 'frz-d1',
    body: { deployment_id: 'd1', from: 3, until: 4, day: 2 },
  });
  assert.strictEqual(res.status, 201, res.text);
  assert.deepStrictEqual(res.json, {
    freeze: { deployment_id: 'd1', from: 3, until: 4, day: 2 },
  });

  // Plan on day 3 with slots=1:
  // d1 is frozen (must NOT appear on day 3), d2 is NOT frozen.
  // For d2 heron libh, 2.0 is yanked so plan MUST upgrade to 3.0 (not 2.0)!
  res = await httpRequest(baseUrl, 'POST', '/plans', {
    token: TOK.ops,
    idemKey: nextKey('plan-d3'),
    body: { day: 3, slots: 1 },
  });
  assert.strictEqual(res.status, 201, res.text);
  const up3 = res.json.plan.upgrades;
  assert.strictEqual(up3.length, 1);
  assert.strictEqual(up3[0].deployment_id, 'd2');
  if (up3[0].ecosystem === 'heron') {
    assert.strictEqual(up3[0].version, '3.0', 'must not upgrade to yanked 2.0');
  }

  // Now reset and test slot sharing with slots=1 across d1 and d2 on heron libh:
  // Both d1 and d2 unfrozen, both exposed on heron libh 1.0 (fixed at 3.0).
  // With slots=1, Rule 4 REQUIRES upgrading BOTH d1 and d2 to heron libh 3.0 because together they take only 1 slot!
  await resetFleet(baseUrl, BASE_RESET);
  for (const v of ['1.0', '3.0']) {
    res = await httpRequest(baseUrl, 'POST', '/releases', {
      token: TOK.feed,
      idemKey: nextKey('ss-rel'),
      body: { ecosystem: 'heron', package: 'libh', version: v, day: 1 },
    });
    assert.strictEqual(res.status, 201);
  }
  res = await httpRequest(baseUrl, 'POST', '/advisories', {
    token: TOK.feed,
    idemKey: nextKey('ss-adv'),
    body: {
      advisory_id: 'A-ss',
      ecosystem: 'heron',
      package: 'libh',
      ranges: [{ introduced: null, fixed: '3.0' }],
      severity: 90,
      likelihood: 500,
      day: 1,
    },
  });
  assert.strictEqual(res.status, 201);
  for (const d of ['d1', 'd2']) {
    res = await httpRequest(baseUrl, 'POST', `/deployments/${d}/scans`, {
      token: TOK.scanner,
      idemKey: nextKey('ss-sc'),
      body: { day: 1, packages: [{ ecosystem: 'heron', package: 'libh', version: '1.0' }] },
    });
    assert.strictEqual(res.status, 200);
  }
  res = await httpRequest(baseUrl, 'POST', '/plans', {
    token: TOK.ops,
    idemKey: nextKey('ss-plan'),
    body: { day: 1, slots: 1 },
  });
  assert.strictEqual(res.status, 201, res.text);
  assert.strictEqual(
    res.json.plan.upgrades.length,
    2,
    `slot sharing with slots=1 must upgrade both d1 and d2 (got ${JSON.stringify(res.json.plan.upgrades)})`
  );
  assert.deepStrictEqual(
    res.json.plan.upgrades.map((u) => u.deployment_id).sort(),
    ['d1', 'd2']
  );

  // Verify plain packages do NOT share slots:
  await resetFleet(baseUrl, BASE_RESET);
  for (const v of ['1.0.0', '2.0.0']) {
    res = await httpRequest(baseUrl, 'POST', '/releases', {
      token: TOK.feed,
      idemKey: nextKey('pl-rel'),
      body: { package: 'libp', version: v, day: 1 },
    });
    assert.strictEqual(res.status, 201);
  }
  res = await httpRequest(baseUrl, 'POST', '/advisories', {
    token: TOK.feed,
    idemKey: nextKey('pl-adv'),
    body: {
      advisory_id: 'A-pl',
      package: 'libp',
      ranges: [{ introduced: null, fixed: '2.0.0' }],
      severity: 90,
      likelihood: 500,
      day: 1,
    },
  });
  assert.strictEqual(res.status, 201);
  for (const d of ['d1', 'd2']) {
    res = await httpRequest(baseUrl, 'POST', `/deployments/${d}/scans`, {
      token: TOK.scanner,
      idemKey: nextKey('pl-sc'),
      body: { day: 1, packages: [{ package: 'libp', version: '1.0.0' }] },
    });
    assert.strictEqual(res.status, 200);
  }
  res = await httpRequest(baseUrl, 'POST', '/plans', {
    token: TOK.ops,
    idemKey: nextKey('pl-plan'),
    body: { day: 1, slots: 1 },
  });
  assert.strictEqual(res.status, 201, res.text);
  assert.strictEqual(
    res.json.plan.upgrades.length,
    1,
    `plain packages must NOT share slots with slots=1 (got ${JSON.stringify(res.json.plan.upgrades)})`
  );

  console.log('ALL test_stage2_core CHECKS PASSED!');
}

async function main() {
  const target = await acquireStage2Target();
  try {
    await runTests(target.baseUrl);
  } finally {
    await target.stop();
    target.cleanupDataDir();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
