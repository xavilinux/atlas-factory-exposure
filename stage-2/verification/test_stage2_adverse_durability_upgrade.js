'use strict';

const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const {
  acquireStage2Target,
  startStage1Target,
  httpRequest,
  assertError,
  nextKey,
  resetFleet,
} = require('./lib/client');

const TOK = {
  feed: 'tok-feed-adv',
  scanner: 'tok-scan-adv',
  ops: 'tok-ops-adv',
  t1: 'tok-t1-adv',
  t2: 'tok-t2-adv',
};

const BASE_RESET = {
  teams: [
    { team_id: 't1', token: TOK.t1 },
    { team_id: 't2', token: TOK.t2 },
  ],
  deployments: [
    { deployment_id: 'd1', team_id: 't1', criticality: 3, windows: [0, 3] },
    { deployment_id: 'd2', team_id: 't1', criticality: 2, windows: [1, 4] },
    { deployment_id: 'd3', team_id: 't2', criticality: 5, windows: [2, 5] },
  ],
  feed_token: TOK.feed,
  scanner_token: TOK.scanner,
  ops_token: TOK.ops,
};

async function testCumulativeAdverse(baseUrl) {
  console.log('1. Cumulative Stage 1+2 adverse cases (tokens, 4xx replay, exposure lifecycle, pagination, concurrency)...');
  await resetFleet(baseUrl, BASE_RESET);

  // Release + advisory + scan
  for (const v of ['1.0.0', '1.2.0', '2.0.0']) {
    const r = await httpRequest(baseUrl, 'POST', '/releases', {
      token: TOK.feed,
      idemKey: nextKey('rel'),
      body: { package: 'libz', version: v, day: 1 },
    });
    assert.strictEqual(r.status, 201);
  }
  let res = await httpRequest(baseUrl, 'POST', '/advisories', {
    token: TOK.feed,
    idemKey: 'adv-a1',
    body: {
      advisory_id: 'A1',
      package: 'libz',
      ranges: [{ introduced: '1.0.0', fixed: '1.2.0' }],
      severity: 75, // +30 fix_by
      likelihood: 200,
      day: 2,
    },
  });
  assert.strictEqual(res.status, 201);

  // 4xx idempotency replay: trigger 409 unknown_release with key 'idem-409'
  const badScanBody = { day: 3, packages: [{ package: 'libz', version: '9.9.9' }] };
  res = await httpRequest(baseUrl, 'POST', '/deployments/d1/scans', {
    token: TOK.scanner,
    idemKey: 'idem-409',
    body: badScanBody,
  });
  assertError(res, 409, 'unknown_release');

  // Now release 9.9.9 and advance day to 10; replaying 'idem-409' MUST STILL return 409 unknown_release!
  res = await httpRequest(baseUrl, 'POST', '/releases', {
    token: TOK.feed,
    idemKey: nextKey('rel999'),
    body: { package: 'libz', version: '9.9.9', day: 10 },
  });
  assert.strictEqual(res.status, 201);
  res = await httpRequest(baseUrl, 'POST', '/deployments/d1/scans', {
    token: TOK.scanner,
    idemKey: 'idem-409',
    body: badScanBody,
  });
  assertError(res, 409, 'unknown_release', '4xx refusal must replay identically even after release & day advance');

  // Different body with same key -> 409 idempotency_key_reuse
  assertError(
    await httpRequest(baseUrl, 'POST', '/deployments/d1/scans', {
      token: TOK.scanner,
      idemKey: 'idem-409',
      body: { day: 10, packages: [] },
    }),
    409,
    'idempotency_key_reuse'
  );

  // Missing / too-long Idempotency-Key -> 422
  assertError(
    await httpRequest(baseUrl, 'POST', '/releases', {
      token: TOK.feed,
      body: { package: 'libz', version: '2.1.0', day: 10 },
    }),
    422,
    'validation_failed',
    'missing idempotency key'
  );
  assertError(
    await httpRequest(baseUrl, 'POST', '/releases', {
      token: TOK.feed,
      idemKey: 'x'.repeat(201),
      body: { package: 'libz', version: '2.1.0', day: 10 },
    }),
    422,
    'validation_failed',
    'idempotency key > 200 chars'
  );

  // Scan d1 -> opens A1 on day 10 (fix_by = 40)
  res = await httpRequest(baseUrl, 'POST', '/deployments/d1/scans', {
    token: TOK.scanner,
    idemKey: nextKey('sc-open'),
    body: { day: 10, packages: [{ package: 'libz', version: '1.0.0' }] },
  });
  assert.strictEqual(res.status, 200);
  res = await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.t1 });
  assert.strictEqual(res.status, 200);
  assert.strictEqual(res.json.exposures.length, 1);
  assert.strictEqual(res.json.exposures[0].opened_day, 10);
  assert.strictEqual(res.json.exposures[0].fix_by, 40);

  // Change d1 criticality 3 -> 5 on day 12: risk rises, fix_by stays 40!
  res = await httpRequest(baseUrl, 'POST', '/deployments/d1/changes', {
    token: TOK.ops,
    idemKey: nextKey('chg'),
    body: { day: 12, criticality: 5, windows: [0, 1, 2, 3, 4, 5, 6] },
  });
  assert.strictEqual(res.status, 200);
  res = await httpRequest(baseUrl, 'GET', '/summary', { token: TOK.ops });
  assert.strictEqual(res.json.risk, 5 * 75);
  res = await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.t1 });
  assert.strictEqual(res.json.exposures[0].fix_by, 40, 'change must not alter fix_by');

  // Scan d1 to 1.2.0 (closes) then back to 1.0.0 (re-opens with new opened_day=15, fix_by=45!)
  res = await httpRequest(baseUrl, 'POST', '/deployments/d1/scans', {
    token: TOK.scanner,
    idemKey: nextKey('sc-close'),
    body: { day: 14, packages: [{ package: 'libz', version: '1.2.0' }] },
  });
  assert.strictEqual(res.status, 200);
  res = await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.t1 });
  assert.strictEqual(res.json.exposures.length, 0);

  res = await httpRequest(baseUrl, 'POST', '/deployments/d1/scans', {
    token: TOK.scanner,
    idemKey: nextKey('sc-reopen'),
    body: { day: 15, packages: [{ package: 'libz', version: '1.0.0' }] },
  });
  assert.strictEqual(res.status, 200);
  res = await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.t1 });
  assert.strictEqual(res.json.exposures.length, 1);
  assert.strictEqual(res.json.exposures[0].opened_day, 15);
  assert.strictEqual(res.json.exposures[0].fix_by, 45);

  // Token rotation preserves idempotency keys per caller
  res = await httpRequest(baseUrl, 'POST', '/tokens', {
    token: TOK.ops,
    idemKey: nextKey('rot-feed'),
    body: { role: 'feed', token: 'tok-feed-adv-v2', day: 15 },
  });
  assert.strictEqual(res.status, 200);
  // Old token fails 401
  assertError(
    await httpRequest(baseUrl, 'POST', '/releases', {
      token: TOK.feed,
      idemKey: nextKey('old'),
      body: { package: 'libz', version: '2.2.0', day: 15 },
    }),
    401,
    'unauthenticated'
  );
  // New token replays 'adv-a1'
  res = await httpRequest(baseUrl, 'POST', '/advisories', {
    token: 'tok-feed-adv-v2',
    idemKey: 'adv-a1',
    body: {
      advisory_id: 'A1',
      package: 'libz',
      ranges: [{ introduced: '1.0.0', fixed: '1.2.0' }],
      severity: 75,
      likelihood: 200,
      day: 2,
    },
  });
  assert.strictEqual(res.status, 201);

  // Pagination & invalid params on GET /exposures
  assertError(
    await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.ops, query: { limit: 0 } }),
    422,
    'validation_failed'
  );
  assertError(
    await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.ops, query: { limit: 501 } }),
    422,
    'validation_failed'
  );
  assertError(
    await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.ops, query: { after: 'bad' } }),
    422,
    'validation_failed'
  );
  assertError(
    await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.t1, query: { deployment_id: 'd3' } }),
    404,
    'not_found',
    'team filtering by other team deployment_id'
  );

  // 50 concurrent in-flight requests (25 identical idempotent releases + 25 distinct releases)
  const idemBody = { ecosystem: 'wren', package: 'conc-pkg', version: '1.0.0', day: 16 };
  const storm = [];
  for (let i = 0; i < 25; i++) {
    storm.push(
      httpRequest(baseUrl, 'POST', '/releases', {
        token: 'tok-feed-adv-v2',
        idemKey: 'storm-same',
        body: idemBody,
      })
    );
  }
  for (let i = 0; i < 25; i++) {
    storm.push(
      httpRequest(baseUrl, 'POST', '/releases', {
        token: 'tok-feed-adv-v2',
        idemKey: `storm-uniq-${i}`,
        body: { ecosystem: 'heron', package: `pkg-${i}`, version: '1.0', day: 16 },
      })
    );
  }
  const stormResults = await Promise.all(storm);
  for (let i = 0; i < 25; i++) {
    assert.strictEqual(stormResults[i].status, 201, `storm same[${i}]: ${stormResults[i].text}`);
  }
  for (let i = 25; i < 50; i++) {
    assert.strictEqual(stormResults[i].status, 201, `storm uniq[${i}]: ${stormResults[i].text}`);
  }
}

async function testCrashDurability() {
  if (process.env.EXPOSURE_URL) {
    console.log('2. Skipping ungraceful crash/restart test (EXPOSURE_URL external target set).');
    return;
  }
  console.log('2. Ungraceful SIGKILL crash/restart durability...');
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'exp-crash-'));
  let srv = await acquireStage2Target({ requireLocalRestart: true, dataDir });
  try {
    await resetFleet(srv.baseUrl, BASE_RESET);
    // Populate state across all Stage 2 features
    for (const [eco, pkg, ver] of [
      ['plain', 'p1', '1.0.0'],
      ['plain', 'p1', '1.1.0'],
      ['heron', 'h1', '1.0'],
      ['heron', 'h1', '2.0'],
      ['heron', 'h1', '3.0'],
      ['crane', 'c1', '1.0~rc1'],
      ['crane', 'c1', '1.0'],
    ]) {
      const r = await httpRequest(srv.baseUrl, 'POST', '/releases', {
        token: TOK.feed,
        idemKey: `crash-rel-${eco}-${pkg}-${ver}`,
        body: { ecosystem: eco, package: pkg, version: ver, day: 1 },
      });
      assert.strictEqual(r.status, 201);
    }
    assert.strictEqual(
      (
        await httpRequest(srv.baseUrl, 'POST', '/advisories', {
          token: TOK.feed,
          idemKey: 'crash-adv1',
          body: {
            advisory_id: 'A-crash',
            ecosystem: 'heron',
            package: 'h1',
            ranges: [{ introduced: '1.0', fixed: '2.0' }],
            severity: 95,
            likelihood: 500,
            day: 2,
          },
        })
      ).status,
      201
    );
    assert.strictEqual(
      (
        await httpRequest(srv.baseUrl, 'POST', '/advisories/A-crash/exploited', {
          token: TOK.feed,
          idemKey: 'crash-exp',
          body: { day: 3 },
        })
      ).status,
      200
    );
    assert.strictEqual(
      (
        await httpRequest(srv.baseUrl, 'POST', '/yanks', {
          token: TOK.feed,
          idemKey: 'crash-yank',
          body: { ecosystem: 'heron', package: 'h1', version: '0!2.0.0', day: 3 },
        })
      ).status,
      200
    );
    assert.strictEqual(
      (
        await httpRequest(srv.baseUrl, 'POST', '/deployments/d1/scans', {
          token: TOK.scanner,
          idemKey: 'crash-scan',
          body: { day: 3, packages: [{ ecosystem: 'heron', package: 'h1', version: '1.0' }] },
        })
      ).status,
      200
    );
    assert.strictEqual(
      (
        await httpRequest(srv.baseUrl, 'POST', '/freezes', {
          token: TOK.t1,
          idemKey: 'crash-frz',
          body: { deployment_id: 'd1', from: 6, until: 8, day: 3 },
        })
      ).status,
      201
    );
    assert.strictEqual(
      (
        await httpRequest(srv.baseUrl, 'POST', '/tokens', {
          token: TOK.ops,
          idemKey: 'crash-rot',
          body: { role: 'feed', token: 'tok-feed-crash-v2', day: 4 },
        })
      ).status,
      200
    );
    // Record a 409 refusal idempotency key
    assertError(
      await httpRequest(srv.baseUrl, 'POST', '/yanks', {
        token: 'tok-feed-crash-v2',
        idemKey: 'crash-yank-409',
        body: { ecosystem: 'heron', package: 'h1', version: '2.0', day: 4 },
      }),
      409,
      'already_yanked'
    );
    assert.strictEqual(
      (
        await httpRequest(srv.baseUrl, 'POST', '/plans', {
          token: TOK.ops,
          idemKey: 'crash-plan6',
          body: { day: 6, slots: 2 },
        })
      ).status,
      201
    );

    const sumBefore = (await httpRequest(srv.baseUrl, 'GET', '/summary', { token: TOK.ops })).json;
    const expBefore = (await httpRequest(srv.baseUrl, 'GET', '/exposures', { token: TOK.ops })).json;

    // Ungraceful kill!
    await srv.crashKill();

    // Restart against same DATA_DIR
    srv = await acquireStage2Target({ requireLocalRestart: true, dataDir });

    const sumAfter = (await httpRequest(srv.baseUrl, 'GET', '/summary', { token: TOK.ops })).json;
    const expAfter = (await httpRequest(srv.baseUrl, 'GET', '/exposures', { token: TOK.ops })).json;
    assert.deepStrictEqual(sumAfter, sumBefore, 'summary survived crash');
    assert.deepStrictEqual(expAfter, expBefore, 'exposures survived crash');

    // Old feed token still invalid & taken
    assertError(
      await httpRequest(srv.baseUrl, 'POST', '/releases', {
        token: TOK.feed,
        idemKey: 'after-crash-oldtok',
        body: { package: 'p1', version: '9.9.9', day: 6 },
      }),
      401,
      'unauthenticated'
    );
    // Rotated feed token replays pre-rotation idempotency key AND post-rotation 409 refusal
    const rReplay = await httpRequest(srv.baseUrl, 'POST', '/advisories', {
      token: 'tok-feed-crash-v2',
      idemKey: 'crash-adv1',
      body: {
        advisory_id: 'A-crash',
        ecosystem: 'heron',
        package: 'h1',
        ranges: [{ introduced: '1.0', fixed: '2.0' }],
        severity: 95,
        likelihood: 500,
        day: 2,
      },
    });
    assert.strictEqual(rReplay.status, 201);
    assertError(
      await httpRequest(srv.baseUrl, 'POST', '/yanks', {
        token: 'tok-feed-crash-v2',
        idemKey: 'crash-yank-409',
        body: { ecosystem: 'heron', package: 'h1', version: '2.0', day: 4 },
      }),
      409,
      'already_yanked'
    );
    // Stale day refused
    assertError(
      await httpRequest(srv.baseUrl, 'POST', '/releases', {
        token: 'tok-feed-crash-v2',
        idemKey: 'after-crash-stale',
        body: { package: 'p1', version: '1.2.0', day: 5 },
      }),
      409,
      'stale_time'
    );
    // Day 6 already planned
    assertError(
      await httpRequest(srv.baseUrl, 'POST', '/plans', {
        token: TOK.ops,
        idemKey: 'after-crash-plan6',
        body: { day: 6, slots: 1 },
      }),
      409,
      'already_planned'
    );
    // Freeze still active on day 7 (d1 frozen [6..8])
    const p7 = await httpRequest(srv.baseUrl, 'POST', '/plans', {
      token: TOK.ops,
      idemKey: 'after-crash-plan7',
      body: { day: 7, slots: 5 },
    });
    assert.strictEqual(p7.status, 201);
    assert.strictEqual(
      p7.json.plan.upgrades.filter((u) => u.deployment_id === 'd1').length,
      0,
      'freeze on d1 [6..8] survived crash'
    );
  } finally {
    await srv.stop();
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
}

async function testStage1UpgradeImport(stage2BaseUrl) {
  console.log('3. Genuine Stage 1 export -> Stage 2 import upgrade...');
  const s1 = await startStage1Target();
  let exportJsonText;
  let s1Summary;
  let s1Exposures;
  let s1RelResp;
  let s1RefusalResp;
  try {
    await resetFleet(s1.baseUrl, BASE_RESET);
    for (const v of ['1.0.0', '1.2.0', '2.0.0']) {
      const r = await httpRequest(s1.baseUrl, 'POST', '/releases', {
        token: TOK.feed,
        idemKey: `s1-rel-${v}`,
        body: { package: 'libz', version: v, day: 1 },
      });
      assert.strictEqual(r.status, 201);
      if (v === '1.2.0') s1RelResp = r;
    }
    assert.strictEqual(
      (
        await httpRequest(s1.baseUrl, 'POST', '/advisories', {
          token: TOK.feed,
          idemKey: 's1-adv',
          body: {
            advisory_id: 'A-s1',
            package: 'libz',
            ranges: [{ introduced: '1.0.0', fixed: '1.2.0' }],
            severity: 80,
            likelihood: 300,
            day: 2,
          },
        })
      ).status,
      201
    );
    assert.strictEqual(
      (
        await httpRequest(s1.baseUrl, 'POST', '/advisories/A-s1/exploited', {
          token: TOK.feed,
          idemKey: 's1-exp',
          body: { day: 3 },
        })
      ).status,
      200
    );
    assert.strictEqual(
      (
        await httpRequest(s1.baseUrl, 'POST', '/deployments/d1/scans', {
          token: TOK.scanner,
          idemKey: 's1-sc',
          body: { day: 3, packages: [{ package: 'libz', version: '1.0.0' }] },
        })
      ).status,
      200
    );
    assert.strictEqual(
      (
        await httpRequest(s1.baseUrl, 'POST', '/deployments/d1/changes', {
          token: TOK.ops,
          idemKey: 's1-chg',
          body: { day: 4, criticality: 5, windows: [0, 3, 6] },
        })
      ).status,
      200
    );
    // Refusal idempotency in Stage 1
    s1RefusalResp = await httpRequest(s1.baseUrl, 'POST', '/deployments/d2/scans', {
      token: TOK.scanner,
      idemKey: 's1-bad-scan',
      body: { day: 4, packages: [{ package: 'libz', version: '9.9.9' }] },
    });
    assertError(s1RefusalResp, 409, 'unknown_release');

    // Token rotation in Stage 1
    assert.strictEqual(
      (
        await httpRequest(s1.baseUrl, 'POST', '/tokens', {
          token: TOK.ops,
          idemKey: 's1-rot',
          body: { role: 'feed', token: 'tok-feed-s1-v2', day: 5 },
        })
      ).status,
      200
    );
    // Plan on day 6 in Stage 1
    assert.strictEqual(
      (
        await httpRequest(s1.baseUrl, 'POST', '/plans', {
          token: TOK.ops,
          idemKey: 's1-plan6',
          body: { day: 6, slots: 1 },
        })
      ).status,
      201
    );

    s1Summary = (await httpRequest(s1.baseUrl, 'GET', '/summary', { token: TOK.ops })).json;
    s1Exposures = (await httpRequest(s1.baseUrl, 'GET', '/exposures', { token: TOK.ops })).json;
    const exp = await httpRequest(s1.baseUrl, 'GET', '/_test/export');
    assert.strictEqual(exp.status, 200);
    exportJsonText = exp.text;
  } finally {
    await s1.stop();
    s1.cleanupDataDir();
  }

  // First reset Stage 2 with a distinct token so we verify invalid import doesn't clobber state
  await resetFleet(stage2BaseUrl, {
    teams: [],
    deployments: [],
    feed_token: 'sentinel-f',
    scanner_token: 'sentinel-s',
    ops_token: 'sentinel-o',
  });
  assertError(
    await httpRequest(stage2BaseUrl, 'POST', '/_test/import', { body: { invalid: true } }),
    422,
    'validation_failed',
    'invalid import rejected'
  );
  assert.strictEqual(
    (await httpRequest(stage2BaseUrl, 'GET', '/summary', { token: 'sentinel-o' })).status,
    200,
    'failed import left state untouched'
  );

  // Import genuine Stage 1 export into Stage 2
  const imp = await httpRequest(stage2BaseUrl, 'POST', '/_test/import', { rawBody: exportJsonText });
  assert.strictEqual(imp.status, 204, `Stage 1 export import failed: ${imp.status} ${imp.text}`);

  // Summary matches Stage 1
  const s2Summary = (await httpRequest(stage2BaseUrl, 'GET', '/summary', { token: TOK.ops })).json;
  assert.deepStrictEqual(s2Summary, s1Summary);

  // Exposures in Stage 2 carry ecosystem: "plain" and same opened_day / fix_by / exploited / overdue
  const s2Exposures = (await httpRequest(stage2BaseUrl, 'GET', '/exposures', { token: TOK.ops })).json;
  assert.strictEqual(s2Exposures.exposures.length, s1Exposures.exposures.length);
  assert.strictEqual(s2Exposures.exposures[0].ecosystem, 'plain');
  assert.strictEqual(s2Exposures.exposures[0].opened_day, s1Exposures.exposures[0].opened_day);
  assert.strictEqual(s2Exposures.exposures[0].fix_by, s1Exposures.exposures[0].fix_by);

  // Deployment in Stage 2 carries ecosystem: "plain"
  const s2Dep = (await httpRequest(stage2BaseUrl, 'GET', '/deployments/d1', { token: TOK.t1 })).json;
  assert.strictEqual(s2Dep.deployment.packages[0].ecosystem, 'plain');
  assert.strictEqual(s2Dep.deployment.criticality, 5);

  // Pre-upgrade idempotent responses repeated EXACTLY as Stage 1 returned them!
  const replayRel = await httpRequest(stage2BaseUrl, 'POST', '/releases', {
    token: 'tok-feed-s1-v2',
    idemKey: 's1-rel-1.2.0',
    body: { package: 'libz', version: '1.2.0', day: 1 },
  });
  assert.strictEqual(replayRel.status, s1RelResp.status);
  assert.deepStrictEqual(replayRel.json, s1RelResp.json, 'Stage 1 cached response must repeat exactly as it was');

  const replayRefusal = await httpRequest(stage2BaseUrl, 'POST', '/deployments/d2/scans', {
    token: TOK.scanner,
    idemKey: 's1-bad-scan',
    body: { day: 4, packages: [{ package: 'libz', version: '9.9.9' }] },
  });
  assert.strictEqual(replayRefusal.status, s1RefusalResp.status);
  assert.deepStrictEqual(replayRefusal.json, s1RefusalResp.json);

  // Revoked Stage 1 token still 401 & 409 token_taken
  assertError(
    await httpRequest(stage2BaseUrl, 'POST', '/releases', {
      token: TOK.feed,
      idemKey: nextKey('s2-old'),
      body: { package: 'libz', version: '3.0.0', day: 6 },
    }),
    401,
    'unauthenticated'
  );
  // Day 6 still already_planned
  assertError(
    await httpRequest(stage2BaseUrl, 'POST', '/plans', {
      token: TOK.ops,
      idemKey: nextKey('s2-plan6'),
      body: { day: 6, slots: 1 },
    }),
    409,
    'already_planned'
  );

  // Continue quarter in Stage 2: yank Stage 1 release 1.2.0, add heron package, plan day 7!
  let res = await httpRequest(stage2BaseUrl, 'POST', '/yanks', {
    token: 'tok-feed-s1-v2',
    idemKey: nextKey('s2-yank'),
    body: { package: 'libz', version: '1.2.0', day: 7 },
  });
  assert.strictEqual(res.status, 200);
  res = await httpRequest(stage2BaseUrl, 'POST', '/releases', {
    token: 'tok-feed-s1-v2',
    idemKey: nextKey('s2-h1'),
    body: { ecosystem: 'heron', package: 'hpkg', version: '1.0', day: 7 },
  });
  assert.strictEqual(res.status, 201);
  // Day 7: d1 has windows [0, 3, 6] -> 7%7=0 is in window, 1.2.0 is yanked -> plan upgrades d1 to 2.0.0!
  res = await httpRequest(stage2BaseUrl, 'POST', '/plans', {
    token: TOK.ops,
    idemKey: nextKey('s2-plan7'),
    body: { day: 7, slots: 1 },
  });
  assert.strictEqual(res.status, 201, res.text);
  assert.strictEqual(res.json.plan.upgrades.length, 1);
  assert.strictEqual(res.json.plan.upgrades[0].ecosystem, 'plain');
  assert.strictEqual(res.json.plan.upgrades[0].version, '2.0.0');

  // Also test Stage 2 -> Stage 2 export/import round-trip!
  const s2Exp = await httpRequest(stage2BaseUrl, 'GET', '/_test/export');
  assert.strictEqual(s2Exp.status, 200);
  await resetFleet(stage2BaseUrl, BASE_RESET);
  assert.strictEqual(
    (await httpRequest(stage2BaseUrl, 'POST', '/_test/import', { rawBody: s2Exp.text })).status,
    204
  );
  const s2Plan7After = await httpRequest(stage2BaseUrl, 'POST', '/plans', {
    token: TOK.ops,
    idemKey: nextKey('s2-plan7-dup'),
    body: { day: 7, slots: 1 },
  });
  assertError(s2Plan7After, 409, 'already_planned', 'Stage 2 export->import preserves day 7 plan');
}

async function main() {
  const target = await acquireStage2Target();
  try {
    await testCumulativeAdverse(target.baseUrl);
    await testCrashDurability();
    await testStage1UpgradeImport(target.baseUrl);
    console.log('ALL test_stage2_adverse_durability_upgrade CHECKS PASSED!');
  } finally {
    await target.stop();
    target.cleanupDataDir();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
