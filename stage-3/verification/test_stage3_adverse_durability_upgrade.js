'use strict';

const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const {
  acquireStage3Target,
  startStage1Target,
  startStage2Target,
  httpRequest,
  assertError,
  nextKey,
  resetFleet,
} = require('./lib/client');

const TOK = {
  feed: 'tok-feed-adv3',
  scanner: 'tok-scanner-adv3',
  ops: 'tok-ops-adv3',
  t1: 'tok-t1-adv3',
  t2: 'tok-t2-adv3',
};

const BASE_RESET = {
  teams: [
    { team_id: 't1', token: TOK.t1 },
    { team_id: 't2', token: TOK.t2 },
  ],
  deployments: [
    { deployment_id: 'd1', team_id: 't1', criticality: 3, windows: [0, 1, 2, 3, 4, 5, 6] },
    { deployment_id: 'd2', team_id: 't1', criticality: 5, windows: [0, 1, 2, 3, 4, 5, 6] },
    { deployment_id: 'd3', team_id: 't2', criticality: 4, windows: [0, 2, 4] },
  ],
  feed_token: TOK.feed,
  scanner_token: TOK.scanner,
  ops_token: TOK.ops,
};

async function testTokenRotationAndIdempotency(baseUrl) {
  console.log('1. Token rotation, idempotency replay across rotation/4xx/stale_time...');
  await resetFleet(baseUrl, BASE_RESET);

  // Missing / invalid Idempotency-Key -> 422
  assertError(
    await httpRequest(baseUrl, 'POST', '/releases', {
      token: TOK.feed,
      body: { package: 'libz', version: '1.0.0', day: 5 },
    }),
    422,
    'validation_failed',
    'missing Idempotency-Key'
  );
  assertError(
    await httpRequest(baseUrl, 'POST', '/releases', {
      token: TOK.feed,
      idemKey: 'x'.repeat(201),
      body: { package: 'libz', version: '1.0.0', day: 5 },
    }),
    422,
    'validation_failed',
    'Idempotency-Key > 200 chars'
  );

  // Valid release with requires at day 5
  const keyRel = nextKey('rel-rot');
  const relBody = {
    ecosystem: 'wren',
    package: 'app',
    version: '1.0.0',
    day: 5,
    requires: [{ package: 'libz', range: { introduced: '1.0.0', fixed: '2.0.0' } }],
  };
  let r1 = await httpRequest(baseUrl, 'POST', '/releases', {
    token: TOK.feed,
    idemKey: keyRel,
    body: relBody,
  });
  assert.strictEqual(r1.status, 201, r1.text);

  // 409 already_released recorded under keyDup
  const keyDup = nextKey('rel-dup');
  let rDup = await httpRequest(baseUrl, 'POST', '/releases', {
    token: TOK.feed,
    idemKey: keyDup,
    body: relBody,
  });
  assertError(rDup, 409, 'already_released', 'first dup call');

  // Rotate feed token
  const newFeed = 'tok-feed-rotated-adv3';
  let rotRes = await httpRequest(baseUrl, 'POST', '/tokens', {
    token: TOK.ops,
    idemKey: nextKey('rot-feed'),
    body: { role: 'feed', token: newFeed, day: 10 },
  });
  assert.strictEqual(rotRes.status, 200, rotRes.text);
  assert.deepStrictEqual(rotRes.json, { token: { role: 'feed', day: 10 } });

  // Old feed token is 401
  assertError(
    await httpRequest(baseUrl, 'POST', '/releases', {
      token: TOK.feed,
      idemKey: nextKey('old-tok'),
      body: { package: 'x', version: '1.0.0', day: 10 },
    }),
    401,
    'unauthenticated',
    'old rotated token rejected'
  );

  // Replay with new feed token at day 5 (< highest day 10!) -> still returns 201 and 409 verbatim!
  let replay1 = await httpRequest(baseUrl, 'POST', '/releases', {
    token: newFeed,
    idemKey: keyRel,
    body: relBody,
  });
  assert.strictEqual(replay1.status, 201);
  assert.deepStrictEqual(replay1.json, r1.json);

  let replayDup = await httpRequest(baseUrl, 'POST', '/releases', {
    token: newFeed,
    idemKey: keyDup,
    body: relBody,
  });
  assert.strictEqual(replayDup.status, 409);
  assert.deepStrictEqual(replayDup.json, rDup.json);

  // Reuse key with different body or path -> 409 idempotency_key_reuse
  assertError(
    await httpRequest(baseUrl, 'POST', '/releases', {
      token: newFeed,
      idemKey: keyRel,
      body: { ...relBody, version: '1.0.1' },
    }),
    409,
    'idempotency_key_reuse',
    'same key different body'
  );
  assertError(
    await httpRequest(baseUrl, 'POST', '/advisories', {
      token: newFeed,
      idemKey: keyRel,
      body: {
        advisory_id: 'A1',
        package: 'libz',
        ranges: [{ introduced: null, fixed: '2.0.0' }],
        severity: 50,
        likelihood: 100,
        day: 10,
      },
    }),
    409,
    'idempotency_key_reuse',
    'same key different path'
  );
}

async function testConcurrencyStorm(baseUrl) {
  console.log('2. Running 50-concurrent Stage 3 request storm...');
  await resetFleet(baseUrl, BASE_RESET);

  // Seed initial package and exposure at day 1
  assert.strictEqual(
    (await httpRequest(baseUrl, 'POST', '/releases', {
      token: TOK.feed,
      idemKey: nextKey('seed-r1'),
      body: { ecosystem: 'wren', package: 'core', version: '1.0.0', day: 1 },
    })).status,
    201
  );
  assert.strictEqual(
    (await httpRequest(baseUrl, 'POST', '/releases', {
      token: TOK.feed,
      idemKey: nextKey('seed-r2'),
      body: {
        ecosystem: 'wren',
        package: 'edge',
        version: '1.0.0',
        day: 1,
        requires: [{ package: 'core', range: { introduced: '1.0.0', fixed: '2.0.0' } }],
      },
    })).status,
    201
  );
  assert.strictEqual(
    (await httpRequest(baseUrl, 'POST', '/advisories', {
      token: TOK.feed,
      idemKey: nextKey('seed-a'),
      body: {
        advisory_id: 'A-storm',
        ecosystem: 'wren',
        package: 'core',
        ranges: [{ introduced: null, fixed: '2.0.0' }],
        severity: 70,
        likelihood: 300,
        day: 1,
      },
    })).status,
    201
  );
  assert.strictEqual(
    (await httpRequest(baseUrl, 'POST', '/deployments/d1/scans', {
      token: TOK.scanner,
      idemKey: nextKey('seed-s'),
      body: {
        day: 1,
        packages: [
          { ecosystem: 'wren', package: 'core', version: '1.0.0' },
          { ecosystem: 'wren', package: 'edge', version: '1.0.0' },
        ],
      },
    })).status,
    200
  );

  // 50 concurrent requests: 20 releases with requires, 10 scans, 10 as_of=1 exposures, 5 as_of=1 summaries, 5 as_of=1 deployments
  const reqs = [];
  for (let i = 0; i < 20; i++) {
    reqs.push(
      httpRequest(baseUrl, 'POST', '/releases', {
        token: TOK.feed,
        idemKey: `storm-rel-${i}`,
        body: {
          ecosystem: 'wren',
          package: `mod-${i}`,
          version: '1.0.0',
          day: 2,
          requires: [{ package: 'core', range: { introduced: '1.0.0', fixed: null } }],
        },
      })
    );
  }
  for (let i = 0; i < 10; i++) {
    reqs.push(
      httpRequest(baseUrl, 'POST', '/deployments/d2/scans', {
        token: TOK.scanner,
        idemKey: `storm-scan-${i}`,
        body: { day: 2, packages: [{ ecosystem: 'wren', package: 'core', version: '1.0.0' }] },
      })
    );
  }
  for (let i = 0; i < 10; i++) {
    reqs.push(httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.ops, query: { as_of: 1, deployment_id: 'd1' } }));
  }
  for (let i = 0; i < 5; i++) {
    reqs.push(httpRequest(baseUrl, 'GET', '/summary', { token: TOK.ops, query: { as_of: 1 } }));
  }
  for (let i = 0; i < 5; i++) {
    reqs.push(httpRequest(baseUrl, 'GET', '/deployments/d1', { token: TOK.t1, query: { as_of: 1 } }));
  }

  const results = await Promise.all(reqs);
  for (let i = 0; i < 20; i++) assert.strictEqual(results[i].status, 201, results[i].text);
  for (let i = 20; i < 30; i++) assert.strictEqual(results[i].status, 200, results[i].text);
  for (let i = 30; i < 40; i++) {
    assert.strictEqual(results[i].status, 200, results[i].text);
    assert.strictEqual(results[i].json.exposures.length, 1);
    assert.deepStrictEqual(results[i].json.exposures[0].via, ['edge']);
  }
  for (let i = 40; i < 45; i++) {
    assert.strictEqual(results[i].status, 200, results[i].text);
    assert.strictEqual(results[i].json.open_exposures, 1);
  }
  for (let i = 45; i < 50; i++) {
    assert.strictEqual(results[i].status, 200, results[i].text);
    assert.strictEqual(results[i].json.deployment.last_scan_day, 1);
  }
}

async function testCrashRestartDurability() {
  console.log('3. Testing ungraceful SIGKILL crash & restart durability (requires, via, as_of, idempotency)...');
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'exp-s3-crash-'));
  let svc = await acquireStage3Target({ requireLocalRestart: true, dataDir });
  try {
    await resetFleet(svc.baseUrl, BASE_RESET);
    const keyRel = 'crash-rel-1';
    const relBody = {
      ecosystem: 'heron',
      package: 'api',
      version: '2.0',
      day: 2,
      requires: [{ package: 'libz', range: { introduced: '1.0', fixed: '2.0' } }],
    };
    assert.strictEqual(
      (await httpRequest(svc.baseUrl, 'POST', '/releases', {
        token: TOK.feed,
        idemKey: nextKey('cr-l1'),
        body: { ecosystem: 'heron', package: 'libz', version: '1.0', day: 2 },
      })).status,
      201
    );
    assert.strictEqual(
      (await httpRequest(svc.baseUrl, 'POST', '/releases', {
        token: TOK.feed,
        idemKey: nextKey('cr-l2'),
        body: { ecosystem: 'heron', package: 'libz', version: '2.0', day: 2 },
      })).status,
      201
    );
    const relRes = await httpRequest(svc.baseUrl, 'POST', '/releases', {
      token: TOK.feed,
      idemKey: keyRel,
      body: relBody,
    });
    assert.strictEqual(relRes.status, 201);

    assert.strictEqual(
      (await httpRequest(svc.baseUrl, 'POST', '/advisories', {
        token: TOK.feed,
        idemKey: nextKey('cr-adv'),
        body: {
          advisory_id: 'A-crash',
          ecosystem: 'heron',
          package: 'libz',
          ranges: [{ introduced: '1.0', fixed: '2.0' }],
          severity: 80,
          likelihood: 400,
          day: 2,
        },
      })).status,
      201
    );

    // Day 2 scan: libz 1.0 alone (via: ["libz"])
    assert.strictEqual(
      (await httpRequest(svc.baseUrl, 'POST', '/deployments/d1/scans', {
        token: TOK.scanner,
        idemKey: nextKey('cr-s1'),
        body: { day: 2, packages: [{ ecosystem: 'heron', package: 'libz', version: '1.0' }] },
      })).status,
      200
    );

    // Day 5 scan: api 2.0 + libz 1.0 (via: ["api"]) + change criticality=5
    assert.strictEqual(
      (await httpRequest(svc.baseUrl, 'POST', '/deployments/d1/scans', {
        token: TOK.scanner,
        idemKey: nextKey('cr-s2'),
        body: {
          day: 5,
          packages: [
            { ecosystem: 'heron', package: 'api', version: '2.0' },
            { ecosystem: 'heron', package: 'libz', version: '1.0' },
          ],
        },
      })).status,
      200
    );
    assert.strictEqual(
      (await httpRequest(svc.baseUrl, 'POST', '/deployments/d1/changes', {
        token: TOK.ops,
        idemKey: nextKey('cr-chg'),
        body: { day: 5, criticality: 5 },
      })).status,
      200
    );

    // Yank libz 2.0 & freeze d2 on day 6
    assert.strictEqual(
      (await httpRequest(svc.baseUrl, 'POST', '/yanks', {
        token: TOK.feed,
        idemKey: nextKey('cr-yank'),
        body: { ecosystem: 'heron', package: 'libz', version: '2.0', day: 6 },
      })).status,
      200
    );
    assert.strictEqual(
      (await httpRequest(svc.baseUrl, 'POST', '/freezes', {
        token: TOK.t1,
        idemKey: nextKey('cr-frz'),
        body: { deployment_id: 'd2', from: 6, until: 8, day: 6 },
      })).status,
      201
    );

    const snapDay2 = (await httpRequest(svc.baseUrl, 'GET', '/exposures', { token: TOK.ops, query: { as_of: 2 } })).json;
    const snapDay5 = (await httpRequest(svc.baseUrl, 'GET', '/exposures', { token: TOK.ops, query: { as_of: 5 } })).json;
    const sumDay2 = (await httpRequest(svc.baseUrl, 'GET', '/summary', { token: TOK.ops, query: { as_of: 2 } })).json;
    const sumDay5 = (await httpRequest(svc.baseUrl, 'GET', '/summary', { token: TOK.ops, query: { as_of: 5 } })).json;

    // SIGKILL
    await svc.crashKill();
    svc = await acquireStage3Target({ requireLocalRestart: true, dataDir });

    assert.deepStrictEqual(
      (await httpRequest(svc.baseUrl, 'GET', '/exposures', { token: TOK.ops, query: { as_of: 2 } })).json,
      snapDay2,
      'as_of=2 exposures preserved across SIGKILL'
    );
    assert.deepStrictEqual(
      (await httpRequest(svc.baseUrl, 'GET', '/exposures', { token: TOK.ops, query: { as_of: 5 } })).json,
      snapDay5,
      'as_of=5 exposures preserved across SIGKILL'
    );
    assert.deepStrictEqual(
      (await httpRequest(svc.baseUrl, 'GET', '/summary', { token: TOK.ops, query: { as_of: 2 } })).json,
      sumDay2
    );
    assert.deepStrictEqual(
      (await httpRequest(svc.baseUrl, 'GET', '/summary', { token: TOK.ops, query: { as_of: 5 } })).json,
      sumDay5
    );

    // Idempotency replay after crash (day 2 < highest day 6)
    const replay = await httpRequest(svc.baseUrl, 'POST', '/releases', {
      token: TOK.feed,
      idemKey: keyRel,
      body: relBody,
    });
    assert.strictEqual(replay.status, 201);
    assert.deepStrictEqual(replay.json, relRes.json);

    // Stale time still enforced
    assertError(
      await httpRequest(svc.baseUrl, 'POST', '/releases', {
        token: TOK.feed,
        idemKey: nextKey('cr-stale'),
        body: { package: 'other', version: '1.0.0', day: 5 },
      }),
      409,
      'stale_time',
      'highest day preserved after SIGKILL'
    );

    // Yanked release still blocked in plan on day 6
    const plan = await httpRequest(svc.baseUrl, 'POST', '/plans', {
      token: TOK.ops,
      idemKey: nextKey('cr-plan'),
      body: { day: 6, slots: 5 },
    });
    assert.strictEqual(plan.status, 201);
    assert.deepStrictEqual(plan.json.plan.upgrades, [], 'yanked libz 2.0 still blocked after SIGKILL');
  } finally {
    await svc.stop();
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
}

async function testUpgradesFromStage1Stage2AndStage3(baseUrl) {
  console.log('4. Testing Stage 1 -> Stage 3, Stage 2 -> Stage 3, Stage 3 -> Stage 3 imports & invalid import...');

  // 4a. Stage 1 -> Stage 3
  const s1 = await startStage1Target();
  let s1Export;
  let s1RelResp;
  const s1RelKey = 's1-rel-upgrade';
  const s1RelBody = { package: 'libz', version: '1.0.0', day: 2 };
  try {
    await resetFleet(s1.baseUrl, BASE_RESET);
    s1RelResp = await httpRequest(s1.baseUrl, 'POST', '/releases', {
      token: TOK.feed,
      idemKey: s1RelKey,
      body: s1RelBody,
    });
    assert.strictEqual(s1RelResp.status, 201, s1RelResp.text);
    assert.strictEqual(
      (await httpRequest(s1.baseUrl, 'POST', '/advisories', {
        token: TOK.feed,
        idemKey: nextKey('s1-adv'),
        body: {
          advisory_id: 'A-s1',
          package: 'libz',
          ranges: [{ introduced: '1.0.0', fixed: '2.0.0' }],
          severity: 80,
          likelihood: 200,
          day: 3,
        },
      })).status,
      201
    );
    assert.strictEqual(
      (await httpRequest(s1.baseUrl, 'POST', '/deployments/d1/scans', {
        token: TOK.scanner,
        idemKey: nextKey('s1-scan'),
        body: { day: 10, packages: [{ package: 'libz', version: '1.0.0' }] },
      })).status,
      200
    );
    const expRes = await httpRequest(s1.baseUrl, 'GET', '/_test/export');
    assert.strictEqual(expRes.status, 200, expRes.text);
    s1Export = expRes.json;
  } finally {
    await s1.stop();
    s1.cleanupDataDir();
  }

  let imp = await httpRequest(baseUrl, 'POST', '/_test/import', { body: s1Export });
  assert.strictEqual(imp.status, 204, imp.text);

  // Pre-export idempotency response repeated verbatim (Stage 1 shape without ecosystem/requires)
  const s1Replay = await httpRequest(baseUrl, 'POST', '/releases', {
    token: TOK.feed,
    idemKey: s1RelKey,
    body: s1RelBody,
  });
  assert.strictEqual(s1Replay.status, 201);
  assert.deepStrictEqual(s1Replay.json, s1RelResp.json, 'Stage 1 idempotency response repeated verbatim');

  // Exposures have plain ecosystem & via: ["libz"]
  let exps = await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.ops });
  assert.strictEqual(exps.status, 200);
  assert.strictEqual(exps.json.exposures.length, 1);
  assert.strictEqual(exps.json.exposures[0].ecosystem, 'plain');
  assert.deepStrictEqual(exps.json.exposures[0].via, ['libz']);

  // as_of=10 works, as_of=9 rejected (422)
  assert.strictEqual((await httpRequest(baseUrl, 'GET', '/summary', { token: TOK.ops, query: { as_of: 10 } })).status, 200);
  assertError(
    await httpRequest(baseUrl, 'GET', '/summary', { token: TOK.ops, query: { as_of: 9 } }),
    422,
    'validation_failed',
    'as_of before Stage 1 import highest_day rejected'
  );

  // 4b. Stage 2 -> Stage 3
  const s2 = await startStage2Target();
  let s2Export;
  let s2RelResp;
  const s2RelKey = 's2-rel-upgrade';
  const s2RelBody = { ecosystem: 'wren', package: 'libz', version: '1.0.0', day: 4 };
  try {
    await resetFleet(s2.baseUrl, BASE_RESET);
    s2RelResp = await httpRequest(s2.baseUrl, 'POST', '/releases', {
      token: TOK.feed,
      idemKey: s2RelKey,
      body: s2RelBody,
    });
    assert.strictEqual(s2RelResp.status, 201, s2RelResp.text);
    assert.strictEqual(
      (await httpRequest(s2.baseUrl, 'POST', '/releases', {
        token: TOK.feed,
        idemKey: nextKey('s2-r2'),
        body: { ecosystem: 'wren', package: 'libz', version: '2.0.0', day: 4 },
      })).status,
      201
    );
    assert.strictEqual(
      (await httpRequest(s2.baseUrl, 'POST', '/yanks', {
        token: TOK.feed,
        idemKey: nextKey('s2-y'),
        body: { ecosystem: 'wren', package: 'libz', version: '2.0.0', day: 5 },
      })).status,
      200
    );
    assert.strictEqual(
      (await httpRequest(s2.baseUrl, 'POST', '/advisories', {
        token: TOK.feed,
        idemKey: nextKey('s2-a'),
        body: {
          advisory_id: 'A-s2',
          ecosystem: 'wren',
          package: 'libz',
          ranges: [{ introduced: '1.0.0', fixed: '2.0.0' }],
          severity: 85,
          likelihood: 300,
          day: 6,
        },
      })).status,
      201
    );
    assert.strictEqual(
      (await httpRequest(s2.baseUrl, 'POST', '/deployments/d1/scans', {
        token: TOK.scanner,
        idemKey: nextKey('s2-s'),
        body: { day: 15, packages: [{ ecosystem: 'wren', package: 'libz', version: '1.0.0' }] },
      })).status,
      200
    );
    const expRes = await httpRequest(s2.baseUrl, 'GET', '/_test/export');
    assert.strictEqual(expRes.status, 200, expRes.text);
    s2Export = expRes.json;
  } finally {
    await s2.stop();
    s2.cleanupDataDir();
  }

  imp = await httpRequest(baseUrl, 'POST', '/_test/import', { body: s2Export });
  assert.strictEqual(imp.status, 204, imp.text);

  // Stage 2 idempotency response repeated verbatim (no requires field!)
  const s2Replay = await httpRequest(baseUrl, 'POST', '/releases', {
    token: TOK.feed,
    idemKey: s2RelKey,
    body: s2RelBody,
  });
  assert.strictEqual(s2Replay.status, 201);
  assert.deepStrictEqual(s2Replay.json, s2RelResp.json, 'Stage 2 idempotency response repeated verbatim');

  // as_of=15 valid, as_of=14 invalid
  assert.strictEqual((await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.ops, query: { as_of: 15 } })).status, 200);
  assertError(
    await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.ops, query: { as_of: 14 } }),
    422,
    'validation_failed',
    'as_of < Stage 2 import highest_day rejected'
  );
  assertError(
    await httpRequest(baseUrl, 'GET', '/deployments/d1', { token: TOK.t1, query: { as_of: 14 } }),
    422,
    'validation_failed',
    'deployment as_of < Stage 2 import highest_day rejected'
  );

  // Continue quarter on day 18 with Stage 3 requires
  assert.strictEqual(
    (await httpRequest(baseUrl, 'POST', '/releases', {
      token: TOK.feed,
      idemKey: nextKey('s3-cont-r'),
      body: {
        ecosystem: 'wren',
        package: 'app',
        version: '1.0.0',
        day: 18,
        requires: [{ package: 'libz', range: { introduced: '1.0.0', fixed: '3.0.0' } }],
      },
    })).status,
    201
  );
  assert.strictEqual(
    (await httpRequest(baseUrl, 'POST', '/deployments/d1/scans', {
      token: TOK.scanner,
      idemKey: nextKey('s3-cont-s'),
      body: {
        day: 18,
        packages: [
          { ecosystem: 'wren', package: 'app', version: '1.0.0' },
          { ecosystem: 'wren', package: 'libz', version: '1.0.0' },
        ],
      },
    })).status,
    200
  );
  // as_of=14 still 422, as_of=15 still shows via=["libz"], as_of=18 shows via=["app"]
  assertError(
    await httpRequest(baseUrl, 'GET', '/summary', { token: TOK.ops, query: { as_of: 14 } }),
    422,
    'validation_failed',
    'as_of < import floor still 422 after advancing day'
  );
  const exp15 = await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.ops, query: { as_of: 15 } });
  const exp18 = await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.ops, query: { as_of: 18 } });
  assert.deepStrictEqual(exp15.json.exposures[0].via, ['libz']);
  assert.deepStrictEqual(exp18.json.exposures[0].via, ['app']);

  // Yanked wren libz 2.0.0 from Stage 2 still blocked in Stage 3 plan
  const plan18 = await httpRequest(baseUrl, 'POST', '/plans', {
    token: TOK.ops,
    idemKey: nextKey('s3-cont-p'),
    body: { day: 18, slots: 3 },
  });
  assert.strictEqual(plan18.status, 201);
  assert.deepStrictEqual(plan18.json.plan.upgrades, []);

  // 4c. Stage 3 -> Stage 3 export/import preserves full as_of history (before highest_day too!)
  const s3Export = (await httpRequest(baseUrl, 'GET', '/_test/export')).json;
  const s3Second = await acquireStage3Target({ requireLocalRestart: true });
  try {
    const imp3 = await httpRequest(s3Second.baseUrl, 'POST', '/_test/import', { body: s3Export });
    assert.strictEqual(imp3.status, 204, imp3.text);
    const exp15b = await httpRequest(s3Second.baseUrl, 'GET', '/exposures', { token: TOK.ops, query: { as_of: 15 } });
    const exp18b = await httpRequest(s3Second.baseUrl, 'GET', '/exposures', { token: TOK.ops, query: { as_of: 18 } });
    assert.deepStrictEqual(exp15b.json, exp15.json);
    assert.deepStrictEqual(exp18b.json, exp18.json);

    // Invalid import leaves state intact
    assertError(
      await httpRequest(s3Second.baseUrl, 'POST', '/_test/import', { body: { bogus: true } }),
      422,
      'validation_failed',
      'invalid import rejected'
    );
    assert.deepStrictEqual(
      (await httpRequest(s3Second.baseUrl, 'GET', '/exposures', { token: TOK.ops, query: { as_of: 18 } })).json,
      exp18.json,
      'state untouched after invalid import'
    );
  } finally {
    await s3Second.stop();
    s3Second.cleanupDataDir();
  }
}

async function main() {
  const target = await acquireStage3Target();
  try {
    await testTokenRotationAndIdempotency(target.baseUrl);
    await testConcurrencyStorm(target.baseUrl);
    await testUpgradesFromStage1Stage2AndStage3(target.baseUrl);
  } finally {
    await target.stop();
    target.cleanupDataDir();
  }
  await testCrashRestartDurability();
  console.log('ALL STAGE 3 ADVERSE, DURABILITY & UPGRADE TESTS PASSED');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
