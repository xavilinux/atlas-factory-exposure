'use strict';

const assert = require('assert');
const {
  acquireStage4Target,
  startPriorStageTarget,
  httpRequest,
  assertError,
  nextKey,
  resetFleet,
} = require('./lib/client');

const TOK = {
  feed: 'feed-tok-adv4',
  scanner: 'scan-tok-adv4',
  ops: 'ops-tok-adv4',
  t1: 't1-tok-adv4',
  t2: 't2-tok-adv4',
};

function baseSpec() {
  return {
    teams: [
      { team_id: 't1', token: TOK.t1 },
      { team_id: 't2', token: TOK.t2 },
    ],
    deployments: [
      { deployment_id: 'd1', team_id: 't1', criticality: 4, windows: [0, 1, 2, 3, 4, 5, 6] },
      { deployment_id: 'd2', team_id: 't2', criticality: 2, windows: [0, 2, 4, 6] },
    ],
    feed_token: TOK.feed,
    scanner_token: TOK.scanner,
    ops_token: TOK.ops,
  };
}

async function testTokenRotationAndSameDayOrdering(baseUrl) {
  await resetFleet(baseUrl, baseSpec());
  for (const ver of ['1.0.0', '1.2.0', '2.0.0']) {
    const r = await httpRequest(baseUrl, 'POST', '/releases', {
      token: TOK.feed,
      idemKey: nextKey('rel'),
      body: { ecosystem: 'wren', package: 'core', version: ver, day: 0 },
    });
    assert.strictEqual(r.status, 201, r.text);
  }

  // Same day (day 5) moment sequence:
  // 1) scan d1: 1.0.0
  // 2) publish A1 [1.0.0, 1.2.0) sev 40
  // 3) amend A1 [1.0.0, 2.0.0) sev 90
  // 4) scan d1: 1.2.0 (still exposed after amend!)
  // 5) scan d1: 2.0.0 (closed at end of day 5)
  await httpRequest(baseUrl, 'POST', '/deployments/d1/scans', {
    token: TOK.scanner,
    idemKey: nextKey('sc'),
    body: { day: 5, packages: [{ ecosystem: 'wren', package: 'core', version: '1.0.0' }] },
  });
  await httpRequest(baseUrl, 'POST', '/advisories', {
    token: TOK.feed,
    idemKey: nextKey('adv'),
    body: {
      advisory_id: 'A1',
      ecosystem: 'wren',
      package: 'core',
      ranges: [{ introduced: '1.0.0', fixed: '1.2.0' }],
      severity: 40,
      likelihood: 100,
      day: 5,
    },
  });
  await httpRequest(baseUrl, 'POST', '/advisories/A1/amendments', {
    token: TOK.feed,
    idemKey: nextKey('am'),
    body: { day: 5, ranges: [{ introduced: '1.0.0', fixed: '2.0.0' }], severity: 90 },
  });
  await httpRequest(baseUrl, 'POST', '/deployments/d1/scans', {
    token: TOK.scanner,
    idemKey: nextKey('sc'),
    body: { day: 5, packages: [{ ecosystem: 'wren', package: 'core', version: '1.2.0' }] },
  });
  await httpRequest(baseUrl, 'POST', '/deployments/d1/scans', {
    token: TOK.scanner,
    idemKey: nextKey('sc'),
    body: { day: 5, packages: [{ ecosystem: 'wren', package: 'core', version: '2.0.0' }] },
  });

  // At end of day 5, d1 runs 2.0.0 -> 0 exposures!
  const exp5 = await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.ops, query: { as_of: 5 } });
  assert.strictEqual(exp5.status, 200);
  assert.strictEqual(exp5.json.exposures.length, 0);

  // Day 7: scan 1.0.0 -> exposed, then rotate t1 token and test idempotency across rotation
  await httpRequest(baseUrl, 'POST', '/deployments/d1/scans', {
    token: TOK.scanner,
    idemKey: nextKey('sc'),
    body: { day: 7, packages: [{ ecosystem: 'wren', package: 'core', version: '1.0.0' }] },
  });
  const accKey = nextKey('acc');
  const accBody = { deployment_id: 'd1', advisory_id: 'A1', until: 15, day: 7 };
  const acc1 = await httpRequest(baseUrl, 'POST', '/acceptances', {
    token: TOK.t1,
    idemKey: accKey,
    body: accBody,
  });
  assert.strictEqual(acc1.status, 201, acc1.text);

  const newT1 = 't1-tok-rotated-adv4';
  const rot = await httpRequest(baseUrl, 'POST', '/tokens', {
    token: TOK.ops,
    idemKey: nextKey('tok'),
    body: { team_id: 't1', token: newT1, day: 8 },
  });
  assert.strictEqual(rot.status, 200, rot.text);

  // Old t1 token is 401
  assertError(
    await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.t1 }),
    401,
    'unauthenticated',
    'old rotated token'
  );

  // Replay acceptance with NEW t1 token and same idemKey + body -> exact 201 replay (even though day is 8)!
  const accReplay = await httpRequest(baseUrl, 'POST', '/acceptances', {
    token: newT1,
    idemKey: accKey,
    body: accBody,
  });
  assert.strictEqual(accReplay.status, 201, accReplay.text);
  assert.deepStrictEqual(accReplay.json, acc1.json);

  // Check order on GET /exposures: 401 -> 403 -> 422 query validation (limit/after/ecosystem/as_of/known) -> 404 deployment_id state lookup
  assertError(
    await httpRequest(baseUrl, 'GET', '/exposures', { token: 'bad', query: { as_of: -1, known: -5 } }),
    401,
    'unauthenticated',
    'exposures 401 first'
  );
  assertError(
    await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.feed, query: { as_of: -1 } }),
    403,
    'forbidden',
    'exposures 403 before query'
  );
  assertError(
    await httpRequest(baseUrl, 'GET', '/exposures', {
      token: newT1,
      query: { deployment_id: 'd2', ecosystem: 'bogus', as_of: -1 },
    }),
    422,
    'validation_failed',
    'exposures 422 invalid query param before query deployment_id state lookup'
  );
  assertError(
    await httpRequest(baseUrl, 'GET', '/exposures', {
      token: newT1,
      query: { deployment_id: 'd2' },
    }),
    404,
    'not_found',
    'exposures 404 other team deployment_id'
  );
  assertError(
    await httpRequest(baseUrl, 'GET', '/exposures', {
      token: TOK.ops,
      query: { limit: 0, as_of: -1, known: 99 },
    }),
    422,
    'validation_failed',
    'exposures limit checked before as_of/known'
  );
}

async function testConcurrencyStorm(baseUrl) {
  const teams = [];
  const deployments = [];
  for (let i = 1; i <= 5; i++) {
    teams.push({ team_id: `t${i}`, token: `tok-t${i}` });
  }
  for (let i = 1; i <= 25; i++) {
    deployments.push({
      deployment_id: `d${i}`,
      team_id: `t${((i - 1) % 5) + 1}`,
      criticality: ((i - 1) % 5) + 1,
      windows: [0, 1, 2, 3, 4, 5, 6],
    });
  }
  await resetFleet(baseUrl, {
    teams,
    deployments,
    feed_token: TOK.feed,
    scanner_token: TOK.scanner,
    ops_token: TOK.ops,
  });

  for (const ver of ['1.0.0', '1.1.0', '2.0.0']) {
    const r = await httpRequest(baseUrl, 'POST', '/releases', {
      token: TOK.feed,
      idemKey: nextKey('rel'),
      body: { ecosystem: 'heron', package: 'pkg', version: ver, day: 0 },
    });
    assert.strictEqual(r.status, 201);
  }
  await httpRequest(baseUrl, 'POST', '/advisories', {
    token: TOK.feed,
    idemKey: nextKey('adv'),
    body: {
      advisory_id: 'A1',
      ecosystem: 'heron',
      package: 'pkg',
      ranges: [{ introduced: '1.0.0', fixed: '2.0.0' }],
      severity: 80,
      likelihood: 500,
      day: 1,
    },
  });

  // Initial scans on day 15
  await Promise.all(
    deployments.map((d) =>
      httpRequest(baseUrl, 'POST', `/deployments/${d.deployment_id}/scans`, {
        token: TOK.scanner,
        idemKey: nextKey('sc'),
        body: { day: 15, packages: [{ ecosystem: 'heron', package: 'pkg', version: '1.0.0' }] },
      })
    )
  );

  // 50 concurrent in-flight mixed Stage 4 operations: late scans (day 5..14), acceptances, reads (as_of + known), amendments
  const ops = [];
  for (let i = 1; i <= 25; i++) {
    ops.push(
      httpRequest(baseUrl, 'POST', `/deployments/d${i}/scans`, {
        token: TOK.scanner,
        idemKey: nextKey('lsc'),
        body: { day: 5 + (i % 10), packages: [{ ecosystem: 'heron', package: 'pkg', version: '1.1.0' }] },
      })
    );
  }
  for (let i = 1; i <= 10; i++) {
    ops.push(
      httpRequest(baseUrl, 'POST', '/acceptances', {
        token: TOK.ops,
        idemKey: nextKey('acc'),
        body: { deployment_id: `d${i}`, advisory_id: 'A1', until: 20, day: 15 },
      })
    );
  }
  for (let i = 0; i < 15; i++) {
    ops.push(
      httpRequest(baseUrl, 'GET', i % 2 === 0 ? '/exposures' : '/summary', {
        token: TOK.ops,
        query: { as_of: 10, known: 15 },
      })
    );
  }
  assert.strictEqual(ops.length, 50);

  const t0 = Date.now();
  const results = await Promise.all(ops);
  const elapsed = Date.now() - t0;
  for (const r of results) {
    assert(r.status === 200 || r.status === 201, `Concurrent storm unexpected status ${r.status}: ${r.text}`);
  }
  assert(elapsed < 10000, `50 concurrent storm took too long: ${elapsed}ms`);

  // After storm: all 25 deployments have last_scan_day = 15, packages = 1.0.0, opened_day <= 14 (from late scans)
  const exp = await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.ops });
  assert.strictEqual(exp.json.exposures.length, 25);
  for (const e of exp.json.exposures) {
    assert(e.opened_day >= 5 && e.opened_day <= 14, `Expected opened_day from late scan, got ${e.opened_day}`);
  }
}

async function testCrashDurability() {
  const srv = await acquireStage4Target({ requireLocalRestart: true });
  const dataDir = srv.dataDir;
  let current = srv;
  try {
    await resetFleet(current.baseUrl, baseSpec());
    for (const ver of ['1.0.0', '2.0.0']) {
      await httpRequest(current.baseUrl, 'POST', '/releases', {
        token: TOK.feed,
        idemKey: nextKey('rel'),
        body: { ecosystem: 'wren', package: 'libz', version: ver, day: 0 },
      });
    }
    await httpRequest(current.baseUrl, 'POST', '/advisories', {
      token: TOK.feed,
      idemKey: nextKey('adv'),
      body: {
        advisory_id: 'A1',
        ecosystem: 'wren',
        package: 'libz',
        ranges: [{ introduced: '1.0.0', fixed: '2.0.0' }],
        severity: 60,
        likelihood: 300,
        day: 2,
      },
    });
    await httpRequest(current.baseUrl, 'POST', '/advisories', {
      token: TOK.feed,
      idemKey: nextKey('adv'),
      body: {
        advisory_id: 'A2',
        ecosystem: 'wren',
        package: 'libz',
        ranges: [{ introduced: '1.0.0', fixed: '2.0.0' }],
        severity: 80,
        likelihood: 300,
        day: 2,
      },
    });
    await httpRequest(current.baseUrl, 'POST', '/deployments/d1/scans', {
      token: TOK.scanner,
      idemKey: nextKey('sc'),
      body: { day: 15, packages: [{ ecosystem: 'wren', package: 'libz', version: '1.0.0' }] },
    });
    const amKey = nextKey('am');
    const amBody = { day: 15, severity: 95 };
    const amRes = await httpRequest(current.baseUrl, 'POST', '/advisories/A1/amendments', {
      token: TOK.feed,
      idemKey: amKey,
      body: amBody,
    });
    assert.strictEqual(amRes.status, 200);

    // Withdraw A2, then test failed amendment (409 withdrawn) and record its idempotency key
    await httpRequest(current.baseUrl, 'POST', '/advisories/A2/withdrawal', {
      token: TOK.feed,
      idemKey: nextKey('wd'),
      body: { day: 15 },
    });
    const errKey = nextKey('am-err');
    const errBody = { day: 16, severity: 10 };
    const errRes = await httpRequest(current.baseUrl, 'POST', '/advisories/A2/amendments', {
      token: TOK.feed,
      idemKey: errKey,
      body: errBody,
    });
    assertError(errRes, 409, 'withdrawn', 'pre-crash withdrawn refusal');

    // Late exploit since 10 on A1
    await httpRequest(current.baseUrl, 'POST', '/advisories/A1/exploited', {
      token: TOK.feed,
      idemKey: nextKey('ex'),
      body: { day: 16, since: 10 },
    });
    // Acceptance on d1/A1
    await httpRequest(current.baseUrl, 'POST', '/acceptances', {
      token: TOK.t1,
      idemKey: nextKey('acc'),
      body: { deployment_id: 'd1', advisory_id: 'A1', until: 30, day: 16 },
    });
    // Late scan on day 8
    await httpRequest(current.baseUrl, 'POST', '/deployments/d1/scans', {
      token: TOK.scanner,
      idemKey: nextKey('sc'),
      body: { day: 8, packages: [{ ecosystem: 'wren', package: 'libz', version: '1.0.0' }] },
    });

    const expBefore = await httpRequest(current.baseUrl, 'GET', '/exposures', { token: TOK.ops });
    const sumAsOf12Known15Before = await httpRequest(current.baseUrl, 'GET', '/summary', {
      token: TOK.ops,
      query: { as_of: 12, known: 15 },
    });

    // SIGKILL ungraceful crash
    await current.crashKill();
    const entry = require('path').resolve(__dirname, '..', 'src', 'server.js');
    const { startNodeService } = require('./lib/client');
    current = await startNodeService(entry, { dataDir });

    const expAfter = await httpRequest(current.baseUrl, 'GET', '/exposures', { token: TOK.ops });
    assert.deepStrictEqual(expAfter.json, expBefore.json, 'exposures survived SIGKILL');

    const sumAsOf12Known15After = await httpRequest(current.baseUrl, 'GET', '/summary', {
      token: TOK.ops,
      query: { as_of: 12, known: 15 },
    });
    assert.deepStrictEqual(sumAsOf12Known15After.json, sumAsOf12Known15Before.json, 'as_of+known survived SIGKILL');

    // Replay both 200 and 409 idempotent responses after SIGKILL
    const amReplay = await httpRequest(current.baseUrl, 'POST', '/advisories/A1/amendments', {
      token: TOK.feed,
      idemKey: amKey,
      body: amBody,
    });
    assert.strictEqual(amReplay.status, 200);
    assert.deepStrictEqual(amReplay.json, amRes.json);

    const errReplay = await httpRequest(current.baseUrl, 'POST', '/advisories/A2/amendments', {
      token: TOK.feed,
      idemKey: errKey,
      body: errBody,
    });
    assertError(errReplay, 409, 'withdrawn', 'post-crash withdrawn replay');
  } finally {
    await current.stop();
    require('fs').rmSync(dataDir, { recursive: true, force: true });
  }
}

async function testUpgradesFromPriorStages(baseUrl) {
  // Invalid import rejection leaves state unchanged
  await resetFleet(baseUrl, baseSpec());
  assertError(
    await httpRequest(baseUrl, 'POST', '/_test/import', {
      body: { bogus: 'not-a-valid-export' },
    }),
    422,
    'validation_failed',
    'invalid import document'
  );
  const stillWorks = await httpRequest(baseUrl, 'GET', '/summary', { token: TOK.ops });
  assert.strictEqual(stillWorks.status, 200);

  // 1) Stage 1 -> Stage 4
  const s1 = await startPriorStageTarget('stage-1');
  try {
    await resetFleet(s1.baseUrl, baseSpec());
    await httpRequest(s1.baseUrl, 'POST', '/releases', {
      token: TOK.feed,
      idemKey: nextKey('s1rel'),
      body: { package: 'libz', version: '1.0.0', day: 0 },
    });
    await httpRequest(s1.baseUrl, 'POST', '/releases', {
      token: TOK.feed,
      idemKey: nextKey('s1rel'),
      body: { package: 'libz', version: '2.0.0', day: 0 },
    });
    await httpRequest(s1.baseUrl, 'POST', '/advisories', {
      token: TOK.feed,
      idemKey: nextKey('s1adv'),
      body: {
        advisory_id: 'A1',
        package: 'libz',
        ranges: [{ introduced: '1.0.0', fixed: '2.0.0' }],
        severity: 80,
        likelihood: 400,
        day: 2,
      },
    });
    const s1ScanKey = nextKey('s1sc');
    const s1ScanBody = { day: 10, packages: [{ package: 'libz', version: '1.0.0' }] };
    const s1ScanRes = await httpRequest(s1.baseUrl, 'POST', '/deployments/d1/scans', {
      token: TOK.scanner,
      idemKey: s1ScanKey,
      body: s1ScanBody,
    });
    assert.strictEqual(s1ScanRes.status, 200);

    const exp1 = await httpRequest(s1.baseUrl, 'GET', '/_test/export');
    assert.strictEqual(exp1.status, 200);

    const imp1 = await httpRequest(baseUrl, 'POST', '/_test/import', { body: exp1.json });
    assert.strictEqual(imp1.status, 204, imp1.text);

    const adv1 = await httpRequest(baseUrl, 'GET', '/advisories/A1', { token: TOK.ops });
    assert.strictEqual(adv1.json.advisory.ecosystem, 'plain');
    assert.strictEqual(adv1.json.advisory.amended_day, null);
    assert.strictEqual(adv1.json.advisory.withdrawn_day, null);

    const exps1 = await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.ops });
    assert.strictEqual(exps1.json.exposures.length, 1);
    assert.deepStrictEqual(exps1.json.exposures[0].via, ['libz']);
    assert.strictEqual(exps1.json.exposures[0].accepted_until, null);

    // Replay Stage 1 idempotent scan in Stage 4
    const replay1 = await httpRequest(baseUrl, 'POST', '/deployments/d1/scans', {
      token: TOK.scanner,
      idemKey: s1ScanKey,
      body: s1ScanBody,
    });
    assert.strictEqual(replay1.status, 200);
    assert.deepStrictEqual(replay1.json, s1ScanRes.json);
  } finally {
    await s1.stop();
    s1.cleanupDataDir();
  }

  // 2) Stage 2 -> Stage 4
  const s2 = await startPriorStageTarget('stage-2');
  try {
    await resetFleet(s2.baseUrl, baseSpec());
    await httpRequest(s2.baseUrl, 'POST', '/releases', {
      token: TOK.feed,
      idemKey: nextKey('s2rel'),
      body: { ecosystem: 'heron', package: 'libz', version: '1.0', day: 0 },
    });
    await httpRequest(s2.baseUrl, 'POST', '/advisories', {
      token: TOK.feed,
      idemKey: nextKey('s2adv'),
      body: {
        advisory_id: 'A2',
        ecosystem: 'heron',
        package: 'libz',
        ranges: [{ introduced: '1.0', fixed: '2.0' }],
        severity: 50,
        likelihood: 200,
        day: 5,
      },
    });
    await httpRequest(s2.baseUrl, 'POST', '/deployments/d1/scans', {
      token: TOK.scanner,
      idemKey: nextKey('s2sc'),
      body: { day: 12, packages: [{ ecosystem: 'heron', package: 'libz', version: '1.0' }] },
    });
    const exp2 = await httpRequest(s2.baseUrl, 'GET', '/_test/export');
    const imp2 = await httpRequest(baseUrl, 'POST', '/_test/import', { body: exp2.json });
    assert.strictEqual(imp2.status, 204, imp2.text);

    // Continue quarter with Stage 4 amendment
    const am = await httpRequest(baseUrl, 'POST', '/advisories/A2/amendments', {
      token: TOK.feed,
      idemKey: nextKey('s4am'),
      body: { day: 14, severity: 92 },
    });
    assert.strictEqual(am.status, 200, am.text);
  } finally {
    await s2.stop();
    s2.cleanupDataDir();
  }

  // 3) Stage 3 -> Stage 4 (critical: scan floor & known floor!)
  const s3 = await startPriorStageTarget('stage-3');
  try {
    await resetFleet(s3.baseUrl, baseSpec());
    await httpRequest(s3.baseUrl, 'POST', '/releases', {
      token: TOK.feed,
      idemKey: nextKey('s3rel'),
      body: { ecosystem: 'wren', package: 'libz', version: '1.0.0', day: 0 },
    });
    await httpRequest(s3.baseUrl, 'POST', '/releases', {
      token: TOK.feed,
      idemKey: nextKey('s3rel'),
      body: {
        ecosystem: 'wren',
        package: 'app',
        version: '1.0.0',
        day: 0,
        requires: [{ package: 'libz', range: { introduced: '1.0.0', fixed: '2.0.0' } }],
      },
    });
    await httpRequest(s3.baseUrl, 'POST', '/advisories', {
      token: TOK.feed,
      idemKey: nextKey('s3adv'),
      body: {
        advisory_id: 'A3',
        ecosystem: 'wren',
        package: 'libz',
        ranges: [{ introduced: '1.0.0', fixed: '2.0.0' }],
        severity: 70,
        likelihood: 300,
        day: 10,
      },
    });
    const s3Key = nextKey('s3sc');
    const s3Body = {
      day: 30,
      packages: [
        { ecosystem: 'wren', package: 'app', version: '1.0.0' },
        { ecosystem: 'wren', package: 'libz', version: '1.0.0' },
      ],
    };
    const s3Scan = await httpRequest(s3.baseUrl, 'POST', '/deployments/d1/scans', {
      token: TOK.scanner,
      idemKey: s3Key,
      body: s3Body,
    });
    assert.strictEqual(s3Scan.status, 200);

    const exp3 = await httpRequest(s3.baseUrl, 'GET', '/_test/export');
    const imp3 = await httpRequest(baseUrl, 'POST', '/_test/import', { body: exp3.json });
    assert.strictEqual(imp3.status, 204, imp3.text);

    // Check exposure preserves via=['app'] and Stage 4 fields
    const exps3 = await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.ops });
    assert.strictEqual(exps3.json.exposures.length, 1);
    assert.deepStrictEqual(exps3.json.exposures[0].via, ['app']);
    assert.strictEqual(exps3.json.exposures[0].accepted_until, null);

    // Stage 4 upgrade constraint: scan dated before highest exported day (30) is 409 stale_time!
    assertError(
      await httpRequest(baseUrl, 'POST', '/deployments/d2/scans', {
        token: TOK.scanner,
        idemKey: nextKey('s4late'),
        body: { day: 29, packages: [] },
      }),
      409,
      'stale_time',
      'scan before v3 imported highest day'
    );

    // Stage 4 upgrade constraint: known < exported highest day (30) is 422 validation_failed!
    assertError(
      await httpRequest(baseUrl, 'GET', '/exposures', {
        token: TOK.ops,
        query: { as_of: 30, known: 29 },
      }),
      422,
      'validation_failed',
      'known before v3 imported highest day'
    );
    assertError(
      await httpRequest(baseUrl, 'GET', '/summary', {
        token: TOK.ops,
        query: { as_of: 30, known: 29 },
      }),
      422,
      'validation_failed',
      'summary known before v3 imported highest day'
    );

    // Advance day to 35; scan at 29 is STILL < 30 -> 409 stale_time, scan at 31 is >= 30 -> 200 OK!
    await httpRequest(baseUrl, 'POST', '/deployments/d2/changes', {
      token: TOK.ops,
      idemKey: nextKey('ch'),
      body: { day: 35, criticality: 3 },
    });
    assertError(
      await httpRequest(baseUrl, 'POST', '/deployments/d2/scans', {
        token: TOK.scanner,
        idemKey: nextKey('s4late2'),
        body: { day: 29, packages: [] },
      }),
      409,
      'stale_time',
      'scan before v3 imported day still stale after advancing'
    );
    const sc31 = await httpRequest(baseUrl, 'POST', '/deployments/d2/scans', {
      token: TOK.scanner,
      idemKey: nextKey('s4late3'),
      body: { day: 31, packages: [] },
    });
    assert.strictEqual(sc31.status, 200, sc31.text);

    // as_of=31, known=31 valid; as_of=30, known=29 still 422
    const okKnown = await httpRequest(baseUrl, 'GET', '/summary', {
      token: TOK.ops,
      query: { as_of: 31, known: 31 },
    });
    assert.strictEqual(okKnown.status, 200, okKnown.text);
  } finally {
    await s3.stop();
    s3.cleanupDataDir();
  }

  // 4) Stage 4 -> Stage 4 roundtrip export/import preserves late scans, known timeline, acceptances, amendments
  const exp4 = await httpRequest(baseUrl, 'GET', '/_test/export');
  assert.strictEqual(exp4.status, 200);
  const imp4 = await httpRequest(baseUrl, 'POST', '/_test/import', { body: exp4.json });
  assert.strictEqual(imp4.status, 204, imp4.text);
  const okAfter = await httpRequest(baseUrl, 'GET', '/summary', {
    token: TOK.ops,
    query: { as_of: 31, known: 31 },
  });
  assert.strictEqual(okAfter.status, 200);
}

async function run() {
  const target = await acquireStage4Target();
  try {
    await testTokenRotationAndSameDayOrdering(target.baseUrl);
    await testConcurrencyStorm(target.baseUrl);
    await testUpgradesFromPriorStages(target.baseUrl);
    console.log('test_stage4_adverse_durability_upgrade (live): PASS');
  } finally {
    await target.stop();
    target.cleanupDataDir();
  }

  if (!process.env.EXPOSURE_URL) {
    await testCrashDurability();
    console.log('test_stage4_adverse_durability_upgrade (crash): PASS');
  }
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
