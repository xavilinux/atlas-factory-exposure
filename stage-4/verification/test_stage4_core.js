'use strict';

const assert = require('assert');
const {
  acquireStage4Target,
  httpRequest,
  assertError,
  nextKey,
  resetFleet,
} = require('./lib/client');

const TOK = {
  feed: 'feed-tok-s4',
  scanner: 'scan-tok-s4',
  ops: 'ops-tok-s4',
  t1: 't1-tok-s4',
  t2: 't2-tok-s4',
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

async function testAmendmentsAndWithdrawals(baseUrl) {
  await resetFleet(baseUrl, baseSpec());

  // Release packages
  for (const [eco, pkg, ver] of [
    ['wren', 'libz', '1.0.0'],
    ['wren', 'libz', '1.2.0'],
    ['wren', 'libz', '1.5.0'],
  ]) {
    const r = await httpRequest(baseUrl, 'POST', '/releases', {
      token: TOK.feed,
      idemKey: nextKey('rel'),
      body: { ecosystem: eco, package: pkg, version: ver, day: 0 },
    });
    assert.strictEqual(r.status, 201, r.text);
  }

  // Scan d1 on day 2 running libz 1.2.0
  const s1 = await httpRequest(baseUrl, 'POST', '/deployments/d1/scans', {
    token: TOK.scanner,
    idemKey: nextKey('sc'),
    body: { day: 2, packages: [{ ecosystem: 'wren', package: 'libz', version: '1.2.0' }] },
  });
  assert.strictEqual(s1.status, 200, s1.text);

  // Publish advisory A1 on day 4 covering [1.0.0, 1.2.0) with severity 50 (+90 -> fix_by 94)
  // Notice 1.2.0 is NOT exposed initially.
  const a1 = await httpRequest(baseUrl, 'POST', '/advisories', {
    token: TOK.feed,
    idemKey: nextKey('adv'),
    body: {
      advisory_id: 'A1',
      ecosystem: 'wren',
      package: 'libz',
      ranges: [{ introduced: '1.0.0', fixed: '1.2.0' }],
      severity: 50,
      likelihood: 200,
      day: 4,
    },
  });
  assert.strictEqual(a1.status, 201, a1.text);
  assert.strictEqual(a1.json.advisory.amended_day, null);
  assert.strictEqual(a1.json.advisory.withdrawn_day, null);

  let exp = await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.ops });
  assert.strictEqual(exp.status, 200);
  assert.strictEqual(exp.json.exposures.length, 0);

  // Check order on amendments: 401 -> 403 -> 404 -> 422 -> idem -> 409 stale_time -> 409 withdrawn
  assertError(
    await httpRequest(baseUrl, 'POST', '/advisories/NOPE/amendments', {
      token: 'bad-token',
      idemKey: nextKey('am'),
      body: { day: 5, severity: 80 },
    }),
    401,
    'unauthenticated',
    'amend bad token'
  );
  assertError(
    await httpRequest(baseUrl, 'POST', '/advisories/NOPE/amendments', {
      token: TOK.ops,
      idemKey: nextKey('am'),
      body: { day: 5, severity: 80 },
    }),
    403,
    'forbidden',
    'amend non-feed'
  );
  assertError(
    await httpRequest(baseUrl, 'POST', '/advisories/NOPE/amendments', {
      token: TOK.feed,
      idemKey: nextKey('am'),
      body: { day: 5, severity: 80 },
    }),
    404,
    'not_found',
    'amend unknown advisory'
  );
  assertError(
    await httpRequest(baseUrl, 'POST', '/advisories/A1/amendments', {
      token: TOK.feed,
      idemKey: nextKey('am'),
      body: { day: 5 },
    }),
    422,
    'validation_failed',
    'amend empty changes'
  );
  assertError(
    await httpRequest(baseUrl, 'POST', '/advisories/A1/amendments', {
      token: TOK.feed,
      idemKey: nextKey('am'),
      body: { day: 5, severity: 80, extra: 1 },
    }),
    422,
    'validation_failed',
    'amend extra field'
  );
  assertError(
    await httpRequest(baseUrl, 'POST', '/advisories/A1/amendments', {
      token: TOK.feed,
      body: { day: 5, severity: 80 },
    }),
    422,
    'validation_failed',
    'amend missing idempotency key'
  );
  assertError(
    await httpRequest(baseUrl, 'POST', '/advisories/A1/amendments', {
      token: TOK.feed,
      idemKey: nextKey('am'),
      body: { day: 3, severity: 80 },
    }),
    409,
    'stale_time',
    'amend stale day'
  );

  // Amend ranges on day 6 to [1.0.0, 1.5.0): now d1 IS exposed! opened_day = 6, severity = 50 -> fix_by = 96
  const amKey1 = nextKey('am');
  const am1 = await httpRequest(baseUrl, 'POST', '/advisories/A1/amendments', {
    token: TOK.feed,
    idemKey: amKey1,
    body: { day: 6, ranges: [{ introduced: '1.0.0', fixed: '1.5.0' }] },
  });
  assert.strictEqual(am1.status, 200, am1.text);
  assert.strictEqual(am1.json.advisory.amended_day, 6);
  assert.strictEqual(am1.json.advisory.withdrawn_day, null);
  assert.strictEqual(am1.json.advisory.severity, 50);

  // Idempotent replay after advancing day? First advance day via amendment severity on day 10
  // Severity changes to 95 (+7 days)! fix_by becomes 6 + 7 = 13!
  const am2 = await httpRequest(baseUrl, 'POST', '/advisories/A1/amendments', {
    token: TOK.feed,
    idemKey: nextKey('am'),
    body: { day: 10, severity: 95 },
  });
  assert.strictEqual(am2.status, 200, am2.text);
  assert.strictEqual(am2.json.advisory.amended_day, 10);
  assert.strictEqual(am2.json.advisory.severity, 95);

  // Replay amKey1 even though day is now 10 -> returns original 200 (with amended_day: 6, severity: 50)
  const am1Replay = await httpRequest(baseUrl, 'POST', '/advisories/A1/amendments', {
    token: TOK.feed,
    idemKey: amKey1,
    body: { day: 6, ranges: [{ introduced: '1.0.0', fixed: '1.5.0' }] },
  });
  assert.strictEqual(am1Replay.status, 200, am1Replay.text);
  assert.deepStrictEqual(am1Replay.json, am1.json);

  // Same key, different body -> 409 idempotency_key_reuse
  assertError(
    await httpRequest(baseUrl, 'POST', '/advisories/A1/amendments', {
      token: TOK.feed,
      idemKey: amKey1,
      body: { day: 10, severity: 95 },
    }),
    409,
    'idempotency_key_reuse',
    'amend key reuse'
  );

  // Verify exposure now (day 10): opened_day=6, fix_by=13, accepted_until=null
  exp = await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.ops });
  assert.strictEqual(exp.status, 200);
  assert.strictEqual(exp.json.exposures.length, 1);
  assert.deepStrictEqual(exp.json.exposures[0], {
    deployment_id: 'd1',
    advisory_id: 'A1',
    ecosystem: 'wren',
    package: 'libz',
    version: '1.2.0',
    via: ['libz'],
    opened_day: 6,
    fix_by: 13,
    exploited: false,
    overdue: false,
    accepted_until: null,
  });

  // Verify as_of=8 (before day 10 severity amendment): severity on day 8 was 50, so fix_by = 6 + 90 = 96!
  const expAsOf8 = await httpRequest(baseUrl, 'GET', '/exposures', {
    token: TOK.ops,
    query: { as_of: 8 },
  });
  assert.strictEqual(expAsOf8.status, 200, expAsOf8.text);
  assert.strictEqual(expAsOf8.json.exposures.length, 1);
  assert.strictEqual(expAsOf8.json.exposures[0].fix_by, 96);

  // Amend ranges on day 12 to exclude 1.2.0 -> closes exposure, then amend back on day 14 -> reopens with opened_day=14
  const am3 = await httpRequest(baseUrl, 'POST', '/advisories/A1/amendments', {
    token: TOK.feed,
    idemKey: nextKey('am'),
    body: { day: 12, ranges: [{ introduced: '1.0.0', fixed: '1.1.0' }] },
  });
  assert.strictEqual(am3.status, 200, am3.text);
  exp = await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.ops });
  assert.strictEqual(exp.json.exposures.length, 0);

  const am4 = await httpRequest(baseUrl, 'POST', '/advisories/A1/amendments', {
    token: TOK.feed,
    idemKey: nextKey('am'),
    body: { day: 14, ranges: [{ introduced: '1.0.0', fixed: '1.5.0' }] },
  });
  assert.strictEqual(am4.status, 200, am4.text);
  exp = await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.ops });
  assert.strictEqual(exp.json.exposures.length, 1);
  assert.strictEqual(exp.json.exposures[0].opened_day, 14);
  assert.strictEqual(exp.json.exposures[0].fix_by, 21);

  // Withdrawal validation: extra field rejected
  assertError(
    await httpRequest(baseUrl, 'POST', '/advisories/A1/withdrawal', {
      token: TOK.feed,
      idemKey: nextKey('wd'),
      body: { day: 15, reason: 'fp' },
    }),
    422,
    'validation_failed',
    'withdrawal extra field'
  );

  // Withdraw A1 on day 15
  const wdKey = nextKey('wd');
  const wd = await httpRequest(baseUrl, 'POST', '/advisories/A1/withdrawal', {
    token: TOK.feed,
    idemKey: wdKey,
    body: { day: 15 },
  });
  assert.strictEqual(wd.status, 200, wd.text);
  assert.strictEqual(wd.json.advisory.withdrawn_day, 15);
  assert.strictEqual(wd.json.advisory.amended_day, 14);

  // GET /advisories/A1 reflects amended_day & withdrawn_day
  const getA1 = await httpRequest(baseUrl, 'GET', '/advisories/A1', { token: TOK.ops });
  assert.strictEqual(getA1.status, 200, getA1.text);
  assert.strictEqual(getA1.json.advisory.amended_day, 14);
  assert.strictEqual(getA1.json.advisory.withdrawn_day, 15);

  // After withdrawal, exposure is closed
  exp = await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.ops });
  assert.strictEqual(exp.json.exposures.length, 0);
  // Historically at as_of=14 it was still open
  const exp14 = await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.ops, query: { as_of: 14 } });
  assert.strictEqual(exp14.json.exposures.length, 1);

  // Amending, withdrawing, or flagging exploited a withdrawn advisory is 409 withdrawn
  assertError(
    await httpRequest(baseUrl, 'POST', '/advisories/A1/amendments', {
      token: TOK.feed,
      idemKey: nextKey('am'),
      body: { day: 16, severity: 10 },
    }),
    409,
    'withdrawn',
    'amend withdrawn'
  );
  assertError(
    await httpRequest(baseUrl, 'POST', '/advisories/A1/withdrawal', {
      token: TOK.feed,
      idemKey: nextKey('wd'),
      body: { day: 16 },
    }),
    409,
    'withdrawn',
    'withdraw withdrawn'
  );
  assertError(
    await httpRequest(baseUrl, 'POST', '/advisories/A1/exploited', {
      token: TOK.feed,
      idemKey: nextKey('ex'),
      body: { day: 16 },
    }),
    409,
    'withdrawn',
    'exploit withdrawn'
  );

  // Acceptance after withdrawal is 409 not_exposed
  assertError(
    await httpRequest(baseUrl, 'POST', '/acceptances', {
      token: TOK.ops,
      idemKey: nextKey('acc'),
      body: { deployment_id: 'd1', advisory_id: 'A1', until: 20, day: 16 },
    }),
    409,
    'not_exposed',
    'accept withdrawn exposure'
  );

  // Idempotent replay of withdrawal still returns 200
  const wdReplay = await httpRequest(baseUrl, 'POST', '/advisories/A1/withdrawal', {
    token: TOK.feed,
    idemKey: wdKey,
    body: { day: 15 },
  });
  assert.strictEqual(wdReplay.status, 200);
  assert.deepStrictEqual(wdReplay.json, wd.json);
}

async function testLateExploits(baseUrl) {
  await resetFleet(baseUrl, baseSpec());
  await httpRequest(baseUrl, 'POST', '/releases', {
    token: TOK.feed,
    idemKey: nextKey('rel'),
    body: { package: 'libz', version: '1.0.0', day: 0 },
  });
  await httpRequest(baseUrl, 'POST', '/deployments/d1/scans', {
    token: TOK.scanner,
    idemKey: nextKey('sc'),
    body: { day: 5, packages: [{ package: 'libz', version: '1.0.0' }] },
  });
  await httpRequest(baseUrl, 'POST', '/advisories', {
    token: TOK.feed,
    idemKey: nextKey('adv'),
    body: {
      advisory_id: 'A1',
      package: 'libz',
      ranges: [{ introduced: '1.0.0', fixed: '2.0.0' }],
      severity: 70, // +30 -> fix_by 40
      likelihood: 500,
      day: 10,
    },
  });

  // Validation: since < 0, since > day, non-int, extra field -> 422
  for (const badBody of [
    { day: 30, since: -1 },
    { day: 30, since: 31 },
    { day: 30, since: '24' },
    { day: 30, since: 24, extra: 1 },
  ]) {
    assertError(
      await httpRequest(baseUrl, 'POST', '/advisories/A1/exploited', {
        token: TOK.feed,
        idemKey: nextKey('ex'),
        body: badBody,
      }),
      422,
      'validation_failed',
      `exploited bad body ${JSON.stringify(badBody)}`
    );
  }

  // since < published_day (10) -> 409 before_publication
  assertError(
    await httpRequest(baseUrl, 'POST', '/advisories/A1/exploited', {
      token: TOK.feed,
      idemKey: nextKey('ex'),
      body: { day: 30, since: 9 },
    }),
    409,
    'before_publication',
    'exploited before publication'
  );

  // Valid flag on day 30 with since=24
  const ex = await httpRequest(baseUrl, 'POST', '/advisories/A1/exploited', {
    token: TOK.feed,
    idemKey: nextKey('ex'),
    body: { day: 30, since: 24 },
  });
  assert.strictEqual(ex.status, 200, ex.text);
  assert.strictEqual(ex.json.advisory.exploited_day, 24);

  // as_of=23: exploited=false, weight = 4 * 70 * 1 * 1 = 280
  const sum23 = await httpRequest(baseUrl, 'GET', '/summary', { token: TOK.ops, query: { as_of: 23 } });
  assert.strictEqual(sum23.status, 200);
  assert.strictEqual(sum23.json.exploited_open, 0);
  assert.strictEqual(sum23.json.risk, 280);

  // as_of=24: exploited=true, weight = 4 * 70 * 10 * 1 = 2800
  const sum24 = await httpRequest(baseUrl, 'GET', '/summary', { token: TOK.ops, query: { as_of: 24 } });
  assert.strictEqual(sum24.status, 200);
  assert.strictEqual(sum24.json.exploited_open, 1);
  assert.strictEqual(sum24.json.risk, 2800);

  // as_of=25, known=26: exploited was flagged on day 30 (> 26), so NOT known on day 26!
  const sum25k26 = await httpRequest(baseUrl, 'GET', '/summary', {
    token: TOK.ops,
    query: { as_of: 25, known: 26 },
  });
  assert.strictEqual(sum25k26.status, 200, sum25k26.text);
  assert.strictEqual(sum25k26.json.exploited_open, 0);
  assert.strictEqual(sum25k26.json.risk, 280);
}

async function testAcceptancesAndRule4(baseUrl) {
  await resetFleet(baseUrl, baseSpec());
  for (const ver of ['1.0.0', '2.0.0']) {
    await httpRequest(baseUrl, 'POST', '/releases', {
      token: TOK.feed,
      idemKey: nextKey('rel'),
      body: { package: 'libz', version: ver, day: 0 },
    });
  }
  await httpRequest(baseUrl, 'POST', '/advisories', {
    token: TOK.feed,
    idemKey: nextKey('adv'),
    body: {
      advisory_id: 'A1',
      package: 'libz',
      ranges: [{ introduced: '1.0.0', fixed: '2.0.0' }],
      severity: 95, // +7 -> fix_by 7
      likelihood: 500,
      day: 0,
    },
  });
  await httpRequest(baseUrl, 'POST', '/deployments/d1/scans', {
    token: TOK.scanner,
    idemKey: nextKey('sc'),
    body: { day: 0, packages: [{ package: 'libz', version: '1.0.0' }] },
  });
  await httpRequest(baseUrl, 'POST', '/deployments/d2/scans', {
    token: TOK.scanner,
    idemKey: nextKey('sc'),
    body: { day: 0, packages: [{ package: 'libz', version: '1.0.0' }] },
  });

  // Check order on POST /acceptances:
  // 401 -> 403 -> 422 -> idem -> 409 stale_time -> 404 not_found -> 409 not_exposed
  assertError(
    await httpRequest(baseUrl, 'POST', '/acceptances', {
      token: 'bad',
      idemKey: nextKey('ac'),
      body: { deployment_id: 'd1', advisory_id: 'A1', until: 15, day: 10 },
    }),
    401,
    'unauthenticated',
    'acc bad token'
  );
  assertError(
    await httpRequest(baseUrl, 'POST', '/acceptances', {
      token: TOK.feed,
      idemKey: nextKey('ac'),
      body: { deployment_id: 'd1', advisory_id: 'A1', until: 15, day: 10 },
    }),
    403,
    'forbidden',
    'acc feed forbidden'
  );
  assertError(
    await httpRequest(baseUrl, 'POST', '/acceptances', {
      token: TOK.t1,
      idemKey: nextKey('ac'),
      body: { deployment_id: 'd2', advisory_id: 'A1', until: 5, day: 10 }, // until < day -> 422 BEFORE 404!
    }),
    422,
    'validation_failed',
    'acc body checked before deployment ownership'
  );
  assertError(
    await httpRequest(baseUrl, 'POST', '/acceptances', {
      token: TOK.t1,
      idemKey: nextKey('ac'),
      body: { deployment_id: 'd2', advisory_id: 'A1', until: 15, day: 10 }, // other team's deployment -> 404
    }),
    404,
    'not_found',
    'acc other team deployment'
  );

  // Flag A1 exploited on day 10 so both d1 and d2 are overdue (fix_by=7) AND exploited
  await httpRequest(baseUrl, 'POST', '/advisories/A1/exploited', {
    token: TOK.feed,
    idemKey: nextKey('ex'),
    body: { day: 10 },
  });

  // t1 accepts d1/A1 on day 10 until day 12
  const ac1 = await httpRequest(baseUrl, 'POST', '/acceptances', {
    token: TOK.t1,
    idemKey: nextKey('ac'),
    body: { deployment_id: 'd1', advisory_id: 'A1', until: 12, day: 10 },
  });
  assert.strictEqual(ac1.status, 201, ac1.text);
  assert.deepStrictEqual(ac1.json, {
    acceptance: { deployment_id: 'd1', advisory_id: 'A1', from: 10, until: 12 },
  });

  // Extending acceptance on day 11 until day 15 -> accepted_until becomes 15
  const ac2 = await httpRequest(baseUrl, 'POST', '/acceptances', {
    token: TOK.ops,
    idemKey: nextKey('ac'),
    body: { deployment_id: 'd1', advisory_id: 'A1', until: 15, day: 11 },
  });
  assert.strictEqual(ac2.status, 201, ac2.text);

  // Check exposure on day 11: d1 is accepted (overdue=false, exploited=true, accepted_until=15),
  // d2 is NOT accepted (overdue=true, exploited=true, accepted_until=null)
  const exp11 = await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.ops });
  assert.strictEqual(exp11.status, 200);
  const byDep = Object.fromEntries(exp11.json.exposures.map((e) => [e.deployment_id, e]));
  assert.strictEqual(byDep.d1.overdue, false);
  assert.strictEqual(byDep.d1.exploited, true);
  assert.strictEqual(byDep.d1.accepted_until, 15);
  assert.strictEqual(byDep.d2.overdue, true);
  assert.strictEqual(byDep.d2.exploited, true);
  assert.strictEqual(byDep.d2.accepted_until, null);

  // Check summary on day 11: d1 weight = 0, d2 weight = 2 * 95 * 10 * 5 = 9500
  const sum11 = await httpRequest(baseUrl, 'GET', '/summary', { token: TOK.ops });
  assert.strictEqual(sum11.json.open_exposures, 2);
  assert.strictEqual(sum11.json.overdue, 1);
  assert.strictEqual(sum11.json.exploited_open, 2);
  assert.strictEqual(sum11.json.risk, 9500);

  // Check as_of=9 (before acceptance from=10): d1 WAS overdue and weighed 4 * 95 * 1 * 5 = 1900, d2 = 2 * 95 * 1 * 5 = 950 -> 2850
  const sum9 = await httpRequest(baseUrl, 'GET', '/summary', { token: TOK.ops, query: { as_of: 9 } });
  assert.strictEqual(sum9.json.overdue, 2);
  assert.strictEqual(sum9.json.risk, 2850);

  // Rule 4 check: on day 12 (even day: both d1 and d2 have window), request plan with slots=1.
  // d2 is unaccepted -> must be upgraded. d1 is accepted -> Rule 4 doesn't require upgrading d1.
  // Actually let's test slots=5 on day 12 when d2 is NOT upgraded? No, d2 IS unaccepted so slots=5 must upgrade d2.
  // Wait: if we freeze d2 on day 12, then ONLY d1 has an open (accepted) exposure -> slots=5 MAY return 0 upgrades (or may upgrade d1, Rule 4 allows fewer than slots because no unaccepted exposure can be closed).
  await httpRequest(baseUrl, 'POST', '/freezes', {
    token: TOK.ops,
    idemKey: nextKey('fr'),
    body: { deployment_id: 'd2', from: 12, until: 12, day: 11 },
  });
  const p12 = await httpRequest(baseUrl, 'POST', '/plans', {
    token: TOK.ops,
    idemKey: nextKey('pl'),
    body: { day: 12, slots: 5 },
  });
  assert.strictEqual(p12.status, 201, p12.text);
  assert(p12.json.plan.upgrades.every((u) => u.deployment_id !== 'd2'), 'd2 is frozen on day 12');

  // Now advance to day 16 (acceptance until=15 expired!).
  // d1 now has overdue=true and weight = 4 * 95 * 10 * 5 = 19000!
  await httpRequest(baseUrl, 'POST', '/deployments/d2/scans', {
    token: TOK.scanner,
    idemKey: nextKey('sc'),
    body: { day: 16, packages: [{ package: 'libz', version: '2.0.0' }] },
  });
  const exp16 = await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.ops });
  assert.strictEqual(exp16.json.exposures.length, 1);
  assert.strictEqual(exp16.json.exposures[0].deployment_id, 'd1');
  assert.strictEqual(exp16.json.exposures[0].accepted_until, null);
  assert.strictEqual(exp16.json.exposures[0].overdue, true);

  // On day 16, d1 is unaccepted again -> slots=1 MUST upgrade d1!
  const p16 = await httpRequest(baseUrl, 'POST', '/plans', {
    token: TOK.ops,
    idemKey: nextKey('pl'),
    body: { day: 16, slots: 1 },
  });
  assert.strictEqual(p16.status, 201, p16.text);
  assert.strictEqual(p16.json.plan.upgrades.length, 1);
  assert.strictEqual(p16.json.plan.upgrades[0].deployment_id, 'd1');
  assert.strictEqual(p16.json.plan.upgrades[0].version, '2.0.0');

  // Failed upgrade: team fails to carry out day 16 upgrade (no scan on day 16, or scan still showing 1.0.0 on day 17).
  // Plan on day 17 must STILL see d1 running 1.0.0 and plan its upgrade again!
  const p17 = await httpRequest(baseUrl, 'POST', '/plans', {
    token: TOK.ops,
    idemKey: nextKey('pl'),
    body: { day: 17, slots: 1 },
  });
  assert.strictEqual(p17.status, 201, p17.text);
  assert.strictEqual(p17.json.plan.upgrades.length, 1);
  assert.strictEqual(p17.json.plan.upgrades[0].deployment_id, 'd1');
  assert.strictEqual(p17.json.plan.upgrades[0].version, '2.0.0');
}

async function testLateScansAndKnownCutoff(baseUrl) {
  await resetFleet(baseUrl, baseSpec());
  for (const ver of ['1.0.0', '2.0.0']) {
    await httpRequest(baseUrl, 'POST', '/releases', {
      token: TOK.feed,
      idemKey: nextKey('rel'),
      body: { package: 'libz', version: ver, day: 0 },
    });
  }
  await httpRequest(baseUrl, 'POST', '/advisories', {
    token: TOK.feed,
    idemKey: nextKey('adv'),
    body: {
      advisory_id: 'A1',
      package: 'libz',
      ranges: [{ introduced: '1.0.0', fixed: '2.0.0' }],
      severity: 75, // +30
      likelihood: 400,
      day: 2,
    },
  });

  // Scan d1 on day 5: safe 2.0.0
  await httpRequest(baseUrl, 'POST', '/deployments/d1/scans', {
    token: TOK.scanner,
    idemKey: nextKey('sc'),
    body: { day: 5, packages: [{ package: 'libz', version: '2.0.0' }] },
  });
  // Scan d1 on day 15: vulnerable 1.0.0 (highest_day becomes 15) -> currently opened_day = 15
  await httpRequest(baseUrl, 'POST', '/deployments/d1/scans', {
    token: TOK.scanner,
    idemKey: nextKey('sc'),
    body: { day: 15, packages: [{ package: 'libz', version: '1.0.0' }] },
  });

  // Advance day to 20 via a harmless change on d2 (first accepted request with day > 12 and day > 15!)
  await httpRequest(baseUrl, 'POST', '/deployments/d2/changes', {
    token: TOK.ops,
    idemKey: nextKey('ch'),
    body: { day: 20, criticality: 3 },
  });

  // Late scan boundaries: highest_day is 20 -> day 6 is allowed (20 - 14 = 6), day 5 is 409 stale_time!
  assertError(
    await httpRequest(baseUrl, 'POST', '/deployments/d1/scans', {
      token: TOK.scanner,
      idemKey: nextKey('sc'),
      body: { day: 5, packages: [{ package: 'libz', version: '1.0.0' }] },
    }),
    409,
    'stale_time',
    'late scan -15 days rejected'
  );

  // Late scan on day 8 (accepted AFTER day 20!): reports d1 ran 1.0.0 on day 8!
  const late8 = await httpRequest(baseUrl, 'POST', '/deployments/d1/scans', {
    token: TOK.scanner,
    idemKey: nextKey('sc'),
    body: { day: 8, packages: [{ package: 'libz', version: '1.0.0' }] },
  });
  assert.strictEqual(late8.status, 200, late8.text);
  // last_scan_day must remain 15 (highest day among d1's scans), NOT 8!
  assert.strictEqual(late8.json.deployment.last_scan_day, 15);
  assert.deepStrictEqual(late8.json.deployment.packages, [{ ecosystem: 'plain', package: 'libz', version: '1.0.0' }]);

  // Because d1 ran 1.0.0 on day 8 and day 15 without interruption, opened_day shifts from 15 to 8!
  // So fix_by becomes 8 + 30 = 38!
  const expNow = await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.ops });
  assert.strictEqual(expNow.json.exposures.length, 1);
  assert.strictEqual(expNow.json.exposures[0].opened_day, 8);
  assert.strictEqual(expNow.json.exposures[0].fix_by, 38);

  // Reading the past (as_of=10, no known): includes late scan at day 8 -> exposed!
  const exp10 = await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.ops, query: { as_of: 10 } });
  assert.strictEqual(exp10.json.exposures.length, 1);
  assert.strictEqual(exp10.json.exposures[0].opened_day, 8);

  // Reading what was known: as_of=10, known=12.
  // Note: the day 8 scan was accepted AFTER the day 15 (> 12) request!
  // Spec: "as if the only requests made were those it accepted before it first accepted a request with a day greater than known."
  // Therefore, at the end of day 12, only the day 5 scan (2.0.0) had been accepted -> NO exposure!
  const exp10k12 = await httpRequest(baseUrl, 'GET', '/exposures', {
    token: TOK.ops,
    query: { as_of: 10, known: 12 },
  });
  assert.strictEqual(exp10k12.status, 200, exp10k12.text);
  assert.strictEqual(exp10k12.json.exposures.length, 0);

  // Also test as_of=16, known=18: at known=18, day 15 scan WAS accepted (before day 20), day 8 scan was NOT accepted yet!
  // So opened_day as known on day 18 must be 15, NOT 8!
  const exp16k18 = await httpRequest(baseUrl, 'GET', '/exposures', {
    token: TOK.ops,
    query: { as_of: 16, known: 18 },
  });
  assert.strictEqual(exp16k18.status, 200, exp16k18.text);
  assert.strictEqual(exp16k18.json.exposures.length, 1);
  assert.strictEqual(exp16k18.json.exposures[0].opened_day, 15);
  assert.strictEqual(exp16k18.json.exposures[0].fix_by, 45);

  // Late scan at day 10 (accepted on day 20) reporting safe 2.0.0 splits [8, 20] into [8, 10) closed and [15, 20] open!
  const late10 = await httpRequest(baseUrl, 'POST', '/deployments/d1/scans', {
    token: TOK.scanner,
    idemKey: nextKey('sc'),
    body: { day: 10, packages: [{ package: 'libz', version: '2.0.0' }] },
  });
  assert.strictEqual(late10.status, 200, late10.text);

  const expAfterSplit = await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.ops });
  assert.strictEqual(expAfterSplit.json.exposures.length, 1);
  assert.strictEqual(expAfterSplit.json.exposures[0].opened_day, 15);

  const depAt9 = await httpRequest(baseUrl, 'GET', '/deployments/d1', { token: TOK.ops, query: { as_of: 9 } });
  assert.strictEqual(depAt9.json.deployment.last_scan_day, 8);
  assert.strictEqual(depAt9.json.deployment.packages[0].version, '1.0.0');

  const depAt12 = await httpRequest(baseUrl, 'GET', '/deployments/d1', { token: TOK.ops, query: { as_of: 12 } });
  assert.strictEqual(depAt12.json.deployment.last_scan_day, 10);
  assert.strictEqual(depAt12.json.deployment.packages[0].version, '2.0.0');

  // Query validation for known:
  assertError(
    await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.ops, query: { known: 10 } }),
    422,
    'validation_failed',
    'known without as_of on exposures'
  );
  assertError(
    await httpRequest(baseUrl, 'GET', '/summary', { token: TOK.ops, query: { known: 10 } }),
    422,
    'validation_failed',
    'known without as_of on summary'
  );
  assertError(
    await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.ops, query: { as_of: 10, known: 9 } }),
    422,
    'validation_failed',
    'known < as_of'
  );
  assertError(
    await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.ops, query: { as_of: 10, known: 21 } }),
    422,
    'validation_failed',
    'known > highest_day'
  );
}

async function run() {
  const target = await acquireStage4Target();
  try {
    await testAmendmentsAndWithdrawals(target.baseUrl);
    await testLateExploits(target.baseUrl);
    await testAcceptancesAndRule4(target.baseUrl);
    await testLateScansAndKnownCutoff(target.baseUrl);
    console.log('test_stage4_core: PASS');
  } finally {
    await target.stop();
    target.cleanupDataDir();
  }
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
