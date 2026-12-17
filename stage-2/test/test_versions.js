'use strict';

const assert = require('assert');
const { parseVersion, compareVersions, versionInRange } = require('../src/versions');

function mustParse(eco, v) {
  const p = parseVersion(eco, v);
  assert(p !== null, `Expected ${eco} version '${v}' to be VALID`);
  return p;
}

function mustFail(eco, v) {
  const p = parseVersion(eco, v);
  assert.strictEqual(p, null, `Expected ${eco} version '${v}' to be INVALID`);
}

function assertStrictChain(eco, orderedList) {
  const parsed = orderedList.map((v) => ({ v, p: mustParse(eco, v) }));
  for (let i = 0; i < parsed.length; i++) {
    assert.strictEqual(compareVersions(parsed[i].p, parsed[i].p), 0, `Reflexivity failed for ${eco} ${parsed[i].v}`);
    for (let j = i + 1; j < parsed.length; j++) {
      const c1 = compareVersions(parsed[i].p, parsed[j].p);
      const c2 = compareVersions(parsed[j].p, parsed[i].p);
      assert.strictEqual(c1, -1, `Expected ${eco} '${parsed[i].v}' < '${parsed[j].v}', got ${c1}`);
      assert.strictEqual(c2, 1, `Expected ${eco} '${parsed[j].v}' > '${parsed[i].v}', got ${c2}`);
      assert.notStrictEqual(parsed[i].p.canonKey, parsed[j].p.canonKey,
        `Distinct ${eco} versions '${parsed[i].v}' and '${parsed[j].v}' collided on canonKey`);
    }
  }
}

function assertEquivGroup(eco, group) {
  const parsed = group.map((v) => ({ v, p: mustParse(eco, v) }));
  for (let i = 0; i < parsed.length; i++) {
    for (let j = 0; j < parsed.length; j++) {
      assert.strictEqual(compareVersions(parsed[i].p, parsed[j].p), 0,
        `Expected ${eco} '${parsed[i].v}' == '${parsed[j].v}'`);
      assert.strictEqual(parsed[i].p.canonKey, parsed[j].p.canonKey,
        `Expected equal canonKey for ${eco} '${parsed[i].v}' and '${parsed[j].v}'`);
    }
  }
}

function run() {
  // --- PLAIN ---
  assertStrictChain('plain', [
    '0.0.0', '0.0.1', '0.1.0', '1.0.0', '1.9.0', '1.10.0', '999999999.999999999.999999999',
  ]);
  for (const bad of ['', '1', '1.0', '1.0.0.0', '01.0.0', '1.00.0', '1.0.0-rc1', '1.0.0+1', '1000000000.0.0', 'v1.0.0', ' 1.0.0']) {
    mustFail('plain', bad);
  }

  // --- WREN ---
  // Note: numeric pre-release identifier is NEWER than alphanumeric!
  assertStrictChain('wren', [
    '0.0.0-A',
    '0.0.0-Z',
    '0.0.0-a',
    '0.0.0-alpha',
    '0.0.0-alpha.0',
    '0.0.0-alpha.1',
    '0.0.0-alpha.beta',
    '0.0.0-alpha.0', // wait: let's keep strictly increasing below!
  ].slice(0, 6));

  assertStrictChain('wren', [
    '1.0.0--',
    '1.0.0-0a',
    '1.0.0-A',
    '1.0.0-Z',
    '1.0.0-a',
    '1.0.0-alpha',
    '1.0.0-alpha.a',
    '1.0.0-alpha.beta',
    '1.0.0-alpha.0',
    '1.0.0-alpha.1',
    '1.0.0-alpha.10',
    '1.0.0-alpha.10.a',
    '1.0.0-beta',
    '1.0.0-rc.1',
    '1.0.0-rc.2',
    '1.0.0-rc.10',
    '1.0.0-z',
    '1.0.0-0',       // numeric 0 > alphanumeric 'z'!
    '1.0.0-1',
    '1.0.0-2',
    '1.0.0-10',
    '1.0.0',         // no pre-release > any pre-release
    '1.0.1-0',
    '1.0.1',
    '1.4.0-rc.2+exp.7',
    '1.4.0+exp.7',
  ]);

  assertEquivGroup('wren', ['1.4.0', '1.4.0+exp.7', '1.4.0+007.202612170001-abc']);
  assertEquivGroup('wren', ['1.4.0-rc.2', '1.4.0-rc.2+build.1', '1.4.0-rc.2+0000000000001']);

  // Length limit 64 vs 65
  const wren64 = '1.0.0+' + 'a'.repeat(58);
  assert.strictEqual(wren64.length, 64);
  mustParse('wren', wren64);
  mustFail('wren', wren64 + 'a');

  for (const bad of [
    '', '1.0', '1.0.0-', '1.0.0+', '1.0.0-a..b', '1.0.0+a..b', '1.0.0-.a', '1.0.0+a.',
    '1.0.0-01', '1.0.0-00', '1.0.0-1000000000', '1.0.0+a+b', '1.0.0-a_b', '1.0.0+a_b',
    '01.0.0', '1.0.0-a+b+c', '1.0.0-a.01',
  ]) {
    mustFail('wren', bad);
  }

  // --- HERON ---
  assertStrictChain('heron', [
    '0.0.0.0.0.dev0',
    '0.0.0.0.0a0',
    '0.0.0.0.0b0',
    '0.0.0.0.0rc0',
    '0',
    '0.post0',
    '0.post1',
    '0.0.0.0.1',
    '1.4.2',
    '2.0.dev0',
    '2.0.dev1',
    '2.0a0',
    '2.0a2',
    '2.0a10',
    '2.0b0',
    '2.0rc0',
    '2.0rc1',
    '2.0',
    '2.0.post0',
    '2.0.post3',
    '2.0.1',
    '3.1.dev0',
    '1!0.0.dev0',
    '1!0.3',
    '2!0',
  ]);

  assertEquivGroup('heron', ['2', '2.0', '2.0.0', '2.0.0.0', '2.0.0.0.0', '0!2', '0!2.0.0']);
  assertEquivGroup('heron', ['2.0rc1', '2.0.0rc1', '0!2rc1', '0!2.0.0.0.0rc1']);
  assertEquivGroup('heron', ['3.1.dev0', '0!3.1.0.0.0.dev0']);
  assertEquivGroup('heron', ['2.0.post3', '0!2.0.0.post3']);

  const heron64 = '999999999!999999999.999999999.999999999.999999999.999999999';
  assert(heron64.length <= 64);
  mustParse('heron', heron64);
  const heron65 = '999999999!999999999.999999999.999999999.999999999.999999999.post1';
  assert.strictEqual(heron65.length, 65);
  mustFail('heron', heron65);

  for (const bad of [
    '', '!1.0', '01!1.0', '1!2!3', '1.2.3.4.5.6', '2.0a', '2.0.post', '2.0.dev',
    '2.0post1', '2.0dev1', '2.0.a1', '2.0.b1', '2.0.rc1', '2.0a01', '2.0.post01',
    '2.0a1b2', '2.0a1.post1', '2.0.dev1.post1', '2.0A1', '2.0RC1', '2.0-rc1',
    '01.0', '1.00', '1000000000', '1!1000000000', '1.0.post1000000000',
  ]) {
    mustFail('heron', bad);
  }

  // --- CRANE ---
  // Note: '~' < end < A..Z < a..z < '.' < '+'
  assertStrictChain('crane', [
    '0~~',
    '0~',
    '0',
    '0A',
    '0Z',
    '0a',
    '0z',
    '0.',
    '0+',
    '1.0~~',
    '1.0~',
    '1.0~rc1',
    '1.0~rc2',
    '1.0-0~',
    '1.0',
    '1.0-0A',
    '1.0-0a',
    '1.0-0.',
    '1.0-0+',
    '1.0-1',
    '1.0-2',
    '1.0-10',
    '1.0-A',
    '1.0-a',
    '1.0-.',
    '1.0-+',
    '1.0A',
    '1.0a',
    '1.0.0',      // '.' > end-of-run, so 1.0 < 1.0.0!
    '1.0.a',
    '1.0+a',      // '+' > '.' in crane!
    '1.2',
    '1.2-3',
    '1.10',
    '1.10+dfsg.1',
    '1:0~',
    '2:0.9~rc1-1',
    '2:0.9-1',
  ]);

  assertEquivGroup('crane', ['1.2', '1.2-0', '1.2-00', '0:1.2', '0:01.002-000']);
  assertEquivGroup('crane', ['1a', '1a0', '1a00', '0:01a0-0']);
  assertEquivGroup('crane', ['0', '00', '000000000', '0:0-0']);
  assertEquivGroup('crane', ['1.2-a', '1.2-a0', '1.2-a00']);

  // Verify 9-digit digit run ok, 10-digit digit run rejected in both upstream & revision
  mustParse('crane', '000000001.123456789-000000009');
  mustFail('crane', '0000000001');      // 10 digits in upstream
  mustFail('crane', '1.0-0000000001');  // 10 digits in revision
  mustFail('crane', '1.1234567890');    // 10 digits in upstream

  const crane64 = '1.' + 'a'.repeat(62);
  assert.strictEqual(crane64.length, 64);
  mustParse('crane', crane64);
  mustFail('crane', crane64 + 'a');

  for (const bad of [
    '', 'a1.0', '~1.0', '.1.0', '+1.0', '01:1.0', ':1.0', '1:2:3',
    '1.0-', '1.0-1-2', '1.0_1', '1.0!1', '1000000000:1.0',
  ]) {
    mustFail('crane', bad);
  }

  // Range check with equivalent versions
  const rHeron = {
    introParsed: mustParse('heron', '1.0'),
    fixedParsed: mustParse('heron', '2.0'),
  };
  assert.strictEqual(versionInRange(mustParse('heron', '0!1.0.0'), rHeron), true);
  assert.strictEqual(versionInRange(mustParse('heron', '2.0rc1'), rHeron), true);
  assert.strictEqual(versionInRange(mustParse('heron', '2.0.0'), rHeron), false);
  assert.strictEqual(versionInRange(mustParse('heron', '1.0.dev0'), rHeron), false);

  console.log('ALL VERSION TESTS PASSED!');
}

run();
