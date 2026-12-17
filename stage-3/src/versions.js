'use strict';

// Ecosystem version parsers, comparators, canonical equivalence keys, and range checks.
// Ecosystems: plain, wren, heron, crane.

const ECOSYSTEMS = ['plain', 'wren', 'heron', 'crane'];
const ECOSYSTEM_SET = new Set(ECOSYSTEMS);
const MAX_VERSION_LEN = 64;

const NUM_RE = /^(?:0|[1-9][0-9]{0,8})$/;
const PLAIN_RE = /^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$/;
const WREN_IDENT_RE = /^[0-9A-Za-z-]+$/;
const DIGITS_ONLY_RE = /^[0-9]+$/;
const HERON_RE = /^(?:(0|[1-9][0-9]{0,8})!)?((?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){0,4})(?:(a|b|rc|\.post|\.dev)(0|[1-9][0-9]{0,8}))?$/;
const CRANE_UP_RE = /^[0-9][0-9A-Za-z.+~]*$/;
const CRANE_REV_RE = /^[0-9A-Za-z.+~]+$/;
const TEN_DIGITS_RE = /[0-9]{10}/;

const HERON_SUFFIX_RANK = Object.assign(Object.create(null), {
  '.dev': 0,
  'a': 1,
  'b': 2,
  'rc': 3,
  '': 4,
  '.post': 5,
});

// Crane non-digit character rank:
// '~' (0) < end-of-run (1) < 'A'..'Z' (2..27) < 'a'..'z' (28..53) < '.' (54) < '+' (55)
const CRANE_CHAR_RANK = new Int16Array(128);
CRANE_CHAR_RANK.fill(-1);
CRANE_CHAR_RANK[0x7e] = 0; // '~'
for (let c = 0x41; c <= 0x5a; c++) {
  CRANE_CHAR_RANK[c] = 2 + (c - 0x41); // 'A'..'Z'
}
for (let c = 0x61; c <= 0x7a; c++) {
  CRANE_CHAR_RANK[c] = 28 + (c - 0x61); // 'a'..'z'
}
CRANE_CHAR_RANK[0x2e] = 54; // '.'
CRANE_CHAR_RANK[0x2b] = 55; // '+'

function parsePlain(v) {
  const m = PLAIN_RE.exec(v);
  if (!m) return null;
  const major = Number(m[1]);
  const minor = Number(m[2]);
  const patch = Number(m[3]);
  return {
    eco: 'plain',
    major,
    minor,
    patch,
    canonKey: v,
  };
}

function comparePlain(a, b) {
  if (a.major !== b.major) return a.major < b.major ? -1 : 1;
  if (a.minor !== b.minor) return a.minor < b.minor ? -1 : 1;
  if (a.patch !== b.patch) return a.patch < b.patch ? -1 : 1;
  return 0;
}

function parseWren(v) {
  const plusIdx = v.indexOf('+');
  let beforeBuild = v;
  if (plusIdx !== -1) {
    const buildStr = v.slice(plusIdx + 1);
    if (buildStr.length === 0) return null;
    const buildParts = buildStr.split('.');
    for (let i = 0; i < buildParts.length; i++) {
      if (!WREN_IDENT_RE.test(buildParts[i])) return null;
    }
    beforeBuild = v.slice(0, plusIdx);
  }

  const dashIdx = beforeBuild.indexOf('-');
  const coreStr = dashIdx === -1 ? beforeBuild : beforeBuild.slice(0, dashIdx);
  const coreMatch = PLAIN_RE.exec(coreStr);
  if (!coreMatch) return null;

  const major = Number(coreMatch[1]);
  const minor = Number(coreMatch[2]);
  const patch = Number(coreMatch[3]);

  let pre = null;
  let canonKey = coreStr;
  if (dashIdx !== -1) {
    const preStr = beforeBuild.slice(dashIdx + 1);
    if (preStr.length === 0) return null;
    const preParts = preStr.split('.');
    pre = new Array(preParts.length);
    const keyParts = new Array(preParts.length);
    for (let i = 0; i < preParts.length; i++) {
      const id = preParts[i];
      if (!WREN_IDENT_RE.test(id)) return null;
      if (DIGITS_ONLY_RE.test(id)) {
        if (!NUM_RE.test(id)) return null;
        const num = Number(id);
        pre[i] = { isNum: true, num, str: id };
        keyParts[i] = '#' + num;
      } else {
        pre[i] = { isNum: false, num: 0, str: id };
        keyParts[i] = '$' + id;
      }
    }
    canonKey = coreStr + '-' + keyParts.join('.');
  }

  return {
    eco: 'wren',
    major,
    minor,
    patch,
    pre,
    canonKey,
  };
}

function compareWren(a, b) {
  if (a.major !== b.major) return a.major < b.major ? -1 : 1;
  if (a.minor !== b.minor) return a.minor < b.minor ? -1 : 1;
  if (a.patch !== b.patch) return a.patch < b.patch ? -1 : 1;
  const ap = a.pre;
  const bp = b.pre;
  if (ap === null && bp === null) return 0;
  if (ap === null) return 1;  // no pre-release > pre-release
  if (bp === null) return -1;
  const minLen = ap.length < bp.length ? ap.length : bp.length;
  for (let i = 0; i < minLen; i++) {
    const x = ap[i];
    const y = bp[i];
    if (x.isNum && y.isNum) {
      if (x.num !== y.num) return x.num < y.num ? -1 : 1;
    } else if (!x.isNum && !y.isNum) {
      if (x.str !== y.str) return x.str < y.str ? -1 : 1;
    } else {
      // Spec: a numeric identifier is NEWER than an alphanumeric one
      return x.isNum ? 1 : -1;
    }
  }
  if (ap.length !== bp.length) return ap.length < bp.length ? -1 : 1;
  return 0;
}

function parseHeron(v) {
  const m = HERON_RE.exec(v);
  if (!m) return null;
  const epoch = m[1] !== undefined ? Number(m[1]) : 0;
  const relParts = m[2].split('.');
  const r0 = Number(relParts[0]);
  const r1 = relParts.length > 1 ? Number(relParts[1]) : 0;
  const r2 = relParts.length > 2 ? Number(relParts[2]) : 0;
  const r3 = relParts.length > 3 ? Number(relParts[3]) : 0;
  const r4 = relParts.length > 4 ? Number(relParts[4]) : 0;
  const suffixKind = m[3] !== undefined ? m[3] : '';
  const suffixRank = HERON_SUFFIX_RANK[suffixKind];
  const suffixNum = m[4] !== undefined ? Number(m[4]) : 0;
  const canonKey = `${epoch}!${r0}.${r1}.${r2}.${r3}.${r4}:${suffixRank}:${suffixNum}`;
  return {
    eco: 'heron',
    epoch,
    r0,
    r1,
    r2,
    r3,
    r4,
    suffixRank,
    suffixNum,
    canonKey,
  };
}

function compareHeron(a, b) {
  if (a.epoch !== b.epoch) return a.epoch < b.epoch ? -1 : 1;
  if (a.r0 !== b.r0) return a.r0 < b.r0 ? -1 : 1;
  if (a.r1 !== b.r1) return a.r1 < b.r1 ? -1 : 1;
  if (a.r2 !== b.r2) return a.r2 < b.r2 ? -1 : 1;
  if (a.r3 !== b.r3) return a.r3 < b.r3 ? -1 : 1;
  if (a.r4 !== b.r4) return a.r4 < b.r4 ? -1 : 1;
  if (a.suffixRank !== b.suffixRank) return a.suffixRank < b.suffixRank ? -1 : 1;
  if (a.suffixNum !== b.suffixNum) return a.suffixNum < b.suffixNum ? -1 : 1;
  return 0;
}

function parseCranePart(s) {
  const pairs = [];
  let i = 0;
  const n = s.length;
  while (i < n) {
    const ndStart = i;
    while (i < n) {
      const c = s.charCodeAt(i);
      if (c >= 0x30 && c <= 0x39) break;
      i++;
    }
    const nonDigit = s.slice(ndStart, i);
    const dStart = i;
    while (i < n) {
      const c = s.charCodeAt(i);
      if (c < 0x30 || c > 0x39) break;
      i++;
    }
    const digit = dStart < i ? Number(s.slice(dStart, i)) : 0;
    pairs.push({ nonDigit, digit });
  }
  // Trim trailing ("", 0) pairs for exact canonical representation
  while (pairs.length > 0) {
    const last = pairs[pairs.length - 1];
    if (last.nonDigit === '' && last.digit === 0) {
      pairs.pop();
    } else {
      break;
    }
  }
  return pairs;
}

function cranePartKey(pairs) {
  if (pairs.length === 0) return '';
  const parts = new Array(pairs.length);
  for (let i = 0; i < pairs.length; i++) {
    parts[i] = pairs[i].nonDigit + '\x01' + pairs[i].digit;
  }
  return parts.join('\x02');
}

function parseCrane(v) {
  const colonIdx = v.indexOf(':');
  let epoch = 0;
  let rest = v;
  if (colonIdx !== -1) {
    const epochStr = v.slice(0, colonIdx);
    if (!NUM_RE.test(epochStr)) return null;
    epoch = Number(epochStr);
    rest = v.slice(colonIdx + 1);
  }

  const dashIdx = rest.indexOf('-');
  let upStr = rest;
  let revStr = '0';
  if (dashIdx !== -1) {
    upStr = rest.slice(0, dashIdx);
    revStr = rest.slice(dashIdx + 1);
    if (revStr.length === 0) return null;
  }

  if (!CRANE_UP_RE.test(upStr)) return null;
  if (!CRANE_REV_RE.test(revStr)) return null;
  if (TEN_DIGITS_RE.test(upStr) || TEN_DIGITS_RE.test(revStr)) return null;

  const upstream = parseCranePart(upStr);
  const revision = parseCranePart(revStr);
  const canonKey = `${epoch}:${cranePartKey(upstream)}-${cranePartKey(revision)}`;

  return {
    eco: 'crane',
    epoch,
    upstream,
    revision,
    canonKey,
  };
}

function compareCraneNonDigit(a, b) {
  if (a === b) return 0;
  const len = a.length > b.length ? a.length : b.length;
  for (let i = 0; i < len; i++) {
    const ra = i < a.length ? CRANE_CHAR_RANK[a.charCodeAt(i)] : 1;
    const rb = i < b.length ? CRANE_CHAR_RANK[b.charCodeAt(i)] : 1;
    if (ra !== rb) return ra < rb ? -1 : 1;
  }
  return 0;
}

function compareCraneParts(a, b) {
  const len = a.length > b.length ? a.length : b.length;
  for (let i = 0; i < len; i++) {
    const pa = i < a.length ? a[i] : null;
    const pb = i < b.length ? b[i] : null;
    const ndA = pa ? pa.nonDigit : '';
    const ndB = pb ? pb.nonDigit : '';
    const cNd = compareCraneNonDigit(ndA, ndB);
    if (cNd !== 0) return cNd;
    const dA = pa ? pa.digit : 0;
    const dB = pb ? pb.digit : 0;
    if (dA !== dB) return dA < dB ? -1 : 1;
  }
  return 0;
}

function compareCrane(a, b) {
  if (a.epoch !== b.epoch) return a.epoch < b.epoch ? -1 : 1;
  const cUp = compareCraneParts(a.upstream, b.upstream);
  if (cUp !== 0) return cUp;
  return compareCraneParts(a.revision, b.revision);
}

function parseVersion(ecosystem, v) {
  if (typeof v !== 'string' || v.length === 0 || v.length > MAX_VERSION_LEN) {
    return null;
  }
  switch (ecosystem) {
    case 'plain': return parsePlain(v);
    case 'wren': return parseWren(v);
    case 'heron': return parseHeron(v);
    case 'crane': return parseCrane(v);
    default: return null;
  }
}

function compareVersions(a, b) {
  switch (a.eco) {
    case 'plain': return comparePlain(a, b);
    case 'wren': return compareWren(a, b);
    case 'heron': return compareHeron(a, b);
    case 'crane': return compareCrane(a, b);
    default: throw new Error(`Unknown ecosystem: ${a.eco}`);
  }
}

function versionInRange(parsedVer, range) {
  if (range.introParsed !== null && compareVersions(parsedVer, range.introParsed) < 0) {
    return false;
  }
  if (range.fixedParsed !== null && compareVersions(parsedVer, range.fixedParsed) >= 0) {
    return false;
  }
  return true;
}

function versionInRanges(parsedVer, ranges) {
  for (let i = 0; i < ranges.length; i++) {
    if (versionInRange(parsedVer, ranges[i])) return true;
  }
  return false;
}

module.exports = {
  ECOSYSTEMS,
  ECOSYSTEM_SET,
  MAX_VERSION_LEN,
  parseVersion,
  compareVersions,
  versionInRange,
  versionInRanges,
};
