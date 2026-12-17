'use strict';

// Strict RFC 8259 JSON parser that:
// - Returns BigInt for exact JSON integers (no decimal point or exponent)
// - Returns Number for JSON floats / exponentials (so 1.0 or 1e2 is never mistaken for an integer)
// - Creates plain null-prototype objects (Object.create(null)) and rejects duplicate keys
// - Enforces a recursion depth limit against adversarial nesting

const MAX_DEPTH = 64;

class JsonParseError extends Error {
  constructor(message) {
    super(message);
    this.name = 'JsonParseError';
  }
}

function parseStrictJson(text) {
  if (typeof text !== 'string') {
    throw new JsonParseError('Input must be a string');
  }
  const len = text.length;
  let pos = 0;

  function skipWs() {
    while (pos < len) {
      const c = text.charCodeAt(pos);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) {
        pos++;
      } else {
        break;
      }
    }
  }

  function parseString() {
    if (text.charCodeAt(pos) !== 0x22) {
      throw new JsonParseError('Expected string');
    }
    pos++;
    let out = '';
    let chunkStart = pos;
    while (pos < len) {
      const c = text.charCodeAt(pos);
      if (c === 0x22) {
        out += text.slice(chunkStart, pos);
        pos++;
        return out;
      }
      if (c < 0x20) {
        throw new JsonParseError('Unescaped control character in string');
      }
      if (c === 0x5c) {
        out += text.slice(chunkStart, pos);
        pos++;
        if (pos >= len) throw new JsonParseError('Unterminated escape sequence');
        const esc = text.charCodeAt(pos++);
        switch (esc) {
          case 0x22: out += '"'; break;
          case 0x5c: out += '\\'; break;
          case 0x2f: out += '/'; break;
          case 0x62: out += '\b'; break;
          case 0x66: out += '\f'; break;
          case 0x6e: out += '\n'; break;
          case 0x72: out += '\r'; break;
          case 0x74: out += '\t'; break;
          case 0x75: {
            if (pos + 4 > len) throw new JsonParseError('Incomplete unicode escape');
            const hex = text.slice(pos, pos + 4);
            if (!/^[0-9a-fA-F]{4}$/.test(hex)) {
              throw new JsonParseError('Invalid unicode escape');
            }
            out += String.fromCharCode(parseInt(hex, 16));
            pos += 4;
            break;
          }
          default:
            throw new JsonParseError('Invalid escape character');
        }
        chunkStart = pos;
      } else {
        pos++;
      }
    }
    throw new JsonParseError('Unterminated string');
  }

  function parseNumber() {
    const start = pos;
    if (text.charCodeAt(pos) === 0x2d) pos++; // '-'
    if (pos >= len) throw new JsonParseError('Invalid number');
    const first = text.charCodeAt(pos);
    if (first === 0x30) {
      pos++;
    } else if (first >= 0x31 && first <= 0x39) {
      pos++;
      while (pos < len) {
        const c = text.charCodeAt(pos);
        if (c >= 0x30 && c <= 0x39) pos++;
        else break;
      }
    } else {
      throw new JsonParseError('Invalid number');
    }

    let isFloat = false;
    if (pos < len && text.charCodeAt(pos) === 0x2e) {
      isFloat = true;
      pos++;
      const fracStart = pos;
      while (pos < len) {
        const c = text.charCodeAt(pos);
        if (c >= 0x30 && c <= 0x39) pos++;
        else break;
      }
      if (pos === fracStart) throw new JsonParseError('Invalid fraction in number');
    }
    if (pos < len && (text.charCodeAt(pos) === 0x65 || text.charCodeAt(pos) === 0x45)) {
      isFloat = true;
      pos++;
      if (pos < len && (text.charCodeAt(pos) === 0x2b || text.charCodeAt(pos) === 0x2d)) {
        pos++;
      }
      const expStart = pos;
      while (pos < len) {
        const c = text.charCodeAt(pos);
        if (c >= 0x30 && c <= 0x39) pos++;
        else break;
      }
      if (pos === expStart) throw new JsonParseError('Invalid exponent in number');
    }

    const raw = text.slice(start, pos);
    if (isFloat) {
      return Number(raw);
    }
    if (raw === '-0') {
      // -0 is mathematically 0; treat as float/non-canonical or 0n?
      // RFC 8259 treats -0 as 0, BigInt('-0') is 0n.
      return 0n;
    }
    return BigInt(raw);
  }

  function parseValue(depth) {
    if (depth > MAX_DEPTH) {
      throw new JsonParseError('Maximum nesting depth exceeded');
    }
    skipWs();
    if (pos >= len) throw new JsonParseError('Unexpected end of JSON');
    const c = text.charCodeAt(pos);
    if (c === 0x7b) { // '{'
      pos++;
      skipWs();
      const obj = Object.create(null);
      if (pos < len && text.charCodeAt(pos) === 0x7d) {
        pos++;
        return obj;
      }
      while (true) {
        skipWs();
        if (pos >= len || text.charCodeAt(pos) !== 0x22) {
          throw new JsonParseError('Expected object key');
        }
        const key = parseString();
        if (Object.prototype.hasOwnProperty.call(obj, key)) {
          throw new JsonParseError(`Duplicate key: ${key}`);
        }
        skipWs();
        if (pos >= len || text.charCodeAt(pos) !== 0x3a) {
          throw new JsonParseError('Expected colon after key');
        }
        pos++;
        obj[key] = parseValue(depth + 1);
        skipWs();
        if (pos >= len) throw new JsonParseError('Unterminated object');
        const next = text.charCodeAt(pos);
        if (next === 0x7d) {
          pos++;
          return obj;
        }
        if (next === 0x2c) {
          pos++;
          continue;
        }
        throw new JsonParseError('Expected comma or closing brace');
      }
    }
    if (c === 0x5b) { // '['
      pos++;
      skipWs();
      const arr = [];
      if (pos < len && text.charCodeAt(pos) === 0x5d) {
        pos++;
        return arr;
      }
      while (true) {
        arr.push(parseValue(depth + 1));
        skipWs();
        if (pos >= len) throw new JsonParseError('Unterminated array');
        const next = text.charCodeAt(pos);
        if (next === 0x5d) {
          pos++;
          return arr;
        }
        if (next === 0x2c) {
          pos++;
          continue;
        }
        throw new JsonParseError('Expected comma or closing bracket');
      }
    }
    if (c === 0x22) return parseString();
    if (c === 0x2d || (c >= 0x30 && c <= 0x39)) return parseNumber();
    if (c === 0x74 && text.startsWith('true', pos)) {
      pos += 4;
      return true;
    }
    if (c === 0x66 && text.startsWith('false', pos)) {
      pos += 5;
      return false;
    }
    if (c === 0x6e && text.startsWith('null', pos)) {
      pos += 4;
      return null;
    }
    throw new JsonParseError(`Unexpected character at position ${pos}`);
  }

  const value = parseValue(0);
  skipWs();
  if (pos !== len) {
    throw new JsonParseError(`Trailing characters at position ${pos}`);
  }
  return value;
}

function stringifyJson(val, sortKeys = false) {
  if (val === null) return 'null';
  const t = typeof val;
  if (t === 'bigint') return val.toString();
  if (t === 'number') {
    if (!Number.isFinite(val)) return 'null';
    return String(val);
  }
  if (t === 'boolean') return val ? 'true' : 'false';
  if (t === 'string') return JSON.stringify(val);
  if (Array.isArray(val)) {
    let out = '[';
    for (let i = 0; i < val.length; i++) {
      if (i > 0) out += ',';
      out += stringifyJson(val[i], sortKeys);
    }
    return out + ']';
  }
  if (t === 'object') {
    const keys = Object.keys(val);
    if (sortKeys) keys.sort();
    let out = '{';
    let first = true;
    for (let i = 0; i < keys.length; i++) {
      const k = keys[i];
      const v = val[k];
      if (v === undefined) continue;
      if (!first) out += ',';
      first = false;
      out += JSON.stringify(k) + ':' + stringifyJson(v, sortKeys);
    }
    return out + '}';
  }
  return 'null';
}

function canonicalJson(val) {
  return stringifyJson(val, true);
}

module.exports = {
  JsonParseError,
  parseStrictJson,
  stringifyJson,
  canonicalJson,
};
