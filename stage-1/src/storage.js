'use strict';

const fs = require('fs');
const path = require('path');
const { parseStrictJson, stringifyJson } = require('./json');

const SNAP_MAGIC = Buffer.from('EXPS', 'ascii');
const COMPACT_THRESHOLD = 32 * 1024 * 1024; // 32 MiB

// Precompute IEEE CRC32 table
const CRC_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let j = 0; j < 8; j++) {
    c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  }
  CRC_TABLE[i] = c >>> 0;
}

function crc32(buf, start = 0, end = buf.length) {
  let c = 0xffffffff;
  for (let i = start; i < end; i++) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function fsyncDirSync(dirPath) {
  let fd;
  try {
    fd = fs.openSync(dirPath, 'r');
    fs.fsyncSync(fd);
  } catch (err) {
    if (process.platform === 'win32') return;
    // Some container filesystems return EINVAL/EBADF on directory fsync; ignore only EINVAL
    if (err && (err.code === 'EINVAL' || err.code === 'EROFS')) return;
    throw err;
  } finally {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch (_) {}
    }
  }
}

function writeAllSync(fd, buf, position) {
  let written = 0;
  while (written < buf.length) {
    const n = fs.writeSync(fd, buf, written, buf.length - written, position + written);
    if (n <= 0) throw new Error('Short sync write');
    written += n;
  }
}

function writeAllAsync(fd, buf, position) {
  return new Promise((resolve, reject) => {
    let written = 0;
    function step() {
      fs.write(fd, buf, written, buf.length - written, position + written, (err, n) => {
        if (err) return reject(err);
        if (n <= 0) return reject(new Error('Short async write'));
        written += n;
        if (written < buf.length) return step();
        resolve();
      });
    }
    step();
  });
}

function fsyncAsync(fd) {
  return new Promise((resolve, reject) => {
    fs.fsync(fd, (err) => (err ? reject(err) : resolve()));
  });
}

function encodeSnapshot(obj) {
  const payload = Buffer.from(stringifyJson(obj), 'utf8');
  const out = Buffer.allocUnsafe(12 + payload.length);
  SNAP_MAGIC.copy(out, 0);
  out.writeUInt32BE(payload.length, 4);
  out.writeUInt32BE(crc32(payload), 8);
  payload.copy(out, 12);
  return out;
}

function decodeSnapshot(buf) {
  if (buf.length < 12) return null;
  if (!buf.subarray(0, 4).equals(SNAP_MAGIC)) return null;
  const len = buf.readUInt32BE(4);
  if (buf.length !== 12 + len) return null;
  const expectedCrc = buf.readUInt32BE(8);
  const actualCrc = crc32(buf, 12, 12 + len);
  if (expectedCrc !== actualCrc) return null;
  try {
    return parseStrictJson(buf.subarray(12, 12 + len).toString('utf8'));
  } catch (_) {
    return null;
  }
}

function encodeWalRecord(obj) {
  const payload = Buffer.from(stringifyJson(obj), 'utf8');
  const out = Buffer.allocUnsafe(8 + payload.length);
  out.writeUInt32BE(payload.length, 0);
  out.writeUInt32BE(crc32(payload), 4);
  payload.copy(out, 8);
  return out;
}

class Storage {
  constructor(dataDir) {
    this.dataDir = dataDir;
    this.gen = 0;
    this.walFd = null;
    this.walOffset = 0;
    this.stateLsn = 0;
    this.durableLsn = 0;
    this.pending = [];
    this.waiters = [];
    this.flushing = false;
    this.flushDonePromise = Promise.resolve();
    this.snapshotProvider = null;
  }

  snapPath(gen) {
    return path.join(this.dataDir, `snap-${gen}.bin`);
  }

  walPath(gen) {
    return path.join(this.dataDir, `wal-${gen}.bin`);
  }

  open(applySnapshot, applyWalRecord, snapshotProvider) {
    this.snapshotProvider = snapshotProvider;
    fs.mkdirSync(this.dataDir, { recursive: true });

    const files = fs.readdirSync(this.dataDir);
    const snapGens = [];
    for (const f of files) {
      const m = /^snap-(\d+)\.bin$/.exec(f);
      if (m) snapGens.push(Number(m[1]));
    }
    snapGens.sort((a, b) => b - a);

    let loaded = false;
    for (const g of snapGens) {
      try {
        const buf = fs.readFileSync(this.snapPath(g));
        const snap = decodeSnapshot(buf);
        if (snap !== null) {
          applySnapshot(snap);
          this.gen = g;
          loaded = true;
          break;
        }
      } catch (_) {
        // Try older snapshot
      }
    }

    if (!loaded) {
      // Fresh directory: write initial empty snapshot at gen 0
      const initSnap = snapshotProvider();
      this._writeNewGenSync(0, initSnap);
    } else {
      // Replay WAL for this.gen if it exists
      const wPath = this.walPath(this.gen);
      if (fs.existsSync(wPath)) {
        const walBuf = fs.readFileSync(wPath);
        let offset = 0;
        while (offset + 8 <= walBuf.length) {
          const len = walBuf.readUInt32BE(offset);
          const expectedCrc = walBuf.readUInt32BE(offset + 4);
          if (offset + 8 + len > walBuf.length) {
            break; // Torn write at tail
          }
          const actualCrc = crc32(walBuf, offset + 8, offset + 8 + len);
          if (actualCrc !== expectedCrc) {
            break; // Corrupt tail record
          }
          let rec;
          try {
            rec = parseStrictJson(walBuf.subarray(offset + 8, offset + 8 + len).toString('utf8'));
          } catch (_) {
            break;
          }
          applyWalRecord(rec);
          offset += 8 + len;
        }
        const fd = fs.openSync(wPath, 'r+');
        if (offset < walBuf.length) {
          fs.ftruncateSync(fd, offset);
          fs.fsyncSync(fd);
        }
        this.walFd = fd;
        this.walOffset = offset;
      } else {
        const fd = fs.openSync(wPath, 'w+');
        fs.fsyncSync(fd);
        fsyncDirSync(this.dataDir);
        this.walFd = fd;
        this.walOffset = 0;
      }
    }

    this._cleanupOldFiles();
  }

  _writeNewGenSync(newGen, snapshotObj) {
    const tmpPath = path.join(this.dataDir, `snap-${newGen}.tmp`);
    const finalSnapPath = this.snapPath(newGen);
    const finalWalPath = this.walPath(newGen);

    const snapBuf = encodeSnapshot(snapshotObj);
    const sfd = fs.openSync(tmpPath, 'w');
    try {
      writeAllSync(sfd, snapBuf, 0);
      fs.fsyncSync(sfd);
    } finally {
      fs.closeSync(sfd);
    }
    fs.renameSync(tmpPath, finalSnapPath);

    const wfd = fs.openSync(finalWalPath, 'w+');
    fs.fsyncSync(wfd);
    fsyncDirSync(this.dataDir);

    if (this.walFd !== null) {
      try { fs.closeSync(this.walFd); } catch (_) {}
    }
    this.gen = newGen;
    this.walFd = wfd;
    this.walOffset = 0;
  }

  _cleanupOldFiles() {
    let files;
    try {
      files = fs.readdirSync(this.dataDir);
    } catch (_) {
      return;
    }
    for (const f of files) {
      if (f.endsWith('.tmp')) {
        try { fs.unlinkSync(path.join(this.dataDir, f)); } catch (_) {}
        continue;
      }
      const ms = /^snap-(\d+)\.bin$/.exec(f);
      if (ms && Number(ms[1]) < this.gen) {
        try { fs.unlinkSync(path.join(this.dataDir, f)); } catch (_) {}
        continue;
      }
      const mw = /^wal-(\d+)\.bin$/.exec(f);
      if (mw && Number(mw[1]) < this.gen) {
        try { fs.unlinkSync(path.join(this.dataDir, f)); } catch (_) {}
      }
    }
  }

  currentLsn() {
    return this.stateLsn;
  }

  waitForDurable(lsn) {
    if (this.durableLsn >= lsn) {
      return Promise.resolve();
    }
    return new Promise((resolve, reject) => {
      this.waiters.push({ lsn, resolve, reject });
    });
  }

  appendRecord(recordObj) {
    const buf = encodeWalRecord(recordObj);
    this.stateLsn += 1;
    const lsn = this.stateLsn;
    this.pending.push({ buf, lsn });
    this._kickFlush();
    return this.waitForDurable(lsn);
  }

  _kickFlush() {
    if (this.flushing) return;
    this.flushing = true;
    this.flushDonePromise = this._flushLoop();
  }

  async _flushLoop() {
    try {
      while (this.pending.length > 0) {
        const batch = this.pending;
        this.pending = [];
        const batchLsn = batch[batch.length - 1].lsn;
        const chunk = batch.length === 1 ? batch[0].buf : Buffer.concat(batch.map((b) => b.buf));
        const pos = this.walOffset;
        await writeAllAsync(this.walFd, chunk, pos);
        this.walOffset = pos + chunk.length;
        await fsyncAsync(this.walFd);
        this.durableLsn = batchLsn;
        this._resolveWaiters();

        // Compact WAL if it grew large and no pending records right now
        if (this.walOffset >= COMPACT_THRESHOLD && this.pending.length === 0 && this.snapshotProvider) {
          this._writeNewGenSync(this.gen + 1, this.snapshotProvider());
          this._cleanupOldFiles();
        }
      }
    } catch (err) {
      // Fail all pending waiters
      const remaining = this.waiters;
      this.waiters = [];
      for (const w of remaining) w.reject(err);
      throw err;
    } finally {
      this.flushing = false;
    }
  }

  _resolveWaiters() {
    if (this.waiters.length === 0) return;
    const stillWaiting = [];
    for (let i = 0; i < this.waiters.length; i++) {
      const w = this.waiters[i];
      if (w.lsn <= this.durableLsn) {
        w.resolve();
      } else {
        stillWaiting.push(w);
      }
    }
    this.waiters = stillWaiting;
  }

  async waitForIdle() {
    while (this.flushing || this.pending.length > 0) {
      await this.flushDonePromise;
    }
  }

  async replaceSnapshot(snapshotObj) {
    await this.waitForIdle();
    const newGen = this.gen + 1;
    this._writeNewGenSync(newGen, snapshotObj);
    this.stateLsn += 1;
    this.durableLsn = this.stateLsn;
    this._resolveWaiters();
    this._cleanupOldFiles();
  }

  close() {
    if (this.walFd !== null) {
      try { fs.closeSync(this.walFd); } catch (_) {}
      this.walFd = null;
    }
  }
}

module.exports = {
  Storage,
  crc32,
};
