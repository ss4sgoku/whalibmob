'use strict';

// Writing the files that hold keys, sessions and messages.
//
// Two rules apply to all of them. Nobody but the owner can read them, whatever
// the umask says; and a crash, a full disk or a power cut in the middle of a
// write leaves the previous file whole instead of half of the new one.

const fs     = require('fs');
const path   = require('path');
const crypto = require('crypto');

const FILE_MODE = 0o600;
const DIR_MODE  = 0o700;

/** Create a private directory if it is missing. One that exists is left alone. */
function ensurePrivateDir(dir) {
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true, mode: DIR_MODE });
}

/**
 * The permissions a rewrite of `file` gets: what the owner already had, with
 * everything for group and others taken off. A new file gets 0600.
 */
function privateModeOf(file) {
  try { return (fs.statSync(file).mode & FILE_MODE) || FILE_MODE; }
  catch (_) { return FILE_MODE; }
}

// Follow a link, so a session kept elsewhere through one stays there.
function _target(file) {
  try { return fs.realpathSync(file); } catch (_) { return file; }
}

/**
 * Replace a file atomically, readable by its owner only.
 *
 * @param {string} file
 * @param {string|Buffer} data
 * @param {object} [opts]  { fsync: false } skips flushing to the disk, for a
 *                         cache or a history that can be fetched again
 */
function writePrivateFile(file, data, opts) {
  ensurePrivateDir(path.dirname(file));
  const target = _target(file);
  const mode   = privateModeOf(target);
  const tmp    = target + '.tmp-' + process.pid + '-' + crypto.randomBytes(4).toString('hex');
  try {
    const fd = fs.openSync(tmp, 'wx', mode);
    try {
      fs.writeFileSync(fd, data, typeof data === 'string' ? 'utf8' : undefined);
      if (!opts || opts.fsync !== false) fs.fsyncSync(fd);
    } finally { fs.closeSync(fd); }
    try {
      fs.renameSync(tmp, target);
    } catch (err) {
      // A single file mounted into a container cannot be replaced, only
      // written to.
      if (!err || err.code !== 'EBUSY') throw err;
      fs.writeFileSync(target, data);
      fs.unlinkSync(tmp);
    }
  } catch (err) {
    try { fs.unlinkSync(tmp); } catch (_) {}
    throw err;
  }
}

/** Take group and other permissions off a file or folder that has them. */
function tightenMode(file) {
  try {
    const mode = fs.statSync(file).mode & 0o777;
    if (mode & 0o077) fs.chmodSync(file, mode & 0o700);
  } catch (_) {}
}

/**
 * Move a file that cannot be read out of the way, so what replaces it does not
 * destroy it. Returns the new name, or null.
 */
function setAsideDamaged(file) {
  const aside = file + '.damaged-' + Date.now().toString(36);
  try { fs.renameSync(file, aside); return aside; } catch (_) { return null; }
}

/** Copy a file beside itself before it is replaced. Returns the copy, or null. */
function keepCopy(file) {
  const copy = file + '.replaced-' + Date.now().toString(36);
  try { writeNewPrivateFile(copy, fs.readFileSync(file)); return copy; } catch (_) { return null; }
}

/** Create a file that must not exist yet, readable by its owner only. */
function writeNewPrivateFile(file, data) {
  fs.writeFileSync(file, data, { flag: 'wx', mode: FILE_MODE });
}

module.exports = {
  FILE_MODE, DIR_MODE,
  ensurePrivateDir, privateModeOf, writePrivateFile, writeNewPrivateFile,
  tightenMode, setAsideDamaged, keepCopy
};
