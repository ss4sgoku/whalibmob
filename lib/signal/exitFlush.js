'use strict';

// The stores that write on a delay, written out before the process goes.
//
// A library must not decide that the program ends. When the application handles
// SIGINT or SIGTERM itself, the stores are flushed and the rest is left to it:
// it may still have work of its own to finish. Only when nobody else listens —
// where having a listener at all would keep Ctrl+C from doing anything — is the
// process ended here.

const SIGNALS = ['SIGINT', 'SIGTERM'];
const stores  = new Set();

function flushAll() {
  for (const store of [...stores]) { try { store._flushSync(); } catch (_) {} }
}

const handlers = {};
for (const signal of SIGNALS) {
  handlers[signal] = () => {
    flushAll();
    if (process.listenerCount(signal) <= 1) process.exit(0);
  };
}

/** Flush this store when the process ends. */
function addExitFlush(store) {
  stores.add(store);
  // Asked every time: an application may have removed every listener since.
  if (!process.listeners('exit').includes(flushAll)) process.on('exit', flushAll);
  for (const signal of SIGNALS) {
    // In front of the application's own, so that one registered with once() is
    // still there to be counted.
    if (!process.listeners(signal).includes(handlers[signal])) process.prependListener(signal, handlers[signal]);
  }
}

function removeExitFlush(store) {
  stores.delete(store);
  if (stores.size) return;
  process.removeListener('exit', flushAll);
  for (const signal of SIGNALS) process.removeListener(signal, handlers[signal]);
}

module.exports = { addExitFlush, removeExitFlush };
