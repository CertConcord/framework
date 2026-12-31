import { AsyncLocalStorage } from 'node:async_hooks';
import { requireThat } from '../core.mjs';

// A journal transaction is synchronous. The scope follows the work that its function starts, so
// what a refused asynchronous function does after its first await is refused as well and not
// written outside the transaction.
const scopes = new AsyncLocalStorage();

/** Runs the function of a transaction. An asynchronous one is ASYNC_SQL_TRANSACTION. */
export function runSynchronously(fn) {
  requireThat(Object.prototype.toString.call(fn) !== '[object AsyncFunction]', 'ASYNC_SQL_TRANSACTION');
  const scope = { refused: false, parent: scopes.getStore() },
    result = scopes.run(scope, fn);
  if (typeof result?.then === 'function') {
    scope.refused = true;
    // The caller gets the error of the transaction and not the promise.
    Promise.resolve(result).catch(() => {});
    requireThat(false, 'ASYNC_SQL_TRANSACTION');
  }
  return result;
}
/** Refuses a call that belongs to a refused transaction function. */
export function requireScope() {
  for (let scope = scopes.getStore(); scope; scope = scope.parent)
    requireThat(!scope.refused, 'ASYNC_SQL_TRANSACTION');
}
