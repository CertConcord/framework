import { CLASSICAL_TIER_DEADLINES } from './classical-deadline.mjs';

/**
 * The demonstration clock: a fixed instant, in Unix seconds, one day before the tier A
 * classical signature deadline. The command-line demonstrations make and verify ES256 WebAuthn
 * activation assertions and ESP256 passkey raw signatures, tier A signatures without
 * post-quantum cover, so each command runs the whole demonstration at this instant rather than
 * at the wall clock.
 */
export const DEMONSTRATION_TIME = CLASSICAL_TIER_DEADLINES.A - 86_400;

/** Fix `Date.now()` and `new Date()` at `seconds` for the rest of the process. */
export function useDemonstrationClock(seconds = DEMONSTRATION_TIME) {
  const RealDate = Date,
    ms = seconds * 1000;
  globalThis.Date = class extends RealDate {
    constructor(...args) {
      super(...(args.length ? args : [ms]));
    }
    static now() {
      return ms;
    }
  };
}
