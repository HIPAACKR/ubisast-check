// After the job, also a cancelled one: stop a check nobody waits for any more, so it does not hold up others.
import { addressOf } from './check.js';
import { input, log, state } from './actions.js';
import { UbiSAST } from './ubisast.js';

const scan = state('scan');
if (scan && !state('ended')) {
  try {
    const res = await new UbiSAST(addressOf(input('api-url')), input('api-key')).cancel(scan);
    log(res.status === 200 ? `Check ${scan} cancelled.` : `Check ${scan} could not be cancelled (HTTP ${res.status}).`);
  } catch (error) {
    log(`Check ${scan} could not be cancelled: ${error.message}`);
  }
}
