import { main } from './check.js';

process.exitCode = 1; // until the check says otherwise
process.exitCode = await main();
