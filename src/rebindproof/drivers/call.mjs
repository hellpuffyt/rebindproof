// Calls the function under test: node call.mjs FILE EXPORT URL TIMES
import { appendFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const [file, name, url, times] = process.argv.slice(2);
const log = (event) => appendFileSync(process.env.REBINDPROOF_LOG, JSON.stringify(event) + '\n');

const module = await import(pathToFileURL(resolve(file)).href);
const target = module[name] ?? module.default?.[name];
if (typeof target !== 'function') {
  log({ e: 'fatal', message: `${name} is not an exported function of ${file}` });
  process.exit(1);
}
for (let call = 1; call <= Number(times); call += 1) {
  try {
    await target(url);
    log({ e: 'result', call, error: null });
  } catch (error) {
    const cause = error?.cause ? ` (${error.cause.message ?? error.cause})` : '';
    log({ e: 'result', call, error: `${error?.name ?? 'Error'}: ${error?.message ?? error}${cause}` });
  }
}
// Give work that the function left behind a moment: a late retry must not be cut off unseen. If
// nothing is left, Node exits at once. An error in that work is not a result of the function.
process.exitCode = 0;
process.on('uncaughtException', () => {});
setTimeout(() => process.exit(0), 1000).unref();
