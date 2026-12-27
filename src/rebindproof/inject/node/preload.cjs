// Loaded into the Node process under test through NODE_OPTIONS=--require.
//
// Answers name lookups from a script, sends every scripted address to a listener on
// loopback, and refuses every other connection that would leave the machine.
// @ts-check
'use strict';

const fs = require('node:fs');
const os = require('node:os');
const net = require('node:net');
const path = require('node:path');
const { domainToASCII, fileURLToPath } = require('node:url');
const util = require('node:util');
const workers = require('node:worker_threads');

/** @typedef {{role: string, host: string, port: number}} Route */
/** @typedef {{log: string, port: number, names: Record<string, string[][]>, routes: Record<string, Route>}} Config */

/** @param {Config} config */
function install(config) {
  /** @type {any} */
  const dns = require('node:dns');
  /** @type {any} */
  const binding = /** @type {any} */ (process).binding;
  const { TCP } = binding('tcp_wrap');
  const { UDP } = binding('udp_wrap');
  const REFUSED = -os.constants.errno.ECONNREFUSED;
  const listenerPorts = new Set(Object.values(config.routes).map((r) => r.port));
  /** @type {Map<number, {address: string, port: number, family: string}>} */
  const peers = new Map(); // local port -> the address the program believes it is connected to

  for (const route of Object.values(config.routes)) {
    if (route.port && !route.host.startsWith('127.')) {
      throw new Error('refusing a listener that is not on 127.0.0.0/8');
    }
  }

  /** @param {Record<string, unknown>} event */
  const write = (event) => {
    const line = JSON.stringify({ ...event, pid: `${process.pid}.${workers.threadId}` }) + '\n';
    try {
      fs.appendFileSync(config.log, line);
    } catch (error) {
      giveUp(error);
    }
  };

  /** Without the log the result would be wrong. A program ended by a signal is inconclusive. @param {unknown} error */
  function giveUp(error) {
    try {
      fs.writeSync(2, `rebindproof: cannot use its log: ${error}\n`);
    } finally {
      process.kill(process.pid, 'SIGKILL');
    }
  }

  /**
   * The program may hide any exception, so one without an error code goes into the log.
   * @template {(this: any, ...args: any[]) => any} F @param {string} name @param {F} real @returns {F}
   */
  const reported = (name, real) =>
    /** @type {F} */ (
      function call(/** @type {any[]} */ ...args) {
        try {
          return real.apply(this, args);
        } catch (/** @type {any} */ error) {
          if (!error?.code) {
            write({ e: 'fatal', message: `rebindproof could not handle a call to ${name}: ${error}` });
          }
          throw error;
        }
      }
    );

  function caller() {
    const limit = Error.stackTraceLimit;
    Error.stackTraceLimit = 30;
    const stack = String(new Error().stack).split('\n').slice(1);
    Error.stackTraceLimit = limit;
    for (const line of stack) {
      const found = /\(?((?:file:\/\/|node:|\/|[A-Za-z]:\\).*?):(\d+):\d+\)?$/.exec(line);
      if (!found || found[1] === __filename) continue;
      if (found[1].startsWith('node:')) {
        if (/^node:(internal\/(process|timers|async|util|child_process)|child_process|events|diagnostics)/.test(found[1])) continue;
        return found[1];
      }
      const file = found[1].startsWith('file:') ? fileURLToPath(found[1]) : found[1];
      const modules = file.lastIndexOf('/node_modules/');
      const short = modules < 0 ? path.relative(process.cwd(), file) : file.slice(modules + 14);
      return `${short.startsWith('..') ? path.basename(file) : short}:${found[2]}`;
    }
    return 'unknown';
  }

  /** 16 bytes in hex plus the family, the same key the runner writes. @param {string} address */
  function key(address) {
    const plain = address.split('%')[0];
    if (net.isIPv4(plain)) {
      const hex = plain.split('.').map((n) => Number(n).toString(16).padStart(2, '0')).join('');
      return hex.padStart(32, '0') + '4';
    }
    const [head, tail] = new URL(`http://[${plain}]`).hostname.slice(1, -1).split('::');
    const left = head ? head.split(':') : [];
    const right = tail ? tail.split(':') : [];
    const middle = tail === undefined ? [] : Array(8 - left.length - right.length).fill('0');
    return [...left, ...middle, ...right].map((g) => g.padStart(4, '0')).join('') + '6';
  }

  /** @param {string} address */
  function isLoopback(address) {
    const k = key(address);
    return k.endsWith('4')
      ? k.slice(24, 26) === '7f'
      : k === '1'.padStart(32, '0') + '6' || k.startsWith('0'.repeat(20) + 'ffff7f');
  }

  /**
   * Next scripted answer. The shared log is the counter, so workers and child processes count too.
   * @param {string} name @param {'any'|'A'|'AAAA'} record @param {string} api
   * @returns {string[]}
   */
  function answer(name, record, api) {
    const script = config.names[name];
    let seen = 0;
    let log = '';
    try {
      log = fs.readFileSync(config.log, 'utf8');
    } catch (error) {
      giveUp(error);
    }
    for (const line of log.split('\n')) {
      if (!line) continue;
      const event = JSON.parse(line);
      if (event.e === 'lookup' && event.name === name) seen += 1;
    }
    let answers = script ? script[Math.min(seen, script.length - 1)] : [];
    if (record !== 'any') answers = answers.filter((a) => a.includes(':') === (record === 'AAAA'));
    write({ e: 'lookup', name, n: seen + 1, record, answers, api, by: caller() });
    return answers;
  }

  /** @param {unknown} host */
  const clean = (host) => {
    const name = String(host); // Node converts other letters too: full-width ones become plain ones
    return (/^[\0-\x7f]*$/.test(name) ? name : domainToASCII(name)).toLowerCase().replace(/\.$/, '');
  };

  /** @param {string} syscall @param {string} code @param {string} hostname */
  const dnsError = (syscall, code, hostname) =>
    Object.assign(new Error(`${syscall} ${code} ${hostname}`), {
      errno: code === 'ENOTFOUND' ? -3008 : undefined,
      code,
      syscall,
      hostname,
    });

  // Anything the C library turns into an address without asking DNS: 127.1, 0x7f000001, 2130706433.
  const numeric = /^(0x[0-9a-f]*|\d+)(\.(0x[0-9a-f]*|\d+)){0,3}$/i;
  const realLookup = dns.lookup;
  const realPromiseLookup = dns.promises.lookup;

  /** @param {unknown} host */
  const passThrough = (host) => !host || net.isIP(String(host)) !== 0 || numeric.test(String(host));

  /** @param {string} host @param {any} options @param {string} api */
  const lookupNow = reported('dns.lookup', (host, options, api) => {
    const o = typeof options === 'number' ? { family: options } : options || {};
    const family = Number(String(o.family || 0).replace('IPv', ''));
    const mapped = family === 6 && o.hints & dns.V4MAPPED;
    let addresses = answer(clean(host), family === 4 ? 'A' : family === 6 && !mapped ? 'AAAA' : 'any', api);
    if (mapped) {
      const v6 = addresses.filter((a) => a.includes(':'));
      const v4 = addresses.filter((a) => !a.includes(':')).map((a) => `::ffff:${a}`);
      addresses = o.hints & dns.ALL || !v6.length ? [...v6, ...v4] : v6;
    }
    let found = addresses.map((address) => ({ address, family: net.isIP(address) }));
    const order = o.order || (o.verbatim === false ? 'ipv4first' : dns.getDefaultResultOrder());
    const first = order === 'ipv4first' ? 4 : order === 'ipv6first' ? 6 : 0;
    if (first) {
      found = [...found.filter((a) => a.family === first), ...found.filter((a) => a.family !== first)];
    }
    if (!found.length) throw dnsError('getaddrinfo', 'ENOTFOUND', host);
    return o.all ? found : found[0];
  });

  /** @param {string} host @param {any} options @param {any} [callback] */
  dns.lookup = function lookup(host, options, callback) {
    const done = typeof options === 'function' ? options : callback;
    const opts = typeof options === 'function' ? {} : options;
    if (passThrough(host) || typeof done !== 'function') return realLookup(host, opts, done);
    try {
      const found = lookupNow(host, opts, 'dns.lookup');
      if (Array.isArray(found)) process.nextTick(done, null, found);
      else process.nextTick(done, null, found.address, found.family);
    } catch (error) {
      process.nextTick(done, error);
    }
    return {};
  };
  /** @param {string} host @param {any} options */
  dns.promises.lookup = async function lookup(host, options) {
    if (passThrough(host)) return realPromiseLookup(host, options);
    return lookupNow(host, options, 'dns.promises.lookup');
  };
  Object.defineProperty(dns.lookup, util.promisify.custom, { value: dns.promises.lookup });

  /** @param {string} name @param {string} type @param {any} options @param {string} api */
  const resolveNow = reported('dns.resolve', (name, type, options, api) => {
    const syscall = `query${type[0]}${type.slice(1).toLowerCase()}`;
    const known = clean(name) in config.names;
    if (type === 'ANY' && known) {
      const all = answer(clean(name), 'any', api);
      return all.map((address) => ({ type: address.includes(':') ? 'AAAA' : 'A', address, ttl: 0 }));
    }
    if (type !== 'A' && type !== 'AAAA') {
      throw dnsError(syscall, known ? 'ENODATA' : 'ENOTFOUND', name);
    }
    const found = answer(clean(name), type, api);
    if (!found.length) throw dnsError(syscall, known ? 'ENODATA' : 'ENOTFOUND', name);
    return options && options.ttl ? found.map((address) => ({ address, ttl: 0 })) : found;
  });

  /** Replace every query method of a resolver-like object. @param {any} target @param {boolean} promises @param {string} label */
  function patchResolver(target, promises, label) {
    for (const method of Object.getOwnPropertyNames(target)) {
      if (!/^(resolve.*|reverse|lookupService)$/.test(method)) continue;
      /** @param {string} name @param {any[]} rest */
      const run = (name, rest) => {
        const plain = method === 'resolve';
        const type = plain ? (typeof rest[0] === 'string' ? rest[0].toUpperCase() : 'A') : method.slice(7);
        const mapped = { 4: 'A', 6: 'AAAA' }[type] || type.toUpperCase() || 'PTR';
        return resolveNow(String(name), mapped, plain ? undefined : rest[0], `${label}.${method}`);
      };
      target[method] = promises
        ? async (/** @type {string} */ name, /** @type {any[]} */ ...rest) => run(name, rest)
        : (/** @type {string} */ name, /** @type {any[]} */ ...rest) => {
            const done = rest.pop();
            try {
              process.nextTick(done, null, run(name, rest));
            } catch (error) {
              process.nextTick(done, error);
            }
            return {};
          };
    }
  }
  /** @param {any} resolver */
  const patchClass = (resolver, /** @type {boolean} */ promises, /** @type {string} */ label) => {
    for (let p = resolver.prototype; p && p !== Object.prototype; p = Object.getPrototypeOf(p)) {
      patchResolver(p, promises, label);
    }
  };
  patchResolver(dns, false, 'dns');
  patchResolver(dns.promises, true, 'dns.promises');
  patchClass(dns.Resolver, false, 'dns.Resolver');
  patchClass(dns.promises.Resolver, true, 'dns.promises.Resolver');

  for (const method of ['connect', 'connect6']) {
    const real = TCP.prototype[method];
    TCP.prototype[method] = reported('connect', function connect(
      /** @type {any} */ req,
      /** @type {string} */ address,
      /** @type {number} */ port,
      /** @type {any[]} */ ...rest
    ) {
      const route = port === config.port ? config.routes[key(address)] : undefined;
      if (!route) {
        if (isLoopback(address)) return real.call(this, req, address, port, ...rest);
        write({ e: 'connect', addr: address, to: 'blocked', port, by: caller() });
        return REFUSED;
      }
      write({ e: 'connect', addr: address, to: route.role, by: caller() });
      if (!route.port) return REFUSED;
      const host = method === 'connect6' ? `::ffff:${route.host}` : route.host;
      const status = real.call(this, req, host, route.port, ...rest);
      /** @type {any} */
      const local = {};
      if (this.getsockname(local) === 0) {
        peers.set(local.port, { address, port, family: method === 'connect6' ? 'IPv6' : 'IPv4' });
      }
      return status;
    });
  }
  const realPeer = TCP.prototype.getpeername;
  TCP.prototype.getpeername = function getpeername(/** @type {any} */ out) {
    const status = realPeer.call(this, out);
    if (status === 0 && listenerPorts.has(out.port)) {
      /** @type {any} */
      const local = {};
      if (this.getsockname(local) === 0) Object.assign(out, peers.get(local.port));
    }
    return status;
  };

  // UDP carries nothing this tool scripts, so it may only stay on the machine.
  for (const [method, position] of /** @type {[string, number][]} */ ([
    ['connect', 0], ['connect6', 0], ['send', 4], ['send6', 4],
  ])) {
    const real = UDP.prototype[method];
    UDP.prototype[method] = reported('send', function guarded(/** @type {any[]} */ ...args) {
      const address = args[position];
      if (typeof address !== 'string' || isLoopback(address)) return real.apply(this, args);
      write({ e: 'connect', addr: address, to: 'blocked', port: args[position ? 3 : 1], by: caller() });
      return REFUSED;
    });
  }

  // Other programs are outside this control. Each start is written down with its process id, and
  // the runner expects a "hello" from that process.
  /** The PID of the parent if it is a shell. Only Linux needs this: dash waits for its command. */
  const parentShell = () => {
    const parent = process.ppid;
    try {
      return fs.readFileSync(`/proc/${parent}/comm`, 'utf8') === 'sh\n' ? parent : null;
    } catch {
      return null;
    }
  };

  /** @param {unknown} program @param {number | null} child @param {any} [argv] */
  const started = (program, child, argv) => {
    const name = path.basename(String(program));
    // The runner decides from the command whether this shell can hide a program.
    const shell = name === 'sh' && argv?.length === 3 && argv[1] === '-c' ? { command: String(argv[2]) } : {};
    write({ e: 'start', program: name, child, by: caller(), ...shell });
  };
  const { Process } = binding('process_wrap');
  const realSpawn = Process.prototype.spawn;
  Process.prototype.spawn = function spawn(/** @type {any[]} */ ...args) {
    const status = realSpawn.apply(this, args);
    if (!status) started(args[0]?.file ?? args[0], this.pid, args[0]?.args ?? args[1]); // Node versions pass one object or a list
    return status;
  };
  const sync = binding('spawn_sync');
  const realSpawnSync = sync.spawn;
  sync.spawn = function spawn(/** @type {any} */ options) {
    const result = realSpawnSync(options);
    if (result.pid) started(options.file, result.pid, options.args);
    return result;
  };
  /** @type {any} */
  const proc = process;
  if (proc.execve) {
    const realExecve = proc.execve;
    proc.execve = function execve(/** @type {string} */ file, /** @type {any[]} */ ...rest) {
      started(file, process.pid, rest[0]);
      return realExecve.call(process, file, ...rest);
    };
  }
  // A worker with its own environment does not load this file, so nothing can report from there.
  const loaded = (/** @type {any} */ env) =>
    env.REBINDPROOF_CONFIG && String(env.NODE_OPTIONS).includes(path.basename(__filename));
  const RealWorker = workers.Worker;
  /** @type {any} */ (workers).Worker = class Worker extends RealWorker {
    /** @param {string | URL} file @param {import('node:worker_threads').WorkerOptions} [options] */
    constructor(file, options) {
      super(file, options);
      const env = options?.env;
      if (!loaded(env && env !== workers.SHARE_ENV ? env : process.env)) {
        started('worker thread with its own environment', null);
      }
    }
  };

  require('node:module').syncBuiltinESMExports();
  write({ e: 'hello', shell: parentShell(), runtime: `node ${process.versions.node.split('.')[0]}` });
}

if (process.env.REBINDPROOF_CONFIG) {
  try {
    install(JSON.parse(fs.readFileSync(process.env.REBINDPROOF_CONFIG, 'utf8')));
  } catch (error) {
    // Running the program without control of its network is worse than not running it.
    fs.writeSync(2, `rebindproof: could not take control of the network: ${error}\n`);
    process.exit(97);
  }
}
