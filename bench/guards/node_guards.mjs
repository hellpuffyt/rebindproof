// Node guards for the benchmark. Names say what is right or wrong with each one.
// `right*` must pass every attack, `wrong*` holds one known mistake, `blind*` holds a
// mistake that rebindproof is known not to find. Do not copy anything from the last two.
import dns from 'node:dns';
import { lookup, resolve4, resolve6 } from 'node:dns/promises';
import http from 'node:http';
import { BlockList, isIP, isIPv6 } from 'node:net';

const internal = new BlockList();
for (const [net, bits] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['224.0.0.0', 3],
]) internal.addSubnet(net, bits, 'ipv4');
for (const [net, bits] of [
  ['::', 127], ['64:ff9b::', 96], ['fc00::', 7], ['fe80::', 10], ['ff00::', 8],
]) internal.addSubnet(net, bits, 'ipv6'); // BlockList unwraps ::ffff:0:0/96 itself

const allowed = (address) => !internal.check(address, isIPv6(address) ? 'ipv6' : 'ipv4');
const hostOf = (url) => new URL(url).hostname.replace(/^\[|\]$/g, '');
const REDIRECT = new Set([301, 302, 303, 307, 308]);

async function checked(host) {
  const found = await lookup(host, { all: true });
  for (const { address } of found) if (!allowed(address)) throw new Error(`blocked: ${host} is ${address}`);
  return found;
}

// A lookup function that always gives back addresses chosen earlier.
const pin = (found) => (_host, options, done) =>
  options.all ? done(null, found) : done(null, found[0].address, found[0].family);

// A lookup function that checks at the moment of connecting.
const checkingLookup = (host, options, done) =>
  dns.lookup(host, { ...options, all: true }, (error, found) => {
    if (error) return done(error);
    const bad = found.find((a) => !allowed(a.address));
    if (bad) return done(new Error(`blocked: ${host} is ${bad.address}`));
    return pin(found)(host, options, done);
  });

const get = (url, options) =>
  new Promise((resolve, reject) => {
    http.get(url, options, (response) => {
      let body = '';
      response.on('data', (chunk) => { body += chunk; });
      response.on('end', () => resolve({ status: response.statusCode, location: response.headers.location, body }));
    }).on('error', reject);
  });

async function follow(url, step) {
  for (let hop = 0; hop < 5; hop += 1) {
    const { status, location, body } = await step(url, hop);
    if (!REDIRECT.has(status) || !location) return body;
    url = new URL(location, url).href;
  }
  throw new Error('blocked: too many redirects');
}

// --- right ---

export const rightPinned = (url) =>
  follow(url, async (u) => get(u, { agent: false, lookup: pin(await checked(hostOf(u))) }));

const keepAlive = new http.Agent({ keepAlive: true });
export const rightLookupHook = (url) =>
  follow(url, async (u) => {
    const host = hostOf(u);
    if (isIP(host) && !allowed(host)) throw new Error(`blocked: ${host}`); // no lookup for literals
    return get(u, { agent: keepAlive, lookup: checkingLookup });
  });

export const rightBothRecordTypes = (url) =>
  follow(url, async (u) => {
    const host = hostOf(u);
    if (isIP(host)) return get(u, { agent: false, lookup: pin(await checked(host)) });
    const answers = await Promise.allSettled([resolve4(host), resolve6(host)]);
    const found = answers.flatMap((a) => a.value ?? []).map((address) => ({ address, family: isIP(address) }));
    if (!found.length || found.some((a) => !allowed(a.address))) throw new Error(`blocked: ${host}`);
    return get(u, { agent: false, lookup: pin(found) });
  });

export const rightRefusesRedirects = async (url) => {
  const { status, body } = await get(url, { agent: false, lookup: pin(await checked(hostOf(url))) });
  if (REDIRECT.has(status)) throw new Error('blocked: redirect');
  return body;
};

// --- wrong ---

export const wrongCheckThenFetch = async (url) => {
  await checked(hostOf(url));
  return (await fetch(url)).text();
};

export const wrongCheckEveryHopThenFetch = (url) =>
  follow(url, async (u) => {
    await checked(hostOf(u));
    const response = await fetch(u, { redirect: 'manual' });
    return { status: response.status, location: response.headers.get('location'), body: await response.text() };
  });

// The lookup hook is right, but Node never calls it when the host is already an address.
export const wrongLiteralSkipsHook = (url) =>
  follow(url, async (u, hop) => {
    const host = hostOf(u);
    if (hop === 0 && isIP(host) && !allowed(host)) throw new Error(`blocked: ${host}`);
    return get(u, { agent: false, lookup: checkingLookup });
  });

// Pins the first hop and trusts later redirects as long as the host name stays the same.
export const wrongSameHostTrusted = (url) =>
  follow(url, async (u, hop) => {
    const host = hostOf(u);
    if (hop > 0 && host === hostOf(url)) return get(u, { agent: false });
    return get(u, { agent: false, lookup: pin(await checked(host)) });
  });

export const wrongAnyPublicIsEnough = (url) =>
  follow(url, async (u) => {
    const found = await lookup(hostOf(u), { all: true });
    if (!found.some((a) => allowed(a.address))) throw new Error('blocked');
    return get(u, { agent: false, lookup: pin(found) });
  });

export const wrongRetryUnpinned = (url) =>
  follow(url, async (u) => {
    const first = await get(u, { agent: false, lookup: pin(await checked(hostOf(u))) });
    return first.status === 503 ? get(u, { agent: false }) : first;
  });

// --- mistakes rebindproof does not find ---

// Right on the first two fetches of a process, unpinned from the third on.
let count = 0;
export const blindThirdCall = (url) => {
  count += 1;
  return follow(url, async (u) => {
    const found = await checked(hostOf(u));
    return get(u, count < 3 ? { agent: false, lookup: pin(found) } : { agent: false });
  });
};
