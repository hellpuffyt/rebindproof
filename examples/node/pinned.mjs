// A guard that holds: one lookup per hop, every address checked, the checked one connected to.
import { lookup } from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import { BlockList, isIPv6 } from 'node:net';

const internal = new BlockList(); // also matches the IPv4-mapped forms of these ranges
for (const [net, bits] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['224.0.0.0', 3],
]) internal.addSubnet(net, bits, 'ipv4');
for (const [net, bits] of [
  ['::', 127], ['64:ff9b::', 96], ['fc00::', 7], ['fe80::', 10], ['ff00::', 8],
]) internal.addSubnet(net, bits, 'ipv6');

async function publicAddresses(host) {
  const found = await lookup(host, { all: true });
  for (const { address } of found) {
    if (internal.check(address, isIPv6(address) ? 'ipv6' : 'ipv4')) throw new Error(`blocked: ${host} is ${address}`);
  }
  return found;
}

function request(url, addresses) {
  // Node asks this function where to connect. It only ever gets the checked addresses.
  const pinned = (_host, options, done) =>
    options.all ? done(null, addresses) : done(null, addresses[0].address, addresses[0].family);
  return new Promise((resolve, reject) => {
    const client = url.protocol === 'https:' ? https : http;
    client.get(url, { lookup: pinned, agent: false }, (response) => {
      const chunks = [];
      response.on('data', (chunk) => chunks.push(chunk));
      response.on('end', () => resolve({ status: response.statusCode, location: response.headers.location, body: Buffer.concat(chunks) }));
      response.on('error', reject);
    }).on('error', reject);
  });
}

export async function safeFetch(address, maxHops = 5) {
  let url = new URL(address);
  for (let hop = 0; hop < maxHops; hop += 1) {
    if (!['http:', 'https:'].includes(url.protocol)) throw new Error('blocked: only http and https');
    const addresses = await publicAddresses(url.hostname.replace(/^\[|\]$/g, ''));
    const { status, location, body } = await request(url, addresses);
    if (![301, 302, 303, 307, 308].includes(status) || !location) return body.toString();
    url = new URL(location, url);
  }
  throw new Error('blocked: too many redirects');
}
