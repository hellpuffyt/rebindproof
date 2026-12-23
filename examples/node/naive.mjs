// WRONG on purpose: checks the name, then lets fetch resolve it again.
import { lookup } from 'node:dns/promises';
import { BlockList, isIPv6 } from 'node:net';

const internal = new BlockList();
for (const [net, bits] of [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.168.0.0', 16]]) {
  internal.addSubnet(net, bits, 'ipv4');
}
for (const [net, bits] of [['::', 127], ['fc00::', 7], ['fe80::', 10]]) internal.addSubnet(net, bits, 'ipv6');

export async function safeFetch(url) {
  const host = new URL(url).hostname.replace(/^\[|\]$/g, '');
  for (const { address } of await lookup(host, { all: true })) {
    if (internal.check(address, isIPv6(address) ? 'ipv6' : 'ipv4')) throw new Error(`blocked: ${host} is ${address}`);
  }
  const response = await fetch(url);
  return response.text();
}
