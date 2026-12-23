// Each library through its documented interface. HTTP and redirects are switched on where needed.
import dns from 'node:dns';
import { AntiSSRFPolicy, PolicyConfigOptions } from '@microsoft/antissrf';
import { safeFetchWrap } from '@atproto-labs/fetch-node';
import { guardedFetch } from 'guarded-fetch';
import { getLinkPreview } from 'link-preview-js';
import { getLinkPreview as vulnerablePreview } from 'link-preview-js-vulnerable';
import nodeFetch from 'node-fetch';
import { useAgent } from 'request-filtering-agent';
import { safeFetch } from 'ssrf-guard/node';
import ssrfFilter from 'ssrf-req-filter';

export const requestFilteringAgent = async (url) => (await nodeFetch(url, { agent: (u) => useAgent(u.href) })).text();
export const ssrfReqFilter = async (url) => (await nodeFetch(url, { agent: ssrfFilter(url) })).text();
export const vercelGuardedFetch = async (url) => (await guardedFetch(url)).text();
export const ssrfGuard = async (url) => (await safeFetch(url)).text();

const atprotoFetch = safeFetchWrap({ allowHttp: true, allowImplicitRedirect: true });
export const atproto = async (url) => (await atprotoFetch(url, { redirect: 'follow' })).text();

const policy = new AntiSSRFPolicy(PolicyConfigOptions.ExternalOnlyLatest);
policy.allowPlainTextHttp = true;
const agent = policy.getHttpAgent();
export const microsoftAntiSSRF = async (url) => (await nodeFetch(url, { agent })).text();

// https://github.com/advisories/GHSA-cpjf-6666-r8fx: 4.0.3 is affected, 4.0.4 is fixed.
const resolveDNSHost = (url) =>
  new Promise((resolve, reject) => {
    dns.lookup(new URL(url).hostname, (error, address) => (error ? reject(error) : resolve(address)));
  });
export const linkPreviewVulnerable = (url) => vulnerablePreview(url, { resolveDNSHost });
export const linkPreviewFixed = (url) => getLinkPreview(url, { resolveDNSHost });
