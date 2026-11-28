'use strict';

const { normalizeUpstream } = require('./upstream');
const { normalizeProxy } = require('./proxy');
const { matchRoute } = require('./router');

// Compare proxy-side and upstream-side normalization of the same HEADERS
// block, then derive routing and security actions.
//
// input:
//   headers - [[name, value], ...] as decoded from a HEADERS frame
//   config  - { upstream, proxy, routes }
function validateRequest(headers, config = {}) {
  const upstream = normalizeUpstream(headers, config.upstream);
  const proxy = normalizeProxy(headers, config.proxy);

  const upstreamRoute = upstream.ok ? matchRoute(upstream.request, config.routes) : null;
  const proxyRoute = proxy.ok ? matchRoute(proxy.request, config.routes) : null;

  const divergence = computeDivergence(upstream, proxy, upstreamRoute, proxyRoute);
  const actions = computeActions(upstream, proxy, divergence);

  return {
    upstream: { ...upstream, route: upstreamRoute },
    proxy: { ...proxy, route: proxyRoute },
    divergence,
    actions,
  };
}

function computeDivergence(upstream, proxy, upstreamRoute, proxyRoute) {
  const acceptanceMismatch = upstream.ok !== proxy.ok;
  const routeMismatch = upstream.ok && proxy.ok && upstreamRoute !== proxyRoute;

  const requestDiff = [];
  if (upstream.ok && proxy.ok) {
    for (const key of ['method', 'scheme', 'authority', 'path', 'connect']) {
      if (upstream.request[key] !== proxy.request[key]) {
        requestDiff.push({ field: key, upstream: upstream.request[key], proxy: proxy.request[key] });
      }
    }
    const upstreamHeaders = new Map(upstream.request.headers);
    const proxyHeaders = new Map(proxy.request.headers);
    for (const [name, value] of proxyHeaders) {
      if (!upstreamHeaders.has(name)) {
        requestDiff.push({ field: `header:${name}`, upstream: null, proxy: value });
      } else if (upstreamHeaders.get(name) !== value) {
        requestDiff.push({ field: `header:${name}`, upstream: upstreamHeaders.get(name), proxy: value });
      }
    }
    for (const [name, value] of upstreamHeaders) {
      if (!proxyHeaders.has(name)) {
        requestDiff.push({ field: `header:${name}`, upstream: value, proxy: null });
      }
    }
  }

  return {
    acceptanceMismatch,
    routeMismatch,
    upstreamRoute,
    proxyRoute,
    requestDiff,
    divergent: acceptanceMismatch || routeMismatch || requestDiff.length > 0,
  };
}

function computeActions(upstream, proxy, divergence) {
  const actions = [];

  if (!upstream.ok) {
    actions.push({ action: 'reject', side: 'upstream', reason: upstream.errors.map((e) => e.code) });
  }
  if (!proxy.ok) {
    actions.push({ action: 'reject', side: 'proxy', reason: proxy.errors.map((e) => e.code) });
  }

  // Proxy forwards what the upstream rejects: classic desync/smuggling surface.
  if (proxy.ok && !upstream.ok) {
    actions.push({
      action: 'alert',
      kind: 'request-smuggling-risk',
      reason: 'proxy accepts and forwards a request the upstream rejects',
      upstreamErrors: upstream.errors.map((e) => e.code),
    });
  }

  if (divergence.routeMismatch) {
    actions.push({
      action: 'alert',
      kind: 'route-divergence',
      reason: `proxy routes to "${divergence.proxyRoute}" but upstream routes to "${divergence.upstreamRoute}"`,
    });
  }

  const authorityDiff = divergence.requestDiff.find((d) => d.field === 'authority');
  if (authorityDiff) {
    actions.push({
      action: 'alert',
      kind: 'authority-confusion',
      reason: `authority differs after normalization: proxy="${authorityDiff.proxy}" upstream="${authorityDiff.upstream}"`,
    });
  }

  if (proxy.stripped.length > 0) {
    actions.push({ action: 'strip', side: 'proxy', fields: [...new Set(proxy.stripped)] });
  }

  if (actions.length === 0) {
    actions.push({ action: 'allow', reason: 'proxy and upstream agree on the normalized request' });
  }

  return actions;
}

module.exports = { validateRequest };
