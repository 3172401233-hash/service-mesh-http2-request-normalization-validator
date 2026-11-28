'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');

const { normalizeUpstream } = require('../src/upstream');
const { normalizeProxy } = require('../src/proxy');
const { validateRequest } = require('../src/validate');
const { headerListSize } = require('../src/headers');

const BASE = [
  [':method', 'GET'],
  [':scheme', 'https'],
  [':authority', 'api.example.com'],
  [':path', '/v1/users'],
];

const ROUTES = [
  { name: 'users-api', host: 'api.example.com', pathPrefix: '/v1/users' },
  { name: 'admin-api', host: 'admin.example.com', pathPrefix: '/' },
  { name: 'fallback' },
];

test('well-formed request passes both sides and routes identically', () => {
  const report = validateRequest(BASE, { routes: ROUTES });
  assert.equal(report.upstream.ok, true);
  assert.equal(report.proxy.ok, true);
  assert.equal(report.upstream.route, 'users-api');
  assert.equal(report.proxy.route, 'users-api');
  assert.equal(report.divergence.divergent, false);
  assert.deepEqual(report.actions, [
    { action: 'allow', reason: 'proxy and upstream agree on the normalized request' },
  ]);
});

test('duplicate pseudo-header is rejected by upstream but collapsed by proxy', () => {
  const headers = [...BASE, [':path', '/admin']];
  const report = validateRequest(headers, { routes: ROUTES });

  assert.equal(report.upstream.ok, false);
  assert.ok(report.upstream.errors.some((e) => e.code === 'DUPLICATE_PSEUDO_HEADER'));

  // Proxy keeps the first value and forwards a request the upstream rejects.
  assert.equal(report.proxy.ok, true);
  assert.equal(report.proxy.request.path, '/v1/users');
  assert.equal(report.divergence.acceptanceMismatch, true);
  assert.ok(report.actions.some((a) => a.kind === 'request-smuggling-risk'));
});

test('duplicate regular header follows proxy duplicatePolicy', () => {
  const headers = [...BASE, ['x-tenant', 'a'], ['x-tenant', 'b']];

  const first = normalizeProxy(headers, { duplicatePolicy: 'first' });
  assert.deepEqual(first.request.headers.find(([n]) => n === 'x-tenant'), ['x-tenant', 'a']);

  const last = normalizeProxy(headers, { duplicatePolicy: 'last' });
  assert.deepEqual(last.request.headers.find(([n]) => n === 'x-tenant'), ['x-tenant', 'b']);

  const joined = normalizeProxy(headers, { duplicatePolicy: 'join' });
  assert.deepEqual(joined.request.headers.find(([n]) => n === 'x-tenant'), ['x-tenant', 'a, b']);

  // Upstream tolerates duplicate regular fields and keeps both.
  const upstream = normalizeUpstream(headers);
  assert.equal(upstream.ok, true);
  assert.equal(upstream.request.headers.filter(([n]) => n === 'x-tenant').length, 2);
});

test('authority vs host conflict: upstream rejects, proxy rewrites', () => {
  const headers = [
    [':method', 'GET'],
    [':scheme', 'https'],
    [':authority', 'api.example.com'],
    [':path', '/v1/users'],
    ['host', 'admin.example.com'],
  ];
  const report = validateRequest(headers, {
    routes: ROUTES,
    proxy: { authoritySource: 'host' },
  });

  assert.equal(report.upstream.ok, false);
  assert.ok(report.upstream.errors.some((e) => e.code === 'AUTHORITY_HOST_CONFLICT'));

  assert.equal(report.proxy.ok, true);
  assert.equal(report.proxy.request.authority, 'admin.example.com');
  assert.equal(report.proxy.route, 'admin-api');
  assert.ok(report.actions.some((a) => a.kind === 'request-smuggling-risk'));
});

test('authority conflict with authority-wins policy keeps :authority', () => {
  const headers = [...BASE, ['host', 'other.example.com']];
  const upstream = normalizeUpstream(headers, { authorityConflict: 'authority-wins' });
  assert.equal(upstream.ok, true);
  assert.equal(upstream.request.authority, 'api.example.com');
  assert.ok(upstream.warnings.some((w) => w.code === 'AUTHORITY_HOST_CONFLICT'));
});

test('host header supplies authority when :authority is absent', () => {
  const headers = [
    [':method', 'GET'],
    [':scheme', 'https'],
    [':path', '/v1/users'],
    ['host', 'api.example.com'],
  ];
  const report = validateRequest(headers, { routes: ROUTES });
  assert.equal(report.upstream.ok, true);
  assert.equal(report.upstream.request.authority, 'api.example.com');
  assert.equal(report.upstream.route, 'users-api');
  assert.equal(report.proxy.route, 'users-api');
});

test('uppercase field name: upstream rejects, proxy folds case', () => {
  const headers = [...BASE, ['X-Request-Id', 'abc']];
  const report = validateRequest(headers, { routes: ROUTES });

  assert.equal(report.upstream.ok, false);
  assert.ok(report.upstream.errors.some((e) => e.code === 'UPPERCASE_FIELD_NAME'));

  assert.equal(report.proxy.ok, true);
  assert.deepEqual(report.proxy.request.headers.find(([n]) => n === 'x-request-id'), ['x-request-id', 'abc']);
  assert.ok(report.actions.some((a) => a.kind === 'request-smuggling-risk'));
});

test('pseudo-header after regular field is an ordering error', () => {
  const headers = [
    [':method', 'GET'],
    ['x-early', '1'],
    [':scheme', 'https'],
    [':authority', 'api.example.com'],
    [':path', '/v1/users'],
  ];
  const upstream = normalizeUpstream(headers);
  assert.equal(upstream.ok, false);
  assert.ok(upstream.errors.some((e) => e.code === 'PSEUDO_AFTER_REGULAR' && e.field === ':scheme'));
});

test('unknown pseudo-header is rejected', () => {
  const headers = [...BASE, [':evil', 'x']];
  const upstream = normalizeUpstream(headers);
  assert.equal(upstream.ok, false);
  assert.ok(upstream.errors.some((e) => e.code === 'UNKNOWN_PSEUDO_HEADER'));
});

test('hop-by-hop fields: upstream rejects, proxy strips including Connection tokens', () => {
  const headers = [
    ...BASE,
    ['connection', 'x-secret, keep-alive'],
    ['x-secret', 'leak'],
    ['transfer-encoding', 'chunked'],
  ];
  const report = validateRequest(headers, { routes: ROUTES });

  assert.equal(report.upstream.ok, false);
  const codes = report.upstream.errors.map((e) => e.code);
  assert.ok(codes.includes('CONNECTION_SPECIFIC_FIELD'));

  assert.equal(report.proxy.ok, true);
  assert.ok(report.proxy.stripped.includes('connection'));
  assert.ok(report.proxy.stripped.includes('x-secret'));
  assert.ok(report.proxy.stripped.includes('transfer-encoding'));
  assert.equal(report.proxy.request.headers.find(([n]) => n === 'x-secret'), undefined);
  assert.ok(report.actions.some((a) => a.action === 'strip'));
});

test('te is only allowed with value trailers', () => {
  const bad = normalizeUpstream([...BASE, ['te', 'gzip']]);
  assert.ok(bad.errors.some((e) => e.code === 'INVALID_TE'));

  const good = normalizeUpstream([...BASE, ['te', 'trailers']]);
  assert.equal(good.ok, true);
});

test('empty values: pseudo-header rejected, regular field warned', () => {
  const emptyPseudo = normalizeUpstream([
    [':method', 'GET'],
    [':scheme', 'https'],
    [':authority', 'api.example.com'],
    [':path', ''],
  ]);
  assert.ok(emptyPseudo.errors.some((e) => e.code === 'EMPTY_PSEUDO_VALUE'));

  const emptyRegular = normalizeUpstream([...BASE, ['x-empty', '']]);
  assert.equal(emptyRegular.ok, true);
  assert.ok(emptyRegular.warnings.some((w) => w.code === 'EMPTY_FIELD_VALUE'));

  const strict = normalizeUpstream([...BASE, ['x-empty', '']], { allowEmptyRegularValue: false });
  assert.ok(strict.errors.some((e) => e.code === 'EMPTY_FIELD_VALUE'));
});

test('CONNECT requires only :method and :authority', () => {
  const valid = normalizeUpstream([
    [':method', 'CONNECT'],
    [':authority', 'api.example.com:443'],
  ]);
  assert.equal(valid.ok, true);
  assert.equal(valid.request.connect, true);

  const withPath = normalizeUpstream([
    [':method', 'CONNECT'],
    [':authority', 'api.example.com:443'],
    [':scheme', 'https'],
    [':path', '/'],
  ]);
  assert.equal(withPath.ok, false);
  assert.ok(withPath.errors.some((e) => e.code === 'CONNECT_FORBIDDEN_PSEUDO'));

  const noAuthority = normalizeUpstream([[':method', 'CONNECT']]);
  assert.ok(noAuthority.errors.some((e) => e.code === 'MISSING_PSEUDO_HEADER' && e.field === ':authority'));
});

test('header list size limits differ between proxy and upstream', () => {
  const padding = ['x-pad', 'p'.repeat(9000)];
  const headers = [...BASE, padding];
  const size = headerListSize(headers);
  assert.ok(size > 8192);

  const report = validateRequest(headers, {
    upstream: { maxHeaderListSize: 8192 },
    proxy: { maxHeaderListSize: 16384 },
    routes: ROUTES,
  });

  assert.equal(report.upstream.ok, false);
  assert.ok(report.upstream.errors.some((e) => e.code === 'HEADER_LIST_TOO_LARGE'));
  assert.equal(report.proxy.ok, true);
  assert.ok(report.actions.some((a) => a.kind === 'request-smuggling-risk'));

  const bothReject = validateRequest(headers, {
    upstream: { maxHeaderListSize: 8192 },
    proxy: { maxHeaderListSize: 4096 },
  });
  assert.equal(bothReject.upstream.ok, false);
  assert.equal(bothReject.proxy.ok, false);
  assert.ok(bothReject.actions.filter((a) => a.action === 'reject').length === 2);
});

test('route divergence when proxy rewrites authority used for routing', () => {
  const headers = [
    [':method', 'GET'],
    [':scheme', 'https'],
    [':authority', 'api.example.com'],
    [':path', '/v1/users'],
    ['host', 'admin.example.com'],
  ];
  const report = validateRequest(headers, {
    upstream: { authorityConflict: 'authority-wins' },
    proxy: { authoritySource: 'host' },
    routes: ROUTES,
  });

  assert.equal(report.upstream.ok, true);
  assert.equal(report.proxy.ok, true);
  assert.equal(report.upstream.route, 'users-api');
  assert.equal(report.proxy.route, 'admin-api');
  assert.equal(report.divergence.routeMismatch, true);
  assert.ok(report.actions.some((a) => a.kind === 'route-divergence'));
  assert.ok(report.actions.some((a) => a.kind === 'authority-confusion'));
});

test('missing mandatory pseudo-headers are reported', () => {
  const upstream = normalizeUpstream([[':method', 'GET']]);
  const missing = upstream.errors.filter((e) => e.code === 'MISSING_PSEUDO_HEADER').map((e) => e.field);
  assert.deepEqual(missing.sort(), [':path', ':scheme']);
});
