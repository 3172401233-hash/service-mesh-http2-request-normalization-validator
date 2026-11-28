'use strict';

const {
  HOP_BY_HOP,
  DEFAULT_MAX_HEADER_LIST_SIZE,
  isPseudoHeader,
  headerListSize,
  connectionTokens,
} = require('./headers');

// Lenient proxy-side normalization: folds case, collapses duplicates,
// strips hop-by-hop fields and rewrites :authority before forwarding.
//
// options:
//   maxHeaderListSize - proxy's own (often larger) header list limit
//   duplicatePolicy   - 'first' | 'last' | 'join' (default 'first')
//   stripHopByHop     - drop connection-specific fields (default true)
//   authoritySource   - 'authority' | 'host' (default 'authority')
//   dropEmptyValues   - drop regular fields with empty values (default false)
function normalizeProxy(headers, options = {}) {
  const maxSize = options.maxHeaderListSize ?? DEFAULT_MAX_HEADER_LIST_SIZE * 2;
  const duplicatePolicy = options.duplicatePolicy ?? 'first';
  const stripHopByHop = options.stripHopByHop ?? true;
  const authoritySource = options.authoritySource ?? 'authority';
  const dropEmptyValues = options.dropEmptyValues ?? false;

  const errors = [];
  const warnings = [];
  const stripped = [];

  // Step 1: fold case. The proxy accepts uppercase names the upstream rejects.
  const folded = headers.map(([name, value]) => [String(name).toLowerCase(), String(value ?? '')]);

  // Step 2: strip hop-by-hop fields, including those named by Connection.
  const connTokens = connectionTokens(folded);
  const afterStrip = folded.filter(([name]) => {
    if (stripHopByHop && (HOP_BY_HOP.has(name) || name === 'te' || connTokens.has(name))) {
      stripped.push(name);
      return false;
    }
    return true;
  });

  // Step 3: collapse duplicates per policy. Pseudo-headers are reordered to the front.
  const merged = new Map();
  for (const [name, value] of afterStrip) {
    if (dropEmptyValues && !isPseudoHeader(name) && value === '') {
      stripped.push(name);
      continue;
    }
    if (!merged.has(name)) {
      merged.set(name, value);
      continue;
    }
    const prev = merged.get(name);
    if (duplicatePolicy === 'last') merged.set(name, value);
    else if (duplicatePolicy === 'join') merged.set(name, `${prev}, ${value}`);
    // 'first': keep existing value
  }

  // Step 4: resolve authority from the configured source.
  const authority = merged.get(':authority');
  const host = merged.get('host');
  if (authoritySource === 'host' && host !== undefined) {
    if (authority !== undefined && authority !== host) {
      warnings.push({ code: 'AUTHORITY_REWRITTEN', message: `":authority" ("${authority}") rewritten from "host" ("${host}")` });
    }
    merged.set(':authority', host);
  } else if (authority === undefined && host !== undefined) {
    merged.set(':authority', host);
  }

  const forwarded = [...merged.entries()].sort((a, b) => {
    const ap = isPseudoHeader(a[0]) ? 0 : 1;
    const bp = isPseudoHeader(b[0]) ? 0 : 1;
    return ap - bp;
  });

  const size = headerListSize(headers);
  if (size > maxSize) {
    errors.push({ code: 'HEADER_LIST_TOO_LARGE', message: `header list size ${size} exceeds proxy limit ${maxSize}` });
  }

  const ok = errors.length === 0;
  const method = merged.get(':method');
  const request = ok
    ? {
        method: method ?? null,
        scheme: merged.get(':scheme') ?? null,
        authority: merged.get(':authority') ?? null,
        path: merged.get(':path') ?? null,
        connect: method === 'CONNECT' && !merged.has(':protocol'),
        headers: forwarded.filter(([name]) => !isPseudoHeader(name)),
      }
    : null;

  return { ok, errors, warnings, stripped, request, forwarded, headerListSize: size, maxHeaderListSize: maxSize };
}

module.exports = { normalizeProxy };
