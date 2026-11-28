'use strict';

const {
  HOP_BY_HOP,
  REQUEST_PSEUDO_HEADERS,
  DEFAULT_MAX_HEADER_LIST_SIZE,
  isPseudoHeader,
  hasUpperCase,
  headerListSize,
} = require('./headers');

// Strict upstream normalization following RFC 9113 section 8.2/8.3.
// Any malformed field causes the whole request to be rejected (stream error).
//
// options:
//   maxHeaderListSize      - byte limit for the decoded header list
//   authorityConflict      - 'reject' | 'authority-wins' (default 'reject')
//   allowEmptyRegularValue - tolerate empty values on regular fields (default true)
function normalizeUpstream(headers, options = {}) {
  const maxSize = options.maxHeaderListSize ?? DEFAULT_MAX_HEADER_LIST_SIZE;
  const conflictPolicy = options.authorityConflict ?? 'reject';
  const allowEmptyRegularValue = options.allowEmptyRegularValue ?? true;

  const errors = [];
  const warnings = [];
  const pseudo = new Map();
  const regular = [];
  let regularSeen = false;
  let isConnect = false;

  for (const [rawName, rawValue] of headers) {
    const name = String(rawName);
    const value = String(rawValue ?? '');

    if (hasUpperCase(name)) {
      errors.push({ code: 'UPPERCASE_FIELD_NAME', field: name, message: `field name "${name}" contains uppercase characters` });
      continue;
    }

    if (isPseudoHeader(name)) {
      if (regularSeen) {
        errors.push({ code: 'PSEUDO_AFTER_REGULAR', field: name, message: `pseudo-header "${name}" appears after a regular field` });
        continue;
      }
      if (!REQUEST_PSEUDO_HEADERS.has(name)) {
        errors.push({ code: 'UNKNOWN_PSEUDO_HEADER', field: name, message: `unknown or response-only pseudo-header "${name}"` });
        continue;
      }
      if (pseudo.has(name)) {
        errors.push({ code: 'DUPLICATE_PSEUDO_HEADER', field: name, message: `duplicate pseudo-header "${name}"` });
        continue;
      }
      if (value === '') {
        errors.push({ code: 'EMPTY_PSEUDO_VALUE', field: name, message: `pseudo-header "${name}" has an empty value` });
        continue;
      }
      pseudo.set(name, value);
      continue;
    }

    regularSeen = true;

    if (HOP_BY_HOP.has(name)) {
      errors.push({ code: 'CONNECTION_SPECIFIC_FIELD', field: name, message: `connection-specific field "${name}" is malformed in HTTP/2` });
      continue;
    }
    if (name === 'te' && value.trim().toLowerCase() !== 'trailers') {
      errors.push({ code: 'INVALID_TE', field: name, message: `"te" is only allowed with value "trailers"` });
      continue;
    }
    if (value === '') {
      if (!allowEmptyRegularValue) {
        errors.push({ code: 'EMPTY_FIELD_VALUE', field: name, message: `field "${name}" has an empty value` });
        continue;
      }
      warnings.push({ code: 'EMPTY_FIELD_VALUE', field: name, message: `field "${name}" has an empty value` });
    }
    regular.push([name, value]);
  }

  const method = pseudo.get(':method');
  isConnect = method === 'CONNECT' && !pseudo.has(':protocol');

  if (isConnect) {
    // RFC 9113 section 8.5: CONNECT requests carry only :method and :authority.
    for (const name of [':scheme', ':path']) {
      if (pseudo.has(name)) {
        errors.push({ code: 'CONNECT_FORBIDDEN_PSEUDO', field: name, message: `CONNECT request must not include "${name}"` });
      }
    }
    if (!pseudo.has(':authority')) {
      errors.push({ code: 'MISSING_PSEUDO_HEADER', field: ':authority', message: 'CONNECT request requires ":authority"' });
    }
  } else {
    for (const name of [':method', ':scheme', ':path']) {
      if (!pseudo.has(name)) {
        errors.push({ code: 'MISSING_PSEUDO_HEADER', field: name, message: `missing mandatory pseudo-header "${name}"` });
      }
    }
  }

  // :authority vs host conflict.
  const hostEntry = regular.find(([n]) => n === 'host');
  const authority = pseudo.get(':authority');
  let effectiveAuthority = authority;
  if (authority !== undefined && hostEntry && hostEntry[1] !== authority) {
    if (conflictPolicy === 'reject') {
      errors.push({
        code: 'AUTHORITY_HOST_CONFLICT',
        field: 'host',
        message: `":authority" ("${authority}") conflicts with "host" ("${hostEntry[1]}")`,
      });
    } else {
      warnings.push({
        code: 'AUTHORITY_HOST_CONFLICT',
        field: 'host',
        message: `":authority" wins over conflicting "host" ("${hostEntry[1]}")`,
      });
    }
  } else if (authority === undefined && hostEntry) {
    effectiveAuthority = hostEntry[1];
  }

  const size = headerListSize(headers);
  if (size > maxSize) {
    errors.push({ code: 'HEADER_LIST_TOO_LARGE', message: `header list size ${size} exceeds limit ${maxSize}` });
  }

  const ok = errors.length === 0;
  const request = ok
    ? {
        method: method ?? null,
        scheme: pseudo.get(':scheme') ?? null,
        authority: effectiveAuthority ?? null,
        path: pseudo.get(':path') ?? null,
        connect: isConnect,
        headers: regular,
      }
    : null;

  return { ok, errors, warnings, request, headerListSize: size, maxHeaderListSize: maxSize };
}

module.exports = { normalizeUpstream };
