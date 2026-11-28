'use strict';

// RFC 9113 section 8.2.2: connection-specific header fields are malformed in HTTP/2.
const HOP_BY_HOP = new Set([
  'connection',
  'keep-alive',
  'proxy-connection',
  'transfer-encoding',
  'upgrade',
]);

const PSEUDO_HEADERS = new Set([':method', ':scheme', ':authority', ':path', ':status', ':protocol']);

// Request pseudo-headers only; :status is response-only.
const REQUEST_PSEUDO_HEADERS = new Set([':method', ':scheme', ':authority', ':path', ':protocol']);

const DEFAULT_MAX_HEADER_LIST_SIZE = 8192;

function isPseudoHeader(name) {
  return name.startsWith(':');
}

function hasUpperCase(name) {
  return /[A-Z]/.test(name);
}

// RFC 9113 section 8.2: the size of a field is name + value + 32 bytes of overhead.
function headerListSize(headers) {
  let size = 0;
  for (const [name, value] of headers) {
    size += name.length + value.length + 32;
  }
  return size;
}

// Parse tokens listed in a Connection header value (comma separated).
function connectionTokens(headers) {
  const tokens = new Set();
  for (const [name, value] of headers) {
    if (name.toLowerCase() === 'connection') {
      for (const token of value.split(',')) {
        const trimmed = token.trim().toLowerCase();
        if (trimmed) tokens.add(trimmed);
      }
    }
  }
  return tokens;
}

module.exports = {
  HOP_BY_HOP,
  PSEUDO_HEADERS,
  REQUEST_PSEUDO_HEADERS,
  DEFAULT_MAX_HEADER_LIST_SIZE,
  isPseudoHeader,
  hasUpperCase,
  headerListSize,
  connectionTokens,
};
