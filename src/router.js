'use strict';

// Route matching against the final (normalized) request.
// rules: [{ name, host?, hostSuffix?, pathPrefix?, methods? }]
// First matching rule wins; returns the rule name or null.
function matchRoute(request, rules) {
  if (!request) return null;
  for (const rule of rules ?? []) {
    if (rule.host !== undefined && rule.host !== request.authority) continue;
    if (rule.hostSuffix !== undefined) {
      const authority = request.authority ?? '';
      if (!authority.endsWith(rule.hostSuffix)) continue;
    }
    if (rule.pathPrefix !== undefined) {
      const path = request.path ?? '';
      if (!path.startsWith(rule.pathPrefix)) continue;
    }
    if (rule.methods !== undefined && !rule.methods.includes(request.method)) continue;
    return rule.name;
  }
  return null;
}

module.exports = { matchRoute };
