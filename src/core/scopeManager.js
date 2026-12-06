import net from 'node:net';

function patternToRegex(pattern) {
  const escaped = String(pattern || '')
    .trim()
    .toLowerCase()
    .replace(/[.+?^${}()|[\]\\]/g, '\\$&')
    .replace(/\*/g, '[^.]+(?:\\.[^.]+)*');
  return new RegExp(`^${escaped}$`, 'i');
}

/**
 * Parses HackerOne/Bugcrowd scope expressions (comma or newline separated).
 * Prefix a rule with "!" or "-" to explicitly mark it Out-Of-Scope.
 * Example: "*.example.com, !staging.example.com"
 * @param {string | string[]} rawScope
 */
export function parseScopeSpec(rawScope) {
  const tokens = Array.isArray(rawScope)
    ? rawScope.flatMap((s) => String(s || '').split(/[\r\n,]+/))
    : String(rawScope || '').split(/[\r\n,]+/);

  const allow = [];
  const deny = [];

  for (const raw of tokens) {
    let token = raw.trim();
    if (!token || token.startsWith('#')) continue;

    let isDeny = false;
    if (token.startsWith('!') || token.startsWith('-')) {
      isDeny = true;
      token = token.slice(1).trim();
    }

    // Extract hostname if full URL provided
    if (/^https?:\/\//i.test(token)) {
      try {
        token = new URL(token).hostname;
      } catch {
        // keep token
      }
    } else {
      token = token.split('/')[0].replace(/:\d+$/, '');
    }

    if (!token) continue;
    if (isDeny) deny.push(token.toLowerCase());
    else allow.push(token.toLowerCase());
  }

  return { allow, deny };
}

/**
 * Validates whether a target hostname complies with an authorized Bug Bounty scope specification.
 * Local loopback targets (127.0.0.1 / ::1 / localhost) are always permitted for safe local Practice Lab use.
 * @param {string} hostname
 * @param {string | string[] | { allow?: string[], deny?: string[] }} scopeInput
 */
export function evaluateTargetScope(hostname, scopeInput) {
  const host = String(hostname || '').trim().toLowerCase().replace(/\.$/, '');
  if (!host) {
    return { allowed: false, reason: 'Empty hostname' };
  }

  // Practice Lab on loopback is always permitted safely
  if (host === 'localhost' || host === '127.0.0.1' || host === '::1' || net.isIPv4(host) && host.startsWith('127.')) {
    return { allowed: true, reason: 'Localhost Practice Lab target', matchedRule: 'localhost' };
  }

  const spec =
    scopeInput && typeof scopeInput === 'object' && !Array.isArray(scopeInput)
      ? { allow: scopeInput.allow || [], deny: scopeInput.deny || [] }
      : parseScopeSpec(scopeInput);

  if (spec.allow.length === 0 && spec.deny.length === 0) {
    return { allowed: true, reason: 'No explicit scope restriction configured' };
  }

  for (const rule of spec.deny) {
    if (patternToRegex(rule).test(host)) {
      return {
        allowed: false,
        reason: `Host "${host}" matches Out-Of-Scope exclusion rule "!${rule}".`,
        matchedRule: `!${rule}`,
      };
    }
  }

  if (spec.allow.length === 0) {
    return { allowed: true, reason: 'No explicit allowlist restriction' };
  }

  for (const rule of spec.allow) {
    if (patternToRegex(rule).test(host)) {
      return {
        allowed: true,
        reason: `Host "${host}" is in authorized scope ("${rule}").`,
        matchedRule: rule,
      };
    }
  }

  return {
    allowed: false,
    reason: `Host "${host}" is NOT in authorized scope (${spec.allow.join(', ')}). Bugcrowd/HackerOne reject un-listed targets.`,
    matchedRule: null,
  };
}
