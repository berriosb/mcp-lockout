const BUILTIN_SECRET_KEY_PATTERNS = [
  /secret/i,
  /password/i,
  /passwd/i,
  /api[_-]?key/i,
  /access[_-]?token/i,
  /refresh[_-]?token/i,
  /auth[_-]?token/i,
  /bearer/i,
  /private[_-]?key/i,
  /client[_-]?secret/i,
  /credential/i,
  /signing[_-]?key/i,
  /session[_-]?token/i,
  /^token$/i,
  /^pwd$/i,
];

const SECRET_VALUE_PATTERNS: readonly RegExp[] = [
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
  /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g,
  /\bsk-[A-Za-z0-9_-]{20,}\b/g,
  /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g,
  /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
  /\bglpat-[A-Za-z0-9_-]{20,}\b/g,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  /\bAIza[0-9A-Za-z_-]{30,}\b/g,
  /\bnpm_[A-Za-z0-9]{30,}\b/g,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  /\bBearer\s+[A-Za-z0-9._-]{20,}\b/gi,
  /\bxox[baprs]-[A-Za-z0-9-]{16,}\b/g,
  // Inline credentials in database/service URLs: postgres://user:pass@host -> postgres://user:[REDACTED]@host
  /((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp):\/\/[^:\s/@]+:)([^@\s/]+)(@)/gi,
];

export const REDACTED = "[REDACTED]";

export function isSecretKeyName(key: string, extraKeys: readonly string[] = []): boolean {
  if (extraKeys.some((k) => k.toLowerCase() === key.toLowerCase())) {
    return true;
  }
  return BUILTIN_SECRET_KEY_PATTERNS.some((re) => re.test(key));
}

export function findSecretArgKeys(
  args: Record<string, unknown>,
  extraKeys: readonly string[] = [],
  prefix = "",
): string[] {
  const hits: string[] = [];
  for (const [k, v] of Object.entries(args)) {
    const full = prefix ? `${prefix}.${k}` : k;
    if (isSecretKeyName(k, extraKeys)) {
      hits.push(full);
      continue;
    }
    if (v && typeof v === "object" && !Array.isArray(v)) {
      hits.push(...findSecretArgKeys(v as Record<string, unknown>, extraKeys, full));
    }
  }
  return hits;
}

export function redactString(input: string): string {
  let out = input;
  for (const re of SECRET_VALUE_PATTERNS) {
    re.lastIndex = 0;
    if (re.source.startsWith("((?:postgres")) {
      out = out.replace(re, `$1${REDACTED}$3`);
    } else {
      out = out.replace(re, REDACTED);
    }
  }
  return out;
}

export function redactValue(value: unknown, extraKeys: readonly string[] = []): unknown {
  if (typeof value === "string") {
    return redactString(value);
  }
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactValue(item, extraKeys));
  }
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (isSecretKeyName(k, extraKeys)) {
      out[k] = REDACTED;
    } else {
      out[k] = redactValue(v, extraKeys);
    }
  }
  return out;
}
