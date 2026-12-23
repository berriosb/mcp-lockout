const BUILTIN_SECRET_KEY_PATTERNS = [
  /secret/i,
  /password/i,
  /passwd/i,
  /api[_-]?key/i,
  /(?:access|refresh|auth|session|bot|github|gitlab|slack|oauth|id|csrf|api|service|user|bearer|signing|encryption)[_-]?token/i,
  /bearer/i,
  /private[_-]?key/i,
  /client[_-]?secret/i,
  /credential/i,
  /signing[_-]?key/i,
  /authorization/i,
  /^(?:set-)?cookie$/i,
  /connection[_-]?string/i,
  /^dsn$/i,
  /^token$/i,
  /^pwd$/i,
];

interface RedactionRule {
  regex: RegExp;
  replacement: string;
}

export const REDACTED = "[REDACTED]";

const SECRET_VALUE_RULES: readonly RedactionRule[] = [
  { regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, replacement: REDACTED },
  { regex: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g, replacement: REDACTED },
  { regex: /\bsk-[A-Za-z0-9_-]{20,}\b/g, replacement: REDACTED },
  { regex: /\bxai-[A-Za-z0-9_-]{20,}\b/g, replacement: REDACTED },
  { regex: /\bgsk_[A-Za-z0-9_-]{20,}\b/g, replacement: REDACTED },
  { regex: /\bhf_[A-Za-z0-9]{20,}\b/g, replacement: REDACTED },
  { regex: /\bwhsec_[A-Za-z0-9_-]{16,}\b/g, replacement: REDACTED },
  { regex: /\bsbp_[A-Za-z0-9]{20,}\b/g, replacement: REDACTED },
  { regex: /\bdop_v1_[A-Za-z0-9]{20,}\b/g, replacement: REDACTED },
  { regex: /\bntn_[A-Za-z0-9]{20,}\b/g, replacement: REDACTED },
  { regex: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g, replacement: REDACTED },
  { regex: /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g, replacement: REDACTED },
  { regex: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g, replacement: REDACTED },
  { regex: /\bglpat-[A-Za-z0-9_-]{20,}\b/g, replacement: REDACTED },
  { regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, replacement: REDACTED },
  { regex: /\bAIza[0-9A-Za-z_-]{30,}\b/g, replacement: REDACTED },
  { regex: /\bnpm_[A-Za-z0-9]{30,}\b/g, replacement: REDACTED },
  { regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, replacement: REDACTED },
  { regex: /\bBearer\s+[A-Za-z0-9._-]{20,}\b/gi, replacement: REDACTED },
  { regex: /\bBasic\s+[A-Za-z0-9+/=]{16,}\b/gi, replacement: REDACTED },
  { regex: /\bxox[baprs]-[A-Za-z0-9-]{16,}\b/g, replacement: REDACTED },
  // Inline credentials in database/service URLs: postgres://user:pass@host -> postgres://user:[REDACTED]@host
  {
    regex: /((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp):\/\/[^:\s/@]+:)([^@\s/]+)(@)/gi,
    replacement: `$1${REDACTED}$3`,
  },
];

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
    if (Array.isArray(v)) {
      v.forEach((item, idx) => {
        if (item && typeof item === "object" && !Array.isArray(item)) {
          hits.push(
            ...findSecretArgKeys(item as Record<string, unknown>, extraKeys, `${full}[${idx}]`),
          );
        }
      });
    } else if (v && typeof v === "object") {
      hits.push(...findSecretArgKeys(v as Record<string, unknown>, extraKeys, full));
    }
  }
  return hits;
}

export function redactString(input: string): string {
  let out = input;
  for (const rule of SECRET_VALUE_RULES) {
    rule.regex.lastIndex = 0;
    out = out.replace(rule.regex, rule.replacement);
  }
  return out;
}

export function redactValue(
  value: unknown,
  extraKeys: readonly string[] = [],
  seen: WeakSet<object> = new WeakSet(),
): unknown {
  if (typeof value === "string") {
    return redactString(value);
  }
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (seen.has(value)) {
    return "[CIRCULAR]";
  }
  seen.add(value);
  if (Array.isArray(value)) {
    return value.map((item) => redactValue(item, extraKeys, seen));
  }
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (isSecretKeyName(k, extraKeys)) {
      out[k] = REDACTED;
    } else {
      out[k] = redactValue(v, extraKeys, seen);
    }
  }
  return out;
}
