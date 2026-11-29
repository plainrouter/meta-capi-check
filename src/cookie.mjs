const SHA256_ANY_RE = /^[a-fA-F0-9]{64}$/;

export function buildFbcFromFbclid(fbclid, options = {}) {
  const clean = String(fbclid ?? "").trim();
  const subdomainIndex = Number.isInteger(options.subdomainIndex) ? options.subdomainIndex : 1;
  const creationTimeMs = Number.isFinite(options.creationTimeMs)
    ? Math.trunc(options.creationTimeMs)
    : Date.now();
  const value = `fb.${subdomainIndex}.${creationTimeMs}.${clean}`;
  const maxAge = 90 * 24 * 60 * 60;
  return {
    fbc: value,
    setCookieHeader: `_fbc=${value}; Max-Age=${maxAge}; Path=/; SameSite=Lax; Secure`,
    capiSnippet: { user_data: { fbc: value } },
  };
}

function extractRawInput(raw) {
  const trimmed = String(raw ?? "").trim();
  if (!trimmed) {
    return { kind: "empty", value: "" };
  }

  // Landing URL with ?fbclid=
  if (/^https?:\/\//i.test(trimmed) || trimmed.includes("fbclid=")) {
    try {
      const normalizedUrl = /^https?:\/\//i.test(trimmed) ? trimmed : `https://example.com/?${trimmed.replace(/^\?/, "")}`;
      const u = new URL(normalizedUrl);
      const fbclid = u.searchParams.get("fbclid");
      if (fbclid) {
        return { kind: "fbclid_url", value: fbclid, sourceUrl: trimmed };
      }
    } catch {
      // fall through
    }
  }

  // Cookie or Set-Cookie header
  const fbcMatch = trimmed.match(/(?:^|[;\s])_fbc=([^;\s]+)/i);
  if (fbcMatch) {
    return { kind: "fbc", value: fbcMatch[1].trim() };
  }
  const fbpMatch = trimmed.match(/(?:^|[;\s])_fbp=([^;\s]+)/i);
  if (fbpMatch) {
    return { kind: "fbp", value: fbpMatch[1].trim() };
  }

  if (trimmed.startsWith("fb.") || trimmed.startsWith("FB.")) {
    const parts = trimmed.split(".");
    const tail = parts.slice(3).join(".");
    const kind = /^\d+$/.test(tail) ? "fbp" : "fbc";
    return { kind, value: trimmed };
  }

  if (SHA256_ANY_RE.test(trimmed)) {
    return { kind: "sha256", value: trimmed };
  }

  return { kind: "raw_fbclid", value: trimmed };
}

export function inspectMetaCookie(input, options = {}) {
  const nowMs = options.nowMs ?? Date.now();
  const issues = [];
  const extracted = extractRawInput(input);

  if (extracted.kind === "empty") {
    return {
      ok: false,
      detectedType: "empty",
      value: "",
      segments: null,
      generated: null,
      issues: [{ severity: "error", code: "EMPTY_INPUT", message: "Provide an _fbp, _fbc, Cookie header, raw fbclid, or landing URL." }],
    };
  }

  if (extracted.kind === "sha256") {
    return {
      ok: false,
      detectedType: "sha256_digest",
      value: extracted.value,
      segments: null,
      generated: null,
      issues: [
        {
          severity: "error",
          code: "WRONGLY_HASHED_IDENTIFIER",
          message: "Input looks like a 64-char SHA-256 hash. Never hash _fbp or _fbc; Meta requires both raw and unhashed.",
        },
      ],
    };
  }

  if (extracted.kind === "fbclid_url" || extracted.kind === "raw_fbclid") {
    const fbclid = extracted.value;
    if (fbclid.length >= 12 && fbclid === fbclid.toLowerCase() && /[a-z]/.test(fbclid)) {
      issues.push({
        severity: "warning",
        code: "FBCLID_ALL_LOWERCASE",
        message: "fbclid appears all lowercase. Preserve exact capitalization because fbclid is case-sensitive.",
      });
    }
    const generated = buildFbcFromFbclid(fbclid, {
      subdomainIndex: options.subdomainIndex ?? 1,
      creationTimeMs: options.creationTimeMs ?? nowMs,
    });
    return {
      ok: true,
      detectedType: extracted.kind,
      value: fbclid,
      segments: null,
      generated,
      issues,
    };
  }

  const kind = extracted.kind;
  const val = extracted.value;
  const parts = val.split(".");
  if (parts.length < 4) {
    issues.push({
      severity: "error",
      code: "INVALID_SEGMENT_COUNT",
      message: `Expected 4 dot-separated segments (fb.<subdomainIndex>.<creationTimeMs>.<id>), found ${parts.length}.`,
    });
    return { ok: false, detectedType: kind, value: val, segments: null, generated: null, issues };
  }

  const [prefix, subStr, tsStr, ...rest] = parts;
  const tail = rest.join(".");

  if (prefix !== "fb") {
    issues.push({
      severity: "error",
      code: "INVALID_PREFIX",
      message: `Version prefix must be lowercase "fb" (got "${prefix}").`,
    });
  }

  const subIndex = Number(subStr);
  if (!Number.isInteger(subIndex) || subIndex < 0 || subIndex > 2) {
    issues.push({
      severity: "error",
      code: "INVALID_SUBDOMAIN_INDEX",
      message: `Subdomain index "${subStr}" is out of range. Expected 0 (com), 1 (example.com, server default), or 2 (www.example.com).`,
    });
  }

  const ts = Number(tsStr);
  let createdAtIso = null;
  if (!Number.isFinite(ts) || ts <= 0) {
    issues.push({
      severity: "error",
      code: "INVALID_TIMESTAMP",
      message: `Creation timestamp "${tsStr}" is not a valid positive integer.`,
    });
  } else if (ts < 1e11) {
    issues.push({
      severity: "error",
      code: "TIMESTAMP_IN_SECONDS",
      message: `Creation timestamp (${tsStr}) looks like Unix seconds. Meta requires 13-digit Unix milliseconds.`,
    });
  } else {
    createdAtIso = new Date(ts).toISOString();
    const minMs = Date.UTC(2015, 0, 1);
    if (ts < minMs) {
      issues.push({
        severity: "error",
        code: "TIMESTAMP_TOO_OLD",
        message: `Creation timestamp (${createdAtIso}) is before 2015.`,
      });
    } else if (ts > nowMs + 5 * 60 * 1000) {
      issues.push({
        severity: "error",
        code: "TIMESTAMP_IN_FUTURE",
        message: `Creation timestamp (${createdAtIso}) is more than 5 minutes in the future.`,
      });
    } else if (kind === "fbc" && nowMs - ts > 90 * 24 * 60 * 60 * 1000) {
      issues.push({
        severity: "warning",
        code: "FBC_OLDER_THAN_90_DAYS",
        message: `_fbc timestamp (${createdAtIso}) is older than Meta's 90-day recommended cookie lifespan.`,
      });
    }
  }

  if (kind === "fbp" && !/^\d+$/.test(tail)) {
    issues.push({
      severity: "error",
      code: "FBP_NON_NUMERIC_ID",
      message: `_fbp random identifier segment must be digits only (got "${tail}").`,
    });
  }

  if (kind === "fbc") {
    if (!tail) {
      issues.push({ severity: "error", code: "FBC_EMPTY_FBCLID", message: "Missing fbclid segment in _fbc." });
    } else if (tail.length >= 12 && tail === tail.toLowerCase() && /[a-z]/.test(tail)) {
      issues.push({
        severity: "warning",
        code: "FBC_LOWERCASED_FBCLID",
        message: "The fbclid suffix is all lowercase. Verify .toLowerCase() was not applied to _fbc.",
      });
    }
  }

  const errors = issues.filter((i) => i.severity === "error").length;
  return {
    ok: errors === 0,
    detectedType: kind,
    value: val,
    segments: {
      prefix,
      subdomainIndex: Number.isInteger(subIndex) ? subIndex : null,
      creationTimeMs: Number.isFinite(ts) ? ts : null,
      createdAtIso,
      identifier: tail,
    },
    generated: null,
    issues,
  };
}
