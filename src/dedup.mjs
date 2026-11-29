const SHA256_ANY_RE = /^[a-fA-F0-9]{64}$/;

function parseBrowserInput(raw) {
  const text = String(raw ?? "").trim();
  if (!text) return { ok: false, error: "Browser Pixel input is empty." };

  // 1. JSON browser object
  if (text.startsWith("{")) {
    try {
      const obj = JSON.parse(text);
      return {
        ok: true,
        source: "json",
        eventName: obj.event_name ?? obj.eventName ?? obj.ev ?? null,
        eventId: obj.event_id ?? obj.eventID ?? obj.eid ?? null,
        eventTimeSec: typeof obj.event_time === "number" ? obj.event_time : null,
        fbp: obj.fbp ?? obj.user_data?.fbp ?? null,
        externalId: obj.external_id ?? obj.user_data?.external_id ?? null,
        thirdArgEventIdBug: false,
      };
    } catch (err) {
      return { ok: false, error: `Invalid browser JSON: ${err.message}` };
    }
  }

  // 2. facebook.com/tr? pixel beacon URL
  const trMatch = text.match(/https?:\/\/(?:www\.)?facebook\.com\/tr\?[^\s'"`]+/i);
  if (trMatch) {
    try {
      const u = new URL(trMatch[0]);
      const tsMs = u.searchParams.get("ts") ? Number(u.searchParams.get("ts")) : null;
      return {
        ok: true,
        source: "pixel_tr_url",
        eventName: u.searchParams.get("ev"),
        eventId: u.searchParams.get("eid"),
        eventTimeSec: Number.isFinite(tsMs) ? Math.floor(tsMs / 1000) : null,
        fbp: u.searchParams.get("fbp"),
        externalId: u.searchParams.get("ud[external_id]") ?? null,
        thirdArgEventIdBug: Boolean(u.searchParams.get("cd[eventID]") || u.searchParams.get("cd[event_id]")),
      };
    } catch {
      // fall through
    }
  }

  // 3. fbq('track' | 'trackCustom', 'EventName', {...}, { eventID: '...' })
  const fbqHeader = text.match(/fbq\s*\(\s*['"](?:track|trackCustom|trackSingle|trackSingleCustom)['"]\s*,\s*(?:['"][^'"]+['"]\s*,\s*)?['"]([^'"]+)['"]/i);
  if (fbqHeader) {
    const eventName = fbqHeader[1];
    // Split rough 3rd vs 4th argument objects
    const objects = [...text.matchAll(/\{[^{}]*\}/g)].map((m) => m[0]);
    const extractId = (objStr) => {
      if (!objStr) return null;
      const m = objStr.match(/['"]?eventID['"]?\s*:\s*['"]([^'"]*)['"]/i) || objStr.match(/['"]?event_id['"]?\s*:\s*['"]([^'"]*)['"]/i);
      return m ? m[1] : null;
    };
    const thirdId = objects.length >= 1 ? extractId(objects[0]) : null;
    const fourthId = objects.length >= 2 ? extractId(objects[1]) : null;
    return {
      ok: true,
      source: "fbq_snippet",
      eventName,
      eventId: fourthId ?? null,
      eventTimeSec: null,
      fbp: null,
      externalId: null,
      thirdArgEventIdBug: Boolean(!fourthId && thirdId),
      thirdArgValue: thirdId,
    };
  }

  return { ok: false, error: "Could not parse browser input. Supply an fbq(...) snippet, a facebook.com/tr? URL, or a JSON object." };
}

function parseServerInput(raw) {
  const text = String(raw ?? "").trim();
  if (!text) return { ok: false, error: "Server CAPI JSON input is empty." };
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (err) {
    return { ok: false, error: `Invalid server CAPI JSON: ${err.message}` };
  }
  const ev = Array.isArray(parsed.data) ? parsed.data[0] : parsed;
  if (!ev || typeof ev !== "object") {
    return { ok: false, error: "Server CAPI JSON must be an event object or { data: [event] }." };
  }
  return {
    ok: true,
    eventName: typeof ev.event_name === "string" ? ev.event_name : null,
    eventId: typeof ev.event_id === "string" ? ev.event_id : null,
    eventTime: typeof ev.event_time === "number" ? ev.event_time : null,
    fbp: typeof ev.user_data?.fbp === "string" ? ev.user_data.fbp : null,
    externalId: typeof ev.user_data?.external_id === "string" ? ev.user_data.external_id : null,
  };
}

export function checkEventIdDedup(browserRaw, serverRaw, options = {}) {
  const nowSec = options.nowSec ?? Math.floor(Date.now() / 1000);
  const issues = [];

  const browser = parseBrowserInput(browserRaw);
  const server = parseServerInput(serverRaw);

  if (!browser.ok) {
    issues.push({ severity: "error", code: "BROWSER_PARSE_ERROR", message: browser.error });
  }
  if (!server.ok) {
    issues.push({ severity: "error", code: "SERVER_PARSE_ERROR", message: server.error });
  }
  if (!browser.ok || !server.ok) {
    return { ok: false, willDeduplicate: false, browser, server, issues };
  }

  if (browser.thirdArgEventIdBug) {
    issues.push({
      severity: "error",
      code: "FBQ_THIRD_ARG_EVENT_ID",
      message: "eventID was placed in the 3rd fbq() argument (custom_data), which sends cd[eventID] instead of eid. Move { eventID } to the 4th fbq() argument.",
    });
  }

  if (!browser.eventId) {
    issues.push({ severity: "error", code: "BROWSER_MISSING_EVENT_ID", message: "Browser Pixel event is missing eventID / eid." });
  }
  if (!server.eventId) {
    issues.push({ severity: "error", code: "SERVER_MISSING_EVENT_ID", message: "Server CAPI event is missing top-level event_id." });
  }
  if (browser.eventId && server.eventId) {
    if (browser.eventId !== server.eventId) {
      if (browser.eventId.trim() === server.eventId.trim()) {
        issues.push({
          severity: "error",
          code: "EVENT_ID_WHITESPACE_MISMATCH",
          message: "event_id differs only by leading/trailing whitespace. Trim both values identically.",
        });
      } else {
        issues.push({
          severity: "error",
          code: "EVENT_ID_MISMATCH",
          message: `Browser eventID ("${browser.eventId}") does not match server event_id ("${server.eventId}"). Meta will double-count this event.`,
        });
      }
    }
  }

  if (!browser.eventName || !server.eventName) {
    issues.push({ severity: "error", code: "MISSING_EVENT_NAME", message: "Both browser and server events must include event_name." });
  } else if (browser.eventName !== server.eventName) {
    issues.push({
      severity: "error",
      code: "EVENT_NAME_MISMATCH",
      message: `Browser event_name ("${browser.eventName}") does not exactly match server event_name ("${server.eventName}"). Meta deduplication is case-sensitive.`,
    });
  }

  if (server.eventTime !== null) {
    if (server.eventTime > 1e11) {
      issues.push({
        severity: "error",
        code: "SERVER_EVENT_TIME_MS",
        message: `Server event_time (${server.eventTime}) is in milliseconds. Meta CAPI requires Unix seconds.`,
      });
    } else {
      const age = nowSec - server.eventTime;
      if (age > 7 * 86400) {
        issues.push({
          severity: "error",
          code: "SERVER_EVENT_TOO_OLD",
          message: "Server event_time is older than Meta's 7-day web acceptance window.",
        });
      }
      if (browser.eventTimeSec !== null) {
        const diffHours = Math.abs(server.eventTime - browser.eventTimeSec) / 3600;
        if (diffHours > 48) {
          issues.push({
            severity: "error",
            code: "DEDUP_WINDOW_EXCEEDED",
            message: `Browser and server timestamps are ${diffHours.toFixed(1)} hours apart, exceeding Meta's 48-hour deduplication window.`,
          });
        }
      }
    }
  }

  if (server.fbp && SHA256_ANY_RE.test(server.fbp.trim())) {
    issues.push({
      severity: "error",
      code: "SERVER_FBP_HASHED",
      message: "Server user_data.fbp appears SHA-256 hashed. Pass fbp raw and unhashed.",
    });
  }

  const errors = issues.filter((i) => i.severity === "error").length;
  const warnings = issues.filter((i) => i.severity === "warning").length;
  return {
    ok: errors === 0,
    willDeduplicate: errors === 0,
    errors,
    warnings,
    browser,
    server,
    issues,
  };
}
