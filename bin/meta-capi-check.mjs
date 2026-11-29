#!/usr/bin/env node
import fs from "node:fs";
import { validateCapiPayload, normalizeAndHashUserData } from "../src/validator.mjs";
import { inspectMetaCookie } from "../src/cookie.mjs";
import { checkEventIdDedup } from "../src/dedup.mjs";

function printHelp() {
  console.log(`meta-capi-check - Local Meta Conversions API (CAPI), _fbp/_fbc, and deduplication CLI

Usage:
  meta-capi-check <payload.json | -> [--json] [--normalize]
  meta-capi-check validate <payload.json | -> [--json] [--normalize]
  meta-capi-check cookie <value-or-url> [--json] [--subdomain-index=1]
  meta-capi-check dedup <browser-file> <server-file> [--json]

Options:
  --json               Output structured JSON diagnostics
  --normalize          Print normalized & SHA-256 hashed user_data preview (validate)
  --subdomain-index=N  Subdomain index (0, 1, or 2) when building _fbc from fbclid (cookie)
  --help               Show this help message

Runs 100% locally with zero outbound network requests.
Free browser tools: https://plainrouter.com/tools`);
}

async function readStdin() {
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  return Buffer.concat(chunks).toString("utf8");
}

function readFileOrInline(arg) {
  if (fs.existsSync(arg) && fs.statSync(arg).isFile()) {
    return fs.readFileSync(arg, "utf8");
  }
  return arg;
}

async function runValidate(args) {
  const jsonMode = args.includes("--json");
  const normalizeMode = args.includes("--normalize");
  const target = args.find((a) => !a.startsWith("--") && a !== "-h") || (args.includes("-") ? "-" : null);

  if (!target) {
    printHelp();
    process.exit(1);
  }

  const raw = target === "-" ? await readStdin() : fs.readFileSync(target, "utf8");
  let payload;
  try {
    payload = JSON.parse(raw);
  } catch (err) {
    console.error(`Invalid JSON: ${err.message}`);
    process.exit(1);
  }

  if (normalizeMode) {
    const events = Array.isArray(payload.data) ? payload.data : [payload];
    const normalized = {
      ...payload,
      data: events.map((ev) => ({
        ...ev,
        user_data: normalizeAndHashUserData(ev.user_data),
      })),
    };
    console.log(JSON.stringify(normalized, null, 2));
    process.exit(0);
  }

  const result = validateCapiPayload(payload);
  if (jsonMode) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    const status = result.ok ? "PASS" : "FAIL";
    console.log(`${status}: ${result.eventCount} event(s), ${result.errors} error(s), ${result.warnings} warning(s)`);
    for (const issue of result.issues) {
      console.log(`  [${issue.severity.toUpperCase()}] ${issue.code} (${issue.path}): ${issue.message}`);
    }
  }
  process.exit(result.ok ? 0 : 1);
}

async function runCookie(args) {
  const jsonMode = args.includes("--json");
  const subArg = args.find((a) => a.startsWith("--subdomain-index="));
  const subdomainIndex = subArg ? Number(subArg.split("=")[1]) : 1;
  const positional = args.filter((a) => !a.startsWith("--"));
  const input = positional[0] === "-" ? await readStdin() : positional[0];
  if (!input) {
    console.error("Usage: meta-capi-check cookie <value-or-url> [--json] [--subdomain-index=1]");
    process.exit(1);
  }

  const result = inspectMetaCookie(input, { subdomainIndex });
  if (jsonMode) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    const status = result.ok ? "PASS" : "FAIL";
    console.log(`${status} [${result.detectedType}]: ${result.value}`);
    if (result.segments?.createdAtIso) {
      console.log(`  created: ${result.segments.createdAtIso} (subdomainIndex=${result.segments.subdomainIndex})`);
    }
    if (result.generated) {
      console.log(`  _fbc:        ${result.generated.fbc}`);
      console.log(`  Set-Cookie:  ${result.generated.setCookieHeader}`);
    }
    for (const issue of result.issues) {
      console.log(`  [${issue.severity.toUpperCase()}] ${issue.code}: ${issue.message}`);
    }
  }
  process.exit(result.ok ? 0 : 1);
}

async function runDedup(args) {
  const jsonMode = args.includes("--json");
  const positional = args.filter((a) => !a.startsWith("--"));
  if (positional.length < 2) {
    console.error("Usage: meta-capi-check dedup <browser-file-or-snippet> <server-capi.json> [--json]");
    process.exit(1);
  }
  const browserRaw = readFileOrInline(positional[0]);
  const serverRaw = readFileOrInline(positional[1]);
  const result = checkEventIdDedup(browserRaw, serverRaw);
  if (jsonMode) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    const status = result.willDeduplicate ? "PASS (will deduplicate)" : "FAIL (risk of double-counting)";
    console.log(`${status}: ${result.errors ?? 0} error(s), ${result.warnings ?? 0} warning(s)`);
    for (const issue of result.issues) {
      console.log(`  [${issue.severity.toUpperCase()}] ${issue.code}: ${issue.message}`);
    }
  }
  process.exit(result.ok ? 0 : 1);
}

async function main() {
  const args = process.argv.slice(2);
  if (args.length === 0 || args.includes("--help") || args.includes("-h")) {
    printHelp();
    process.exit(0);
  }

  const sub = args[0];
  if (sub === "validate") return runValidate(args.slice(1));
  if (sub === "cookie") return runCookie(args.slice(1));
  if (sub === "dedup") return runDedup(args.slice(1));
  return runValidate(args);
}

main().catch((err) => {
  console.error(err.message);
  process.exit(1);
});
