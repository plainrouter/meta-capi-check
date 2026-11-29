# meta-capi-check

Zero-dependency local CLI and Node.js library for catching Meta Conversions API (CAPI) payload bugs, `_fbp`/`_fbc` cookie formatting mistakes, and Meta Pixel vs. CAPI `event_id` deduplication failures before they hit production.

Runs **100% locally** using Node's built-in `node:crypto` with zero outbound network requests.

## Quick Start

### 1. Validate a Meta CAPI JSON payload

```bash
npx meta-capi-check payload.json
# or from stdin in CI
cat payload.json | npx meta-capi-check - --json
# preview normalized & SHA-256 hashed user_data locally
npx meta-capi-check payload.json --normalize
```

### 2. Debug `_fbp`, `_fbc`, or convert `?fbclid=...`

```bash
npx meta-capi-check cookie "_fbc=fb.1.1795800000000.IwAR0AbCdEf123456"
npx meta-capi-check cookie "https://store.example.com/?fbclid=IwAR0AbCdEf123456"
```

### 3. Check Meta Pixel + CAPI `event_id` deduplication

```bash
npx meta-capi-check dedup browser-pixel.txt server-capi.json
npx meta-capi-check dedup "fbq('track', 'Purchase', { value: 49 }, { eventID: 'ord_1' })" server-capi.json --json
```

## What It Catches

- **Must-hash vs. do-not-hash mixups:** Flags unhashed PII (`em`, `ph`, `fn`, `ln`, `ge`, `db`, `ct`, `st`, `zp`, `country`, `external_id`), uppercase hex digests, and accidentally SHA-256 hashed browser/network keys (`fbp`, `fbc`, `client_ip_address`, `client_user_agent`, and 9 other Meta do-not-hash fields).
- **Hashed placeholders:** Detects SHA-256 hashes of `""`, `"null"`, `"undefined"`, `"none"`, and `"n/a"`.
- **`_fbp` and `_fbc` format bugs:** Checks `fb.<subdomain_index>.<creation_time_ms>.<id/fbclid>`, catches Unix seconds instead of milliseconds in segment 3, catches raw `?fbclid=...` values, and warns on lowercased `fbclid` suffixes.
- **Pixel + CAPI deduplication bugs:** Catches `eventID` placed inside the 3rd `fbq()` argument instead of the 4th, case-sensitive `event_name` mismatches (`purchase` vs `Purchase`), 48-hour receipt window violations, and hashed `fbp`.
- **`event_time` and revenue bugs:** Catches JavaScript millisecond timestamps (`Date.now()`), events older than 7 days (Meta subcode `2804019`), `test_event_code` nested inside `data[]`, formatted currency strings (`"$49.00"`), and non-ISO-4217 currency codes.

## Programmatic Usage

```js
import {
  validateCapiPayload,
  normalizeAndHashUserData,
  inspectMetaCookie,
  checkEventIdDedup,
} from "meta-capi-check";

const result = validateCapiPayload(payload);
const cookie = inspectMetaCookie("https://example.com/?fbclid=IwAR0AbCdEf123");
const dedup = checkEventIdDedup(
  "fbq('track', 'Purchase', { value: 49 }, { eventID: 'ord_1' })",
  JSON.stringify(payload)
);
```

## Free Browser Tools & Reference Guides

Maintained by [Plainrouter](https://plainrouter.com):

- All free browser-local Meta CAPI tools: [plainrouter.com/tools](https://plainrouter.com/tools)
- Meta CAPI Payload Validator & SHA-256 Tool: [plainrouter.com/tools/meta-capi-validator](https://plainrouter.com/tools/meta-capi-validator)
- `fbp`, `fbc` & `fbclid` Debugger Tool: [plainrouter.com/tools/fbp-fbc-debugger](https://plainrouter.com/tools/fbp-fbc-debugger)
- Meta Pixel & CAPI Dedup Checker: [plainrouter.com/tools/event-id-dedup-checker](https://plainrouter.com/tools/event-id-dedup-checker)
- Error code lookup (`100`, `190`, `2635`, `2804050`): [plainrouter.com/library/meta-capi-http-400-error-codes](https://plainrouter.com/library/meta-capi-http-400-error-codes)
- Cookie & click-ID rules (`_fbp`, `_fbc`, `fbclid`): [plainrouter.com/library/fbp-fbc](https://plainrouter.com/library/fbp-fbc)

## License

MIT
