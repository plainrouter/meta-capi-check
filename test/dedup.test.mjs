import test from "node:test";
import assert from "node:assert/strict";
import { checkEventIdDedup } from "../src/dedup.mjs";

const NOW = 1795900000;

test("valid matching fbq 4th-arg eventID and server CAPI Purchase passes deduplication", () => {
  const browser = `fbq('track', 'Purchase', { value: 49.0, currency: 'USD' }, { eventID: 'order_1042' });`;
  const server = JSON.stringify({
    data: [{ event_name: "Purchase", event_time: NOW - 30, event_id: "order_1042", user_data: { fbp: "fb.1.1795800000000.12345" } }],
  });
  const res = checkEventIdDedup(browser, server, { nowSec: NOW });
  assert.equal(res.ok, true);
  assert.equal(res.willDeduplicate, true);
});

test("catches 3rd-arg fbq eventID bug, event_name case mismatch, and hashed fbp", () => {
  const browser = `fbq('track', 'Purchase', { value: 49.0, eventID: 'order_1042' });`;
  const server = JSON.stringify({
    data: [
      {
        event_name: "purchase",
        event_time: (NOW - 10) * 1000,
        event_id: "order_1042",
        user_data: { fbp: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" },
      },
    ],
  });
  const res = checkEventIdDedup(browser, server, { nowSec: NOW });
  assert.equal(res.ok, false);
  const codes = new Set(res.issues.map((i) => i.code));
  assert.ok(codes.has("FBQ_THIRD_ARG_EVENT_ID"));
  assert.ok(codes.has("EVENT_NAME_MISMATCH"));
  assert.ok(codes.has("SERVER_EVENT_TIME_MS"));
  assert.ok(codes.has("SERVER_FBP_HASHED"));
});

test("catches 48-hour receipt window exceeded on /tr? beacon URL", () => {
  const browserTsMs = (NOW - 50 * 3600) * 1000;
  const browser = `https://www.facebook.com/tr?id=123456&ev=Purchase&eid=ord_9&ts=${browserTsMs}`;
  const server = JSON.stringify({ data: [{ event_name: "Purchase", event_time: NOW - 60, event_id: "ord_9" }] });
  const res = checkEventIdDedup(browser, server, { nowSec: NOW });
  assert.equal(res.ok, false);
  assert.ok(res.issues.some((i) => i.code === "DEDUP_WINDOW_EXCEEDED"));
});
