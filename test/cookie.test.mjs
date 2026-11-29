import test from "node:test";
import assert from "node:assert/strict";
import { inspectMetaCookie, buildFbcFromFbclid } from "../src/cookie.mjs";

test("parses valid _fbp and _fbc cookies cleanly", () => {
  const nowMs = 1795900000000;
  const fbp = inspectMetaCookie("_fbp=fb.1.1795800000000.1834267592", { nowMs });
  assert.equal(fbp.ok, true);
  assert.equal(fbp.detectedType, "fbp");
  assert.equal(fbp.segments.subdomainIndex, 1);

  const fbc = inspectMetaCookie("fb.1.1795800000000.IwAR0AbCdEf123456", { nowMs });
  assert.equal(fbc.ok, true);
  assert.equal(fbc.detectedType, "fbc");
  assert.equal(fbc.issues.length, 0);
});

test("flags hashed cookies, Unix-seconds timestamps, and lowercased fbclid", () => {
  const hashed = inspectMetaCookie("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  assert.equal(hashed.ok, false);
  assert.equal(hashed.issues[0].code, "WRONGLY_HASHED_IDENTIFIER");

  const secs = inspectMetaCookie("fb.1.1795800000.IwAR0AbCdEf123456");
  assert.equal(secs.ok, false);
  assert.ok(secs.issues.some((i) => i.code === "TIMESTAMP_IN_SECONDS"));

  const lower = inspectMetaCookie("fb.1.1795800000000.iwar0abcdef123456", { nowMs: 1795900000000 });
  assert.equal(lower.ok, true);
  assert.ok(lower.issues.some((i) => i.code === "FBC_LOWERCASED_FBCLID"));
});

test("converts landing URL with ?fbclid= into formatted _fbc and Set-Cookie header", () => {
  const res = inspectMetaCookie("https://store.example.com/checkout?fbclid=IwAR0MixedCase999", {
    creationTimeMs: 1795800000000,
    subdomainIndex: 1,
  });
  assert.equal(res.ok, true);
  assert.equal(res.detectedType, "fbclid_url");
  assert.equal(res.generated.fbc, "fb.1.1795800000000.IwAR0MixedCase999");
  assert.ok(res.generated.setCookieHeader.includes("SameSite=Lax; Secure"));
  assert.equal(buildFbcFromFbclid("AbC", { creationTimeMs: 1795800000000 }).fbc, "fb.1.1795800000000.AbC");
});
