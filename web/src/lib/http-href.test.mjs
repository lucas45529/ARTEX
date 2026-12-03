import assert from "node:assert/strict";
import test from "node:test";
import { httpHref, isRemoteMediaSrc } from "./http-href.ts";

test("httpHref allows http and https", () => {
  assert.equal(httpHref("https://example.com/a"), "https://example.com/a");
  assert.equal(httpHref("http://192.0.2.1:8080/x"), "http://192.0.2.1:8080/x");
  assert.equal(httpHref("  https://example.com/a  "), "https://example.com/a");
});

test("httpHref refuses javascript, data, and junk", () => {
  assert.equal(httpHref("javascript:alert(1)"), undefined);
  assert.equal(httpHref("JAVASCRIPT:alert(1)"), undefined);
  assert.equal(httpHref("data:text/html,x"), undefined);
  assert.equal(httpHref("vbscript:x"), undefined);
  assert.equal(httpHref("/relative"), undefined);
  assert.equal(httpHref(""), undefined);
  assert.equal(httpHref(null), undefined);
});

test("isRemoteMediaSrc classifies external vs local/inline sources", () => {
  assert.equal(isRemoteMediaSrc("https://evil.test/px.png"), true);
  assert.equal(isRemoteMediaSrc("http://evil.test/px.png"), true);
  assert.equal(isRemoteMediaSrc(" //evil.test/px.png"), true);
  assert.equal(isRemoteMediaSrc("https:\u0000//evil.test/px.png"), true);
  assert.equal(isRemoteMediaSrc("data:image/png;base64,AAA"), false);
  assert.equal(isRemoteMediaSrc("blob:https://artex.test/123"), false);
  assert.equal(isRemoteMediaSrc("/logo.png"), false);
  assert.equal(isRemoteMediaSrc("./img.png"), false);
  assert.equal(isRemoteMediaSrc("../img.png"), false);
  assert.equal(isRemoteMediaSrc(""), false);
  assert.equal(isRemoteMediaSrc(null), false);
});
