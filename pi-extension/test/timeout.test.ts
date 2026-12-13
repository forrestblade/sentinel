import { after, describe, it } from "node:test";
import assert from "node:assert/strict";

import { fakePi, fakeSentinel, healthyRoute } from "./harness.ts";

// Read at import time by the extension.
process.env.SENTINEL_URL = "http://127.0.0.1:9";
process.env.SENTINEL_TIMEOUT_MS = "100";
// Never start a real server from the tests.
process.env.SENTINEL_COMMAND = "/nonexistent/sentinel-for-tests";
const { default: extension } = await import("../index.ts");

const healthy = healthyRoute();
let hang = new Set<string>();
const server = fakeSentinel((call) => (hang.has(call.path) ? "hang" : healthy(call)));
after(() => server.restore());

function load() {
  const pi = fakePi();
  extension(pi.pi);
  return pi;
}

describe("a server that accepts but never answers", { timeout: 5000 }, () => {
  it("does not hold up a tool call: the gate times out and the call is allowed", async () => {
    hang = new Set(["/gate"]);
    const pi = load();
    const started = Date.now();
    const result = await pi.emit("tool_call", { toolName: "write", input: {}, toolCallId: "1" });
    assert.equal(result, undefined);
    assert.ok(Date.now() - started < 2000);
    assert.match(pi.notes[0]?.message ?? "", /fail-open/);
  });

  it("does not hold up a tool result", async () => {
    hang = new Set(["/receipt", "/health", "/state"]);
    const pi = load();
    await pi.emit("tool_result", { toolName: "read", input: {}, toolCallId: "1", content: [], isError: false });
  });

  it("does not hold up session start", async () => {
    hang = new Set(["/health", "/state", "/session"]);
    const pi = load();
    // /health hangs, so the extension takes the server for down and tries to start it.
    await pi.emit("session_start", { reason: "startup" });
    await pi.emit("session_shutdown", { reason: "quit" });
  });
});
