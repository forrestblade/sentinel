import { afterEach, describe, it } from "node:test";
import assert from "node:assert/strict";

import { fakePi, fakeSentinel, healthyRoute } from "./harness.ts";

// Read at import time by the extension. Nothing listens on port 9, and fetch is faked anyway.
process.env.SENTINEL_URL = "http://127.0.0.1:9";
const { default: extension } = await import("../index.ts");

function load() {
  const harness = fakePi();
  extension(harness.pi);
  return harness;
}

let server: ReturnType<typeof fakeSentinel> | undefined;
afterEach(() => {
  server?.restore();
  server = undefined;
});

describe("gating", () => {
  it("blocks a call the server denies, with its reason", async () => {
    server = fakeSentinel(healthyRoute({ current: "planning" }, "deny"));
    const pi = load();
    const result = await pi.emit("tool_call", { toolName: "grep", input: {}, toolCallId: "1" });
    assert.deepEqual(result, { block: true, reason: "nope" });
    const gate = server.calls.find((c) => c.path === "/gate");
    assert.equal(gate?.body.tool_name, "grep");
  });

  it("lets an allowed call through", async () => {
    server = fakeSentinel(healthyRoute());
    const pi = load();
    assert.equal(await pi.emit("tool_call", { toolName: "grep", input: {}, toolCallId: "1" }), undefined);
  });

  it("moves to the inferred state before asking the gate", async () => {
    const state = { current: "idle" };
    server = fakeSentinel(healthyRoute(state));
    const pi = load();
    await pi.emit("tool_call", { toolName: "bash", input: { command: "npm test" }, toolCallId: "1" });
    const paths = server.calls.filter((c) => c.method === "POST").map((c) => c.path);
    assert.deepEqual(paths, ["/transition", "/gate"]);
    assert.equal(state.current, "testing");
  });

  it("does not post a transition to the state it is already in", async () => {
    server = fakeSentinel(healthyRoute({ current: "reading" }));
    const pi = load();
    await pi.emit("tool_call", { toolName: "read", input: { path: "x" }, toolCallId: "1" });
    assert.equal(server.calls.some((c) => c.path === "/transition"), false);
  });
});

describe("fail-open", () => {
  it("allows the call and warns once when the server is unreachable", async () => {
    server = fakeSentinel(() => "refuse");
    const pi = load();
    for (const id of ["1", "2"]) {
      const result = await pi.emit("tool_call", { toolName: "bash", input: { command: "rm x" }, toolCallId: id });
      assert.equal(result, undefined);
    }
    assert.equal(pi.notes.filter((n) => n.level === "warning").length, 1);
    assert.match(pi.notes[0].message, /fail-open/);
    assert.equal(pi.status.get("sentinel"), "🛡 off");
  });

  it("allows the call when the gate answers 500", async () => {
    const healthy = healthyRoute();
    server = fakeSentinel((call) => (call.path === "/gate" ? { status: 500 } : healthy(call)));
    const pi = load();
    assert.equal(await pi.emit("tool_call", { toolName: "write", input: {}, toolCallId: "1" }), undefined);
  });

  it("allows the call when the gate answers something that is not JSON", async () => {
    const healthy = healthyRoute();
    server = fakeSentinel((call) => (call.path === "/gate" ? { text: "<html>proxy</html>" } : healthy(call)));
    const pi = load();
    assert.equal(await pi.emit("tool_call", { toolName: "write", input: {}, toolCallId: "1" }), undefined);
  });

  it("allows the call when the transition fails", async () => {
    const healthy = healthyRoute();
    server = fakeSentinel((call) => (call.path === "/transition" ? { status: 400 } : healthy(call)));
    const pi = load();
    assert.equal(await pi.emit("tool_call", { toolName: "edit", input: {}, toolCallId: "1" }), undefined);
    assert.ok(server.calls.some((c) => c.path === "/gate"));
  });

  it("treats a gate answer without a decision as allow", async () => {
    const healthy = healthyRoute();
    server = fakeSentinel((call) => (call.path === "/gate" ? { json: {} } : healthy(call)));
    const pi = load();
    assert.equal(await pi.emit("tool_call", { toolName: "write", input: {}, toolCallId: "1" }), undefined);
  });

  it("swallows a failed receipt", async () => {
    server = fakeSentinel(() => "refuse");
    const pi = load();
    await pi.emit("tool_result", { toolName: "read", input: {}, toolCallId: "1", content: [], isError: false });
  });

  it("agent start and end survive a dead server", async () => {
    server = fakeSentinel(() => "refuse");
    const pi = load();
    await pi.emit("agent_start");
    await pi.emit("agent_end");
    assert.equal(pi.status.get("sentinel"), "🛡 off");
  });

  it("session shutdown survives a dead server and clears the status", async () => {
    server = fakeSentinel(() => "refuse");
    const pi = load();
    await pi.emit("session_shutdown", { reason: "quit" });
    assert.equal(pi.status.get("sentinel"), undefined);
  });
});

describe("state from prompts", () => {
  it("agent_start moves to the state guessed from the last input", async () => {
    const state = { current: "idle" };
    server = fakeSentinel(healthyRoute(state));
    const pi = load();
    await pi.emit("input", { text: "commit the changes" });
    await pi.emit("agent_start");
    assert.equal(state.current, "committing");
    await pi.emit("agent_end");
    assert.equal(state.current, "idle");
  });

  it("a user prompt from before_agent_start replaces the input guess", async () => {
    const state = { current: "idle" };
    server = fakeSentinel(healthyRoute(state));
    const pi = load();
    await pi.emit("input", { text: "/skill:x" });
    await pi.emit("before_agent_start", { messageType: "user", prompt: "please review the parser" });
    await pi.emit("agent_start");
    assert.equal(state.current, "reviewing");
  });

  it("a custom-message run keeps the guess from the last input", async () => {
    const state = { current: "idle" };
    server = fakeSentinel(healthyRoute(state));
    const pi = load();
    await pi.emit("input", { text: "run the tests" });
    await pi.emit("before_agent_start", { messageType: "custom" });
    await pi.emit("agent_start");
    assert.equal(state.current, "testing");
  });
});
