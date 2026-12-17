import { after, describe, it } from "node:test";
import assert from "node:assert/strict";

import { fakePi, fakeSentinel } from "./harness.ts";

// Read at import time by the extension: a command that cannot exist.
process.env.SENTINEL_URL = "http://127.0.0.1:9";
process.env.SENTINEL_COMMAND = "/nonexistent/sentinel-for-tests";
const { default: extension } = await import("../index.ts");

const server = fakeSentinel(() => "refuse");
after(() => server.restore());

describe("auto-start", () => {
  it("survives a sentinel command that is not installed, and says why", async () => {
    const pi = fakePi();
    extension(pi.pi);
    const crashes: unknown[] = [];
    const onCrash = (error: unknown) => crashes.push(error);
    process.on("uncaughtException", onCrash);
    try {
      await pi.emit("session_start", { reason: "startup" });
      await pi.emit("session_shutdown", { reason: "quit" });
      await new Promise((resolve) => setTimeout(resolve, 50));
    } finally {
      process.off("uncaughtException", onCrash);
    }
    assert.deepEqual(crashes, []);
    const warning = pi.notes.find((n) => n.level === "warning");
    // On Windows cmd.exe runs the command and exits non-zero (9009 or 3)
    // with its own message;
    // elsewhere the spawn itself fails with ENOENT.
    const why = process.platform === "win32" ? "" : ".*ENOENT";
    assert.match(
      warning?.message ?? "",
      new RegExp(`fail-open.*could not start /nonexistent/sentinel-for-tests${why}`),
    );
  });
});
