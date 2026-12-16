import { after, describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  chmodSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { fakePi, fakeSentinel } from "./harness.ts";

// A sentinel command that refuses to start, as `sentinel start` does when the
// PID file names a live process it cannot tell about.
const dir = mkdtempSync(join(tmpdir(), "sentinel-startfail-"));
const command = join(dir, "sentinel");
writeFileSync(
  command,
  "#!/bin/sh\necho 'Sentinel may already be running: PID 4242 is \"sleep\".' >&2\n" +
    "echo 'Delete the PID file if no Sentinel server is running.' >&2\nexit 1\n",
);
chmodSync(command, 0o755);
process.env.SENTINEL_URL = "http://127.0.0.1:9";
process.env.SENTINEL_COMMAND = command;
const { default: extension } = await import("../index.ts");

const server = fakeSentinel(() => "refuse");
after(() => {
  server.restore();
  rmSync(dir, { recursive: true, force: true });
});

describe("auto-start that fails", { skip: process.platform === "win32" }, () => {
  it("shows start's own error at once and leaves no log file", async () => {
    // Other test files run at the same time in their own processes.
    const ours = (name: string) => name.startsWith(`pi-sentinel-start-${process.pid}-`);
    const pi = fakePi();
    extension(pi.pi);
    const started = Date.now();
    await pi.emit("session_start", { reason: "startup" });
    const took = Date.now() - started;
    await pi.emit("session_shutdown", { reason: "quit" });

    const warning = pi.notes.find((n) => n.level === "warning");
    assert.equal(
      warning?.message,
      `Sentinel off; fail-open. (could not start ${command}: Sentinel may already be running: ` +
        `PID 4242 is "sleep". Delete the PID file if no Sentinel server is running.)`,
    );
    // It stopped waiting when start exited, not after the 5 s timeout.
    assert.ok(took < 3000, `took ${took} ms`);
    assert.deepEqual(readdirSync(tmpdir()).filter(ours), []);
  });

  it("does not write through a link planted at the log's name", async () => {
    // Another local user who can guess the name could plant a link to one of
    // our files there; the log must not open it (and empty it).
    const victim = join(dir, "victim");
    writeFileSync(victim, "keep\n");
    const planted: string[] = [];
    const from = Date.now();
    for (let ms = from; ms < from + 3000; ms++) {
      const link = join(tmpdir(), `pi-sentinel-start-${process.pid}-${ms}.log`);
      symlinkSync(victim, link);
      planted.push(link);
    }
    try {
      const pi = fakePi();
      extension(pi.pi);
      await pi.emit("session_start", { reason: "startup" });
      await pi.emit("session_shutdown", { reason: "quit" });
      assert.ok(Date.now() < from + 3000, "the start came after the planted names");
      assert.equal(readFileSync(victim, "utf8"), "keep\n");
    } finally {
      for (const link of planted) {
        try {
          unlinkSync(link);
        } catch {
          // Removed by the attempt itself.
        }
      }
    }
  });
});
