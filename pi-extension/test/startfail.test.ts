import { after, describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  chmodSync,
  lstatSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import crypto from "node:crypto";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { fakePi, fakeSentinel } from "./harness.ts";

// A sentinel command that refuses to start, as `sentinel start` does when the
// PID file names a live process it cannot tell about. On Windows the
// extension runs it through cmd.exe, so there it is a batch file.
const windows = process.platform === "win32";
const dir = mkdtempSync(join(tmpdir(), "sentinel-startfail-"));
const command = join(dir, windows ? "sentinel.cmd" : "sentinel");
writeFileSync(
  command,
  windows
    ? "@echo off\r\n>&2 echo Sentinel may already be running: PID 4242 is \"sleep\".\r\n" +
        ">&2 echo Delete the PID file if no Sentinel server is running.\r\nexit /b 1\r\n"
    : "#!/bin/sh\necho 'Sentinel may already be running: PID 4242 is \"sleep\".' >&2\n" +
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

describe("auto-start that fails", () => {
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

  // Windows lets only administrators (or developer mode) make symbolic links.
  it("does not write through a link planted at the log's name", { skip: windows }, async () => {
    // Another local user who can guess the name could plant a link to one of
    // our files there; the log must not open it (and empty it). The name ends
    // in a random UUID, so to plant at the very name this attempt uses, the
    // test fixes the UUID for the attempt.
    const victim = join(dir, "victim");
    writeFileSync(victim, "keep\n");
    const uuid = "00000000-0000-4000-8000-000000000000";
    const link = join(tmpdir(), `pi-sentinel-start-${process.pid}-${uuid}.log`);
    symlinkSync(victim, link);
    const randomUUID = crypto.randomUUID;
    crypto.randomUUID = () => uuid;
    syncBuiltinESMExports();
    try {
      const pi = fakePi();
      extension(pi.pi);
      await pi.emit("session_start", { reason: "startup" });
      await pi.emit("session_shutdown", { reason: "quit" });
      assert.equal(readFileSync(victim, "utf8"), "keep\n");
      // The attempt used the planted name, so start's error never reached a
      // log; nor is the file behind the link read back as if it were one.
      const warning = pi.notes.find((n) => n.level === "warning");
      assert.equal(
        warning?.message,
        `Sentinel off; fail-open. (could not start ${command}: exited with code 1)`,
      );
      // Not ours, so not removed either.
      assert.ok(lstatSync(link).isSymbolicLink(), "the planted link was removed");
    } finally {
      crypto.randomUUID = randomUUID;
      syncBuiltinESMExports();
      rmSync(link, { force: true });
    }
  });
});
