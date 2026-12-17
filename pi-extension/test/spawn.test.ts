import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";

const { startCommand } = await import("../index.ts");

describe("the start command", () => {
  it("runs the program with its arguments outside Windows", () => {
    assert.deepEqual(startCommand("linux", "sentinel", "/a/b.yaml"), {
      file: "sentinel",
      args: ["--config", "/a/b.yaml", "start"],
      shell: false,
    });
    assert.deepEqual(startCommand("darwin", "sentinel", undefined), {
      file: "sentinel",
      args: ["start"],
      shell: false,
    });
  });

  // Node joins a command and its arguments with spaces for cmd.exe anyway;
  // passing them apart with shell: true prints DEP0190 on Node 24 and later.
  it("hands cmd.exe one command line on Windows", () => {
    assert.deepEqual(startCommand("win32", "sentinel", "C:\\s\\s.yaml"), {
      file: "sentinel --config C:\\s\\s.yaml start",
      args: [],
      shell: true,
    });
    assert.deepEqual(startCommand("win32", "sentinel", undefined), {
      file: "sentinel start",
      args: [],
      shell: true,
    });
  });

  it("spawns through a shell without a deprecation warning", async () => {
    const warnings: Error[] = [];
    const onWarning = (warning: Error) => warnings.push(warning);
    process.on("warning", onWarning);
    try {
      const { file, args, shell } = startCommand("win32", "echo", undefined);
      const child = spawn(file, args, { shell, stdio: "ignore" });
      await new Promise((resolve) => child.on("exit", resolve));
      await new Promise((resolve) => setImmediate(resolve));
    } finally {
      process.off("warning", onWarning);
    }
    assert.deepEqual(
      warnings.map((w) => (w as Error & { code?: string }).code ?? w.message),
      [],
    );
  });
});
