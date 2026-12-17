import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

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

  // A space in a path (C:\Users\First Last) split the line for cmd.exe.
  // Quoted, cmd.exe reads & | < > ^ ( ) , ; = in it as text; the C runtime
  // reads a backslash before the closing quote as an escaped quote, so a
  // trailing one is doubled.
  it("quotes a command or config path that cmd.exe would split", () => {
    assert.deepEqual(
      startCommand("win32", "C:\\Program Files\\Sentinel\\sentinel.exe", "C:\\Users\\First Last\\s.yaml"),
      {
        file: '"C:\\Program Files\\Sentinel\\sentinel.exe" --config "C:\\Users\\First Last\\s.yaml" start',
        args: [],
        shell: true,
      },
    );
    assert.equal(
      startCommand("win32", "sentinel", "C:\\R&D\\s(1).yaml").file,
      'sentinel --config "C:\\R&D\\s(1).yaml" start',
    );
    assert.equal(
      startCommand("win32", "C:\\a b\\", undefined).file,
      '"C:\\a b\\\\" start',
    );
  });

  // Never run yet: no Windows here. The first Windows CI leg runs it.
  it(
    "starts a program in a folder with a space, with its config there, through cmd.exe",
    { skip: process.platform !== "win32" },
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "sentinel spawn "));
      try {
        const program = join(dir, "fake sentinel.cmd");
        writeFileSync(program, '@>"%~dp0args.txt" echo %*\r\n');
        const config = join(dir, "my config.yaml");
        const { file, args, shell } = startCommand("win32", program, config);
        const child = spawn(file, args, { shell, stdio: "ignore", windowsHide: true });
        const code = await new Promise((resolve) => child.on("exit", resolve));
        assert.equal(code, 0);
        assert.equal(readFileSync(join(dir, "args.txt"), "utf8").trim(), `--config "${config}" start`);
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    },
  );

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
