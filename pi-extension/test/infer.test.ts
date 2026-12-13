import { describe, it } from "node:test";
import assert from "node:assert/strict";

import { inferStateFromText, inferStateFromToolCall } from "../index.ts";

describe("inferStateFromText", () => {
  const cases: Array<[string, string]> = [
    ["git push the branch", "pushing"],
    ["push the branch to origin", "pushing"],
    ["publish the commit to the remote", "pushing"],
    ["commit the changes", "committing"],
    ["git commit what you have", "committing"],
    ["run the tests", "testing"],
    ["does pytest pass?", "testing"],
    ["try cargo test", "testing"],
    ["review this module", "reviewing"],
    ["investigate the crash", "reviewing"],
    ["analyse the logs", "reviewing"],
    ["analyze the logs", "reviewing"],
    ["look into the slow start", "reviewing"],
    ["plan the migration", "planning"],
    ["think through the approach", "planning"],
    ["read-only, explain the server", "planning"],
    ["don't edit anything, explain the server", "planning"],
    ["without changing code, explain the server", "planning"],
    ["show me the diff", "reading"],
    ["list the files", "reading"],
    ["fix the bug in server.py", "writing"],
    ["implement the session endpoint", "writing"],
    ["refactor this", "writing"],
    ["hello", "thinking"],
    ["", "thinking"],
  ];

  for (const [text, state] of cases) {
    it(`"${text}" -> ${state}`, () => {
      assert.equal(inferStateFromText(text).state, state);
    });
  }

  it("is case-insensitive", () => {
    assert.equal(inferStateFromText("RUN THE TESTS").state, "testing");
  });

  it("matches whole words only", () => {
    // "contest" and "latest" contain "test"; "displaying" contains "plan" only as letters.
    assert.equal(inferStateFromText("the latest contest").state, "thinking");
  });

  it("returns a reason with every state", () => {
    assert.match(inferStateFromText("commit it").reason, /committing/);
  });

  describe("precedence: the first matching rule wins", () => {
    it("testing beats writing", () => {
      assert.equal(inferStateFromText("fix the failing test").state, "testing");
    });
    it("committing beats testing", () => {
      assert.equal(inferStateFromText("run the tests and commit").state, "committing");
    });
    it("reviewing beats reading", () => {
      assert.equal(inferStateFromText("review the diff").state, "reviewing");
    });
    it("planning beats writing", () => {
      assert.equal(inferStateFromText("plan how to fix the bug").state, "planning");
    });
  });

  // Current behaviour that may not be what anyone wants; see docs/open-questions.md.
  describe("known gaps (pinned, not endorsed)", () => {
    it("ignores negation of push: \"don't push, just commit\" -> pushing", () => {
      assert.equal(inferStateFromText("don't push, just commit").state, "pushing");
    });
    it("\"read\" anywhere wins over write verbs: \"read the spec and implement it\" -> reading", () => {
      assert.equal(inferStateFromText("read the spec and implement it").state, "reading");
    });
  });
});

describe("inferStateFromToolCall", () => {
  const bash = (command: unknown) => inferStateFromToolCall("bash", { command })?.state;

  it("test runners -> testing", () => {
    for (const command of [
      "npm test",
      "npm run test",
      "pnpm test",
      "yarn test",
      "bun test",
      "pytest -q",
      "cargo test --all",
      "go test ./...",
      "dotnet test",
      "mvn test",
      "gradle test",
    ]) {
      assert.equal(bash(command), "testing", command);
    }
  });

  it("git commit -> committing, git push -> pushing", () => {
    assert.equal(bash("git commit -m 'x'"), "committing");
    assert.equal(bash("  git push origin main"), "pushing");
  });

  it("read-only commands -> reading", () => {
    for (const command of ["ls -la", "pwd", "cat README.md", "rg foo", "grep -n x f", "git status", "git diff HEAD", "git log -3", "npm ls"]) {
      assert.equal(bash(command), "reading", command);
    }
  });

  it("anything else -> writing", () => {
    for (const command of ["rm -rf build", "npm install", "make", "python script.py", "git checkout -b x"]) {
      assert.equal(bash(command), "writing", command);
    }
  });

  it("a test run anywhere in the command wins", () => {
    assert.equal(bash("cd repo && npm test"), "testing");
  });

  it("bash without a string command gives no state", () => {
    assert.equal(bash(undefined), undefined);
    assert.equal(bash(42), undefined);
    assert.equal(inferStateFromToolCall("bash", undefined), undefined);
  });

  it("pi's file tools", () => {
    assert.equal(inferStateFromToolCall("read", { path: "x" })?.state, "reading");
    assert.equal(inferStateFromToolCall("edit", { path: "x" })?.state, "writing");
    assert.equal(inferStateFromToolCall("write", { path: "x" })?.state, "writing");
    assert.equal(inferStateFromToolCall("multi_tool_use.parallel", {})?.state, "reading");
  });

  it("other tools give no state", () => {
    assert.equal(inferStateFromToolCall("grep", { pattern: "x" }), undefined);
    assert.equal(inferStateFromToolCall("mcp__macro__search", {}), undefined);
  });

  // Current behaviour that may not be what anyone wants; see docs/open-questions.md.
  describe("known gaps (pinned, not endorsed)", () => {
    it("commit and push are only seen at the start: \"cd repo && git commit\" -> writing", () => {
      assert.equal(bash("cd repo && git commit -m x"), "writing");
      assert.equal(bash("cd repo && git push"), "writing");
    });
    it("a read-only first word hides writes: \"echo x > f\" -> reading", () => {
      assert.equal(bash("echo x > f"), "reading");
      assert.equal(bash("find . -name '*.tmp' -delete"), "reading");
      assert.equal(bash("git branch -D old"), "reading");
    });
  });
});
