// The npm package on the Node.js LTS lines before 24 (W1-03): it is compiled JavaScript, so `run`, `doctor` and `keygen`
// work on Node 20 and 22; `collector agent` needs Node 22's built-in WebSocket and stops with a clear message without it.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { agent, hasWebSocket, realAgentIo } from "../src/agent.ts";
import { capture } from "./helpers.ts";

test("hasWebSocket reads the global", () => {
  assert.equal(hasWebSocket({}), false);
  assert.equal(hasWebSocket({ WebSocket: class {} }), true);
});

test("collector agent on a Node without a built-in WebSocket stops at once and names the version it needs", async () => {
  const g = globalThis as { WebSocket?: unknown };
  const saved = g.WebSocket;
  delete g.WebSocket;
  try {
    const c = capture();
    assert.equal(await agent(["--config", "/nonexistent.json"], c.deps, realAgentIo()), 2);
    assert.match(c.stderr.join("\n"), /collector agent needs Node\.js 22 or later .*`collector run` works on Node\.js 20/);
  } finally { g.WebSocket = saved; }
});

test("the staged manifest says Node 20 and the build emits JavaScript for the bin", () => {
  const stage = readFileSync(new URL("../scripts/stage-package.mjs", import.meta.url), "utf8");
  assert.match(stage, /const PUBLISHED_ENGINES = \{ node: ">=20" \};/);
  assert.match(stage, /bin: \{ collector: "collector\/src\/cli\.js" \}/);
  const build = JSON.parse(readFileSync(new URL("../tsconfig.build.json", import.meta.url), "utf8").replace(/^\s*\/\/.*$/gm, ""));
  assert.equal(build.compilerOptions.rewriteRelativeImportExtensions, true);
  assert.equal(build.compilerOptions.noEmit, false);
});
