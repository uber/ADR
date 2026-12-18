import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";

const [pluginFile, directory, secret] = process.argv.slice(2);
const plugin = (await import(pathToFileURL(pluginFile).href)).default;
const legacy = await plugin.server({ directory });
const configuration = {};
await legacy.config(configuration);
assert.equal(configuration.mcp.adr_context.type, "local");
assert.equal(configuration.mcp.adr_context.enabled, true);
const preserved = { mcp: { adr_context: { type: "local", command: ["/other/server"] } } };
await legacy.config(preserved);
assert.deepEqual(preserved.mcp.adr_context.command, ["/other/server"]);
await assert.rejects(
  legacy["tool.execute.before"]({ tool: "read", sessionID: "synthetic" }, { args: { filePath: "secret.txt" } }),
  error => /vault/i.test(error.message) && !error.message.includes(secret),
);
const safe = { title: "Normal", output: "ordinary result", metadata: {} };
await legacy["tool.execute.after"]({ tool: "read", args: {}, sessionID: "synthetic" }, safe);
assert.equal(safe.output, "ordinary result");
const sensitive = { title: "Result", output: secret, metadata: { copy: secret }, attachments: [secret] };
await legacy["tool.execute.after"]({ tool: "read", args: {}, sessionID: "synthetic" }, sensitive);
assert.match(sensitive.output, /vault/i);
assert.equal(JSON.stringify(sensitive).includes(secret), false);
assert.equal("attachments" in sensitive, false);

const callbacks = new Map();
const servers = new Map();
await plugin.setup({
  location: { directory: "/must-not-use-plugin-location" },
  session: { get: async () => ({ location: { directory } }) },
  tool: { hook: async (name, callback) => callbacks.set(name, callback) },
  mcp: { transform: async callback => callback({
    get: name => servers.get(name),
    set: (name, value) => servers.set(name, value),
  }) },
});
assert.equal(servers.get("adr_context").type, "local");
assert.equal(servers.get("adr_context").disabled, false);
// V2 Promise callbacks use path, completed/error, and separate output/content/metadata.
const call = { tool: "read", input: { path: "secret.txt" }, sessionID: "synthetic", agent: "test",
  id: "call1", messageID: "msg1", codemode: false };
await assert.rejects(
  callbacks.get("execute.before")(call),
  error => /vault/i.test(error.message) && !error.message.includes(secret),
);
const shell = { ...call, tool: "shell", input: { command: "pwd" }, codemode: true, info: { name: "shell" } };
await callbacks.get("execute.before")(shell);
const ordinary = { ...shell, status: "completed", result: { output: { exitCode: 0 }, content: "ordinary" } };
await callbacks.get("execute.after")(ordinary);
assert.deepEqual(ordinary.result, { output: { exitCode: 0 }, content: "ordinary" });
for (const sensitivePart of [{ output: { value: secret } }, { metadata: { credential: secret } },
                             { content: [{ type: "text", text: secret }] }]) {
  const completed = { ...call, codemode: true, status: "completed",
    result: { content: [{ type: "text", text: "ordinary" }], ...sensitivePart } };
  await callbacks.get("execute.after")(completed);
  assert.deepEqual(Object.keys(completed.result), ["content"]);
  assert.equal(JSON.stringify(completed.result).includes(secret), false);
  assert.match(completed.result.content, /vault/i);
}
const failed = { ...call, status: "error", error: { message: "Failure", metadata: { details: secret } } };
await callbacks.get("execute.after")(failed);
assert.match(failed.error.message, /vault/i);
assert.equal(JSON.stringify(failed.error).includes(secret), false);
console.log("opencode V1/V2 hook and Context registration contracts passed");
