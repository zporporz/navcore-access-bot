import test from "node:test";
import assert from "node:assert/strict";
import worker from "../src/index.ts";

const pair = await crypto.subtle.generateKey("Ed25519", true, ["sign","verify"]) as CryptoKeyPair;
const key = Buffer.from(await crypto.subtle.exportKey("raw",pair.publicKey)).toString("hex");
async function signed(body: string, timestamp = String(Math.floor(Date.now()/1000)), tamper = false) {
  const signature = Buffer.from(await crypto.subtle.sign("Ed25519",pair.privateKey,new TextEncoder().encode(timestamp+body))).toString("hex");
  return new Request("https://example.com/interactions",{method:"POST",headers:{"X-Signature-Timestamp":timestamp,"X-Signature-Ed25519":signature},body:tamper ? body+" " : body});
}
test("health",async()=>assert.equal((await worker.fetch(new Request("https://example.com/health"),{})).status,200));
test("valid PING",async()=>assert.deepEqual(await (await worker.fetch(await signed('{"type":1}'),{DISCORD_PUBLIC_KEY:key})).json(),{type:1}));
test("tampering rejected",async()=>assert.equal((await worker.fetch(await signed('{"type":1}',undefined,true),{DISCORD_PUBLIC_KEY:key})).status,401));
test("stale signature rejected",async()=>assert.equal((await worker.fetch(await signed('{"type":1}',"100"),{DISCORD_PUBLIC_KEY:key})).status,401));
test("missing signature rejected",async()=>assert.equal((await worker.fetch(new Request("https://example.com/interactions",{method:"POST",body:'{}'}),{DISCORD_PUBLIC_KEY:key})).status,401));
test("missing configuration",async()=>assert.equal((await worker.fetch(await signed('{}'),{})).status,503));
test("unsupported interaction",async()=>assert.equal((await worker.fetch(await signed('{"type":2}'),{DISCORD_PUBLIC_KEY:key})).status,400));
test("invalid JSON",async()=>assert.equal((await worker.fetch(await signed('{'),{DISCORD_PUBLIC_KEY:key})).status,400));
