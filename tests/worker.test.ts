import test from "node:test";
import assert from "node:assert/strict";
import worker, {sendAuditLog} from "../src/index.ts";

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

const guild="123456789012345678", channel="223456789012345678", role="323456789012345678", user="423456789012345678", id="523456789012345678";
let writes=0;
const db={prepare(_sql:string){return {bind(..._args:string[]){return this;}};},async batch(_statements:unknown[]){writes++;return [{meta:{changes:1}},{meta:{changes:1}}];}};
const env={DISCORD_PUBLIC_KEY:key,DISCORD_GUILD_ID:guild,REQUEST_CHANNEL_ID:channel,REQUEST_ROLE_ID:role,DB:db};
const click={type:3,id,guild_id:guild,channel_id:channel,member:{user:{id:user},roles:[role],permissions:"0"},data:{custom_id:"navcore_request_v1"}};
async function invoke(i:unknown, config=env) {return (await worker.fetch(await signed(JSON.stringify(i)),config)).json() as Promise<{type:number;data:{content?:string;flags?:number;components?:unknown[]}}>;}
test("authorized request recorded privately",async()=>{const before=writes; const response=await invoke(click);assert.equal(response.data.flags,64);assert.match(response.data.content??"",/recorded/);assert.equal(writes,before+1);});
test("wrong role denied",async()=>{const before=writes;assert.match((await invoke({...click,member:{...click.member,roles:[]}})).data.content??"",/permission/);assert.equal(writes,before);});
test("wrong guild denied",async()=>{const before=writes;assert.match((await invoke({...click,guild_id:"999999999999999999"})).data.content??"",/not available/);assert.equal(writes,before);});
test("wrong channel denied",async()=>{const before=writes;assert.match((await invoke({...click,channel_id:"999999999999999999"})).data.content??"",/not available/);assert.equal(writes,before);});
test("missing configuration denied",async()=>assert.match((await invoke(click,{...env,REQUEST_ROLE_ID:""})).data.content??"",/not configured/));
test("panel admin only",async()=>{const cmd={...click,type:2,data:{name:"navcore-panel"}};assert.match((await invoke(cmd)).data.content??"",/administrators/);assert.ok((await invoke({...cmd,member:{...cmd.member,permissions:"8"}})).data.components);});

test("audit sends only request metadata to configured channel",async()=>{
  const fake:typeof fetch=async(input,init)=>{
    assert.equal(input,"https://discord.com/api/v10/channels/"+channel+"/messages");
    assert.equal(new Headers(init?.headers).get("Authorization"),"Bot test-only");
    const body=JSON.parse(String(init?.body));
    assert.deepEqual(body.allowed_mentions,{parse:[]});
    assert.equal(body.enforce_nonce,true);
    assert.equal(body.nonce,id);
    assert.equal(body.embeds[0].fields[1].value,user);
    assert.equal(body.embeds[0].fields[3].value,"Pending");
    return new Response(null,{status:201});
  };
  assert.equal(await sendAuditLog({...env,LOG_CHANNEL_ID:channel,DISCORD_BOT_TOKEN:"test-only"},user,id,fake),true);
});
test("audit missing token skips network",async()=>{
  const fake:typeof fetch=async()=>{throw new Error("Unexpected network call");};
  assert.equal(await sendAuditLog({...env,LOG_CHANNEL_ID:channel},user,id,fake),false);
});
test("audit delivery failure reported",async()=>{
  const fake:typeof fetch=async()=>new Response(null,{status:403});
  assert.equal(await sendAuditLog({...env,LOG_CHANNEL_ID:channel,DISCORD_BOT_TOKEN:"test-only"},user,id,fake),false);
});
test("only successful insert schedules audit",async(t)=>{
  let calls=0;const pending:Promise<unknown>[]=[];
  t.mock.method(globalThis,"fetch",async()=>{calls++;return new Response(null,{status:201});});
  const config={...env,LOG_CHANNEL_ID:channel,DISCORD_BOT_TOKEN:"test-only"};
  const ctx={waitUntil(p:Promise<unknown>){pending.push(p);}};
  const denyDb={...db,async batch(){return [{meta:{changes:0}},{meta:{changes:0}}];}};
  await worker.fetch(await signed(JSON.stringify(click)),{...config,DB:denyDb},ctx);
  assert.equal(pending.length,0);
  await worker.fetch(await signed(JSON.stringify(click)),config,ctx);
  await Promise.all(pending);
  assert.equal(calls,1);
});
