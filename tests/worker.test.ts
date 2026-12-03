import test from "node:test";
import assert from "node:assert/strict";
import worker, {sendAuditLog, startGmailWindow, INSERT_REQUEST_SQL, COOLDOWN_SQL, cooldownMessage} from "../src/index.ts";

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
test("authorized request recorded privately",async()=>{const before=writes; const response=await invoke(click);assert.equal(response.data.flags,64);assert.match(response.data.content??"",/บันทึกคำขอเรียบร้อย/);assert.equal(writes,before+1);});
test("wrong role denied",async()=>{const before=writes;assert.match((await invoke({...click,member:{...click.member,roles:[]}})).data.content??"",/ไม่มีสิทธิ์/);assert.equal(writes,before);});
test("wrong guild denied",async()=>{const before=writes;assert.match((await invoke({...click,guild_id:"999999999999999999"})).data.content??"",/ไม่สามารถใช้คำสั่งในห้องนี้/);assert.equal(writes,before);});
test("wrong channel denied",async()=>{const before=writes;assert.match((await invoke({...click,channel_id:"999999999999999999"})).data.content??"",/ไม่สามารถใช้คำสั่งในห้องนี้/);assert.equal(writes,before);});
test("missing configuration denied",async()=>assert.match((await invoke(click,{...env,REQUEST_ROLE_ID:""})).data.content??"",/ตั้งค่าไม่ครบ/));
test("panel admin only",async()=>{const cmd={...click,type:2,data:{name:"navcore-panel"}};assert.match((await invoke(cmd)).data.content??"",/ผู้ดูแลระบบ/);assert.ok((await invoke({...cmd,member:{...cmd.member,permissions:"8"}})).data.components);});

test("audit sends only request metadata to configured channel",async()=>{
  const fake:typeof fetch=async(input,init)=>{
    assert.equal(input,"https://discord.com/api/v10/channels/"+channel+"/messages");
    assert.equal(new Headers(init?.headers).get("Authorization"),"Bot test-only");
    const body=JSON.parse(String(init?.body));
    assert.deepEqual(body.allowed_mentions,{parse:[]});
    assert.equal(body.enforce_nonce,true);
    assert.equal(body.nonce,id);
    assert.equal(body.embeds[0].fields[1].value,user);
    assert.equal(body.embeds[0].fields[3].value,"รอดำเนินการ");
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

test("request SQL enforces global and personal cooldown, no daily limit",async()=>{
  const {DatabaseSync}=await import("node:sqlite");
  const d=new DatabaseSync(":memory:");
  d.exec("CREATE TABLE access_requests(interaction_id TEXT PRIMARY KEY,guild_id TEXT,discord_user_id TEXT,created_at TEXT)");
  const insert=d.prepare(INSERT_REQUEST_SQL);
  const base=Date.parse("2026-12-02T00:00:00Z");
  const run=(i:string,u:string,minutes:number)=>Number(insert.run({"?1":i,"?2":guild,"?3":u,"?4":new Date(base+minutes*60000).toISOString()}).changes);
  assert.equal(run("1",user,0),1);
  assert.equal(run("2","other",0),0);
  assert.equal(run("3","other",2.99),0);
  assert.equal(run("4","other",3),1);
  assert.equal(run("5",user,4),0);
  assert.equal(run("6",user,6),1);
  for(let n=1;n<=8;n++) assert.equal(run("later"+n,user,6+n*5),1);
  assert.equal(run("1",user,60),0);
  d.close();
});
test("Gmail trigger sends signed request metadata only",async()=>{
 const config={...env,GMAIL_WEBAPP_URL:"https://script.google.com/macros/s/test/exec",GMAIL_MONITOR_SECRET:"a".repeat(64)};
 const start=Date.now();
 const fake:typeof fetch=async(input,init)=>{
   assert.equal(input,config.GMAIL_WEBAPP_URL);
   const body=JSON.parse(String(init?.body));
   assert.deepEqual(Object.keys(body).sort(),["id","signature","start"]);
   assert.equal(body.id,id);assert.equal(body.start,start);assert.match(body.signature,/^[0-9a-f]{64}$/);
   return Response.json({ok:true});
 };
 assert.equal(await startGmailWindow(config, id, start, undefined, fake), true);
});
test("Gmail trigger rejects non-Google URL",async()=>{
 const fake:typeof fetch=async()=>{throw Error("Unexpected network call");};
 assert.equal(
  await startGmailWindow(
    { ...env, GMAIL_WEBAPP_URL: "https://example.com", GMAIL_MONITOR_SECRET: "a".repeat(64) },
    id,
    Date.now(),
    undefined,
    fake
  ),
  false
);
});

test("Gmail trigger includes userId when provided", async () => {
  const config = {
    ...env,
    GMAIL_WEBAPP_URL: "https://script.google.com/macros/s/test/exec",
    GMAIL_MONITOR_SECRET: "a".repeat(64)
  };
  const start = Date.now();
  const fake: typeof fetch = async (input, init) => {
    assert.equal(input, config.GMAIL_WEBAPP_URL);
    const body = JSON.parse(String(init?.body));
    assert.equal(body.id, id);
    assert.equal(body.start, start);
    assert.equal(body.userId, user);
    assert.match(body.signature, /^[0-9a-f]{64}$/);
    return Response.json({ ok: true });
  };
  assert.equal(await startGmailWindow(config, id, start, user, fake), true);
});

test("cooldown feedback reports both limits and chooses later expiry",()=>{
  const now=Date.parse("2026-12-02T00:03:00Z");
  const msg=cooldownMessage({global_at:"2026-12-02T00:02:00.000Z",personal_at:"2026-12-02T00:00:30.000Z"},now);
  assert.match(msg,/ทั้งเซิร์ฟเวอร์: 2 นาที 0 วินาที/);
  assert.match(msg,/ส่วนตัว: 2 นาที 30 วินาที/);
  assert.ok(msg.includes("<t:"+Date.parse("2026-12-02T00:05:30Z")/1000+":R>"));
  assert.match(cooldownMessage(undefined,now),/คำขอซ้ำ/);
  assert.doesNotMatch(cooldownMessage({global_at:"2026-12-02T00:00:00.000Z"},now),/ทั้งเซิร์ฟเวอร์/);
});
test("cooldown feedback keeps server and personal scope separate",async()=>{
  const {DatabaseSync}=await import("node:sqlite");
  const d=new DatabaseSync(":memory:");
  d.exec("CREATE TABLE access_requests(interaction_id TEXT PRIMARY KEY,guild_id TEXT,discord_user_id TEXT,created_at TEXT)");
  const put=d.prepare("INSERT INTO access_requests VALUES(?,?,?,?)");
  put.run("1",guild,user,"2026-12-02T00:00:00.000Z");
  put.run("2",guild,"other","2026-12-02T00:03:00.000Z");
  put.run("3","otherguild",user,"2026-12-02T00:04:00.000Z");
  const row=d.prepare(COOLDOWN_SQL).get({"?1":guild,"?2":user});
  assert.equal(row?.global_at,"2026-12-02T00:03:00.000Z");
  assert.equal(row?.personal_at,"2026-12-02T00:00:00.000Z");
  d.close();
});
