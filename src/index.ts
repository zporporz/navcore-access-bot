interface Statement {
  bind(...values: string[]): Statement;
}
interface Database {
  prepare(sql: string): Statement;
  batch(statements: Statement[]): Promise<{meta: {changes: number}; results?: {global_at?: string | null; personal_at?: string | null}[]}[]>;
}
export interface Env {
  DISCORD_PUBLIC_KEY?: string;
  DISCORD_GUILD_ID?: string;
  REQUEST_CHANNEL_ID?: string;
  REQUEST_ROLE_ID?: string;
  DB?: Database;
  LOG_CHANNEL_ID?: string;
  DISCORD_BOT_TOKEN?: string;
  GMAIL_WEBAPP_URL?: string;
  GMAIL_MONITOR_SECRET?: string;
}
type Interaction = {
  type?: number; id?: string; guild_id?: string; channel_id?: string;
  member?: {user?: {id?: string}; roles?: string[]; permissions?: string};
  data?: {name?: string; custom_id?: string};
};
const snowflake = (id: unknown): id is string => typeof id === "string" && /^[0-9]{17,20}$/.test(id);
const reply = (content: string) => Response.json({type:4,data:{content,flags:64,allowed_mentions:{parse:[]}}});
const panel = () => Response.json({type:4,data:{
  embeds:[{title:"NAVCORE | ส่งคำขอ",description:"กดปุ่มเพื่อส่งคำขอ ระบบบันทึกประวัติคำขอทุกครั้ง\nพักทั้งเซิร์ฟเวอร์ 3 นาที • พักรายบุคคล 5 นาที\nระบบไม่แจกจ่ายรหัสยืนยันการเข้าสู่บัญชี",color:65535}],
  components:[{type:1,components:[{type:2,style:1,label:"ส่งคำขอ",custom_id:"navcore_request_v1"}]}],
  allowed_mentions:{parse:[]}
}});
interface BackgroundContext {
  waitUntil(promise: Promise<unknown>): void;
}
export async function sendAuditLog(env: Env, user: string, requestId: string, send: typeof fetch = fetch): Promise<boolean> {
  if (!snowflake(env.LOG_CHANNEL_ID) || !env.DISCORD_BOT_TOKEN || !snowflake(user) || !snowflake(requestId)) return false;
  const timestamp = Number((BigInt(requestId) >> 22n) + 1420070400000n);
  const body = {
    embeds: [{
      title: "NAVCORE | คำขอใหม่",
      description: "บันทึกคำขอแล้ว ไม่ใช่หลักฐานยืนยันว่าใครเข้าสู่บัญชี",
      color: 65535,
      fields: [
        {name:"ผู้ส่งคำขอ",value:"<@"+user+">",inline:true},
        {name:"ไอดี Discord",value:user,inline:true},
        {name:"เวลาที่ขอ",value:"<t:"+Math.floor(timestamp/1000)+":F>"},
        {name:"สถานะ",value:"รอดำเนินการ",inline:true},
        {name:"ไอดีคำขอ",value:requestId}
      ],
      timestamp:new Date(timestamp).toISOString()
    }],
    allowed_mentions:{parse:[]},
    nonce:requestId,
    enforce_nonce:true
  };
  try {
    const response = await send("https://discord.com/api/v10/channels/"+env.LOG_CHANNEL_ID+"/messages",{
      method:"POST",headers:{Authorization:"Bot "+env.DISCORD_BOT_TOKEN,"Content-Type":"application/json"},
      body:JSON.stringify(body),signal:AbortSignal.timeout(5000)
    });
    if (!response.ok) console.warn("NAVCORE audit delivery failed",response.status,requestId);
    await response.body?.cancel();
    return response.ok;
  } catch {
    console.warn("NAVCORE audit delivery failed",requestId);
    return false;
  }
}

export const INSERT_REQUEST_SQL = `INSERT OR IGNORE INTO access_requests(interaction_id,guild_id,discord_user_id,created_at)
 SELECT ?1,?2,?3,?4 WHERE NOT EXISTS (
 SELECT 1 FROM access_requests WHERE guild_id=?2 AND (
 created_at > strftime('%Y-%m-%dT%H:%M:%fZ',?4,'-3 minutes')
 OR (discord_user_id=?3 AND created_at > strftime('%Y-%m-%dT%H:%M:%fZ',?4,'-5 minutes'))
 ))`;
export const COOLDOWN_SQL = `SELECT MAX(created_at) AS global_at,
 MAX(CASE WHEN discord_user_id=?2 THEN created_at END) AS personal_at
 FROM access_requests WHERE guild_id=?1`;
export function cooldownMessage(row: {global_at?: string | null; personal_at?: string | null} | undefined, now: number): string {
  const expires=(value: string | null | undefined, ms: number) => {
    const t=Date.parse(value ?? "");
    return Number.isFinite(t) && t+ms>now ? t+ms : 0;
  };
  const global=expires(row?.global_at,180000);
  const personal=expires(row?.personal_at,300000);
  const remaining=(end: number)=> {
    const secs=Math.max(0,Math.ceil((end-now)/1000));
    return Math.floor(secs/60)+" นาที "+secs%60+" วินาที";
  };
  const ready=Math.max(global,personal);
  if(!ready) return "คำขอนี้ไม่สามารถบันทึกได้ อาจเป็นคำขอซ้ำ กรุณาลองใหม่";
  const lines=["⏳ ยังส่งคำขอไม่ได้"];
  if(global) lines.push("ทั้งเซิร์ฟเวอร์: "+remaining(global));
  if(personal) lines.push("ส่วนตัว: "+remaining(personal));
  lines.push("ส่งคำขอใหม่ได้ <t:"+Math.ceil(ready/1000)+":R> (เวลา <t:"+Math.ceil(ready/1000)+":T>)");
  return lines.join("\n");
}
export async function startGmailWindow(
  env: Env,
  id: string,
  start: number,
  userId?: string,
  send: typeof fetch = fetch
): Promise<boolean> {
  if (
    !env.GMAIL_WEBAPP_URL ||
    !/^https:\/\/script\.google\.com\/macros\/s\/[A-Za-z0-9_-]+\/exec$/.test(env.GMAIL_WEBAPP_URL) ||
    !env.GMAIL_MONITOR_SECRET ||
    !/^[a-f0-9]{64}$/i.test(env.GMAIL_MONITOR_SECRET) ||
    !snowflake(id)
  ) {
    return false;
  }

  const message = id + "." + start;

  try {
    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(env.GMAIL_MONITOR_SECRET),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"]
    );

    const signature = Array.from(
      new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(message))),
      (b) => b.toString(16).padStart(2, "0")
    ).join("");

    const signal = AbortSignal.timeout(15000);

    const payload: Record<string, unknown> = {
      id,
      start,
      signature
    };

    // ส่ง userId ไปด้วย (ถ้ามี)
    if (userId && snowflake(userId)) {
      payload.userId = userId;
    }

    let response = await send(env.GMAIL_WEBAPP_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
      redirect: "manual",
      signal
    });

    if ([301, 302, 303].includes(response.status)) {
      const location = response.headers.get("Location");
      if (!location || new URL(location).origin !== "https://script.googleusercontent.com") {
        return false;
      }
      await response.body?.cancel();
      response = await send(location, {
        method: "GET",
        redirect: "error",
        signal
      });
    }

    if (!response.ok) return false;

    const result = (await response.json()) as { ok?: boolean };
    return result.ok === true;
  } catch {
    return false;
  }
}

async function handleRequest(i: Interaction, env: Env, ctx?: BackgroundContext): Promise<Response> {
  if (!snowflake(env.DISCORD_GUILD_ID) || !snowflake(env.REQUEST_CHANNEL_ID) || !snowflake(env.REQUEST_ROLE_ID) || !env.DB) return reply("ระบบ NAVCORE ยังตั้งค่าไม่ครบ");
  if (i.guild_id !== env.DISCORD_GUILD_ID || i.channel_id !== env.REQUEST_CHANNEL_ID) return reply("ไม่สามารถใช้คำสั่งในห้องนี้ได้");
  const user = i.member?.user?.id;
  if (!snowflake(user) || !snowflake(i.id)) return reply("ข้อมูลสมาชิกไม่ถูกต้อง");
  if (i.type === 2 && i.data?.name === "navcore-panel") {
    let admin = false;
    try { admin = (BigInt(i.member?.permissions ?? "0") & 8n) === 8n; } catch {}
    return admin ? panel() : reply("เฉพาะผู้ดูแลระบบเท่านั้นที่สร้างแผงคำขอได้");
  }
  if (!i.member?.roles?.includes(env.REQUEST_ROLE_ID)) return reply("คุณไม่มีสิทธิ์ส่งคำขอ");
  try {
    // D1 batch is transactional. Conditional insert handles concurrent requests and replay.
    const acceptedAt = Date.now();
    const result = await env.DB.batch([
      env.DB.prepare(INSERT_REQUEST_SQL).bind(i.id,i.guild_id,user,new Date(acceptedAt).toISOString()),
      env.DB.prepare(`INSERT INTO audit_logs(interaction_id,actor_id,event_type)
        SELECT interaction_id,discord_user_id,'request_created' FROM access_requests
        WHERE interaction_id=?1 AND guild_id=?2 AND discord_user_id=?3
        AND NOT EXISTS(SELECT 1 FROM audit_logs WHERE interaction_id=?1 AND event_type='request_created')`).bind(i.id,i.guild_id,user),
      env.DB.prepare(COOLDOWN_SQL).bind(i.guild_id,user)
    ]);
    if (result[0]?.meta.changes !== 1) return reply(cooldownMessage(result[2]?.results?.[0],Date.now()));
    if (ctx && env.DISCORD_BOT_TOKEN && env.LOG_CHANNEL_ID) ctx.waitUntil(sendAuditLog(env,user,i.id));
    if (ctx && env.GMAIL_WEBAPP_URL && env.GMAIL_MONITOR_SECRET) {
  ctx.waitUntil(
    startGmailWindow(env, i.id, acceptedAt, user).then((ok) => {
      if (!ok) console.warn("NAVCORE Gmail window could not be scheduled", i.id);
    })
  );
}
    return reply("บันทึกคำขอเรียบร้อยแล้ว");
  } catch {
    return reply("ไม่สามารถบันทึกคำขอได้ กรุณาลองใหม่");
  }
}

function hex(value: string, bytes: number): Uint8Array<ArrayBuffer> {
  if (value.length !== bytes * 2 || !/^[0-9a-f]+$/i.test(value)) throw new Error("Invalid hex");
  const out = new Uint8Array(bytes);
  for (let i = 0; i < bytes; i++) out[i] = Number.parseInt(value.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export async function verifyDiscord(request: Request, body: Uint8Array<ArrayBuffer>, publicKey: string, now = Date.now()): Promise<boolean> {
  try {
    const timestamp = request.headers.get("X-Signature-Timestamp") ?? "";
    const signature = request.headers.get("X-Signature-Ed25519") ?? "";
    if (!/^\d{1,12}$/.test(timestamp) || Math.abs(now / 1000 - Number(timestamp)) > 300) return false;
    const prefix = new TextEncoder().encode(timestamp);
    const message = new Uint8Array(prefix.length + body.length);
    message.set(prefix);
    message.set(body, prefix.length);
    const key = await crypto.subtle.importKey("raw", hex(publicKey, 32), "Ed25519", false, ["verify"]);
    return await crypto.subtle.verify("Ed25519", key, hex(signature, 64), message);
  } catch {
    return false;
  }
}

export default {
  async fetch(request: Request, env: Env, ctx?: BackgroundContext): Promise<Response> {
    const path = new URL(request.url).pathname;
    if (path === "/health" && request.method === "GET") return Response.json({status:"ok", stage:"07A"});
    if (path !== "/interactions") return new Response("Not found", {status:404});
    if (request.method !== "POST") return new Response("Method not allowed", {status:405, headers:{Allow:"POST"}});
    if (!env.DISCORD_PUBLIC_KEY) return new Response("Not configured", {status:503});
    const reader = request.body?.getReader();
    if (!reader) return new Response("Bad request", {status:400});
    const chunks: Uint8Array[] = [];
    let size = 0;
    while (true) {
      const {done,value} = await reader.read();
      if (done) break;
      size += value.length;
      if (size > 65536) { await reader.cancel(); return new Response("Too large",{status:413}); }
      chunks.push(value);
    }
    const body = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) { body.set(chunk, offset); offset += chunk.length; }
    if (!await verifyDiscord(request, body, env.DISCORD_PUBLIC_KEY)) return new Response("Unauthorized", {status:401});
    let interaction: unknown;
    try { interaction = JSON.parse(new TextDecoder().decode(body)); } catch { return new Response("Bad JSON",{status:400}); }
    if (interaction && typeof interaction === "object" && "type" in interaction && interaction.type === 1) return Response.json({type:1});
    if (interaction && typeof interaction === "object") {
      const i = interaction as Interaction;
      if ((i.type === 2 && i.data?.name === "navcore-panel") ||
          (i.type === 3 && i.data?.custom_id === "navcore_request_v1")) return handleRequest(i, env, ctx);
    }
    return new Response("Unsupported interaction",{status:400});
  }
};
