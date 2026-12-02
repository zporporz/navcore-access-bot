export interface Env {
  DISCORD_PUBLIC_KEY?: string;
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
  async fetch(request: Request, env: Env): Promise<Response> {
    const path = new URL(request.url).pathname;
    if (path === "/health" && request.method === "GET") return Response.json({status:"ok", stage:"02A"});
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
    return new Response("Unsupported interaction",{status:400});
  }
};
