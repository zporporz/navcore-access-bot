// Stage 06 isolated optional simulation variant. See setup instructions in the branch PR.
// NAVCORE: metadata-only email arrival alerts to a private admin channel.
const ADMIN_CHANNEL_ID = '1577627560928346112';
const SENDER = 'noreply@auth.navigraph.com';
const SUBJECT = 'Navigraph access code';
const WINDOW_MS = 3 * 60 * 1000;
const RETRY_MS = 15 * 60 * 1000;

function webhookUrl_() {
  const url = PropertiesService.getScriptProperties().getProperty('DISCORD_ADMIN_WEBHOOK') || '';
  if (!/^https:\/\/discord\.com\/api\/webhooks\/[0-9]{17,20}\/[A-Za-z0-9_-]+$/.test(url)) {
    throw new Error('Configure DISCORD_ADMIN_WEBHOOK in Script Properties.');
  }
  return url;
}

function verifiedWebhook_() {
  const url = webhookUrl_();
  const r = UrlFetchApp.fetch(url, {method:'get',muteHttpExceptions:true,followRedirects:false});
  if (r.getResponseCode() !== 200 || String(JSON.parse(r.getContentText()).channel_id) !== ADMIN_CHANNEL_ID) {
    throw new Error('Webhook must belong to the configured private admin channel.');
  }
  return url;
}

function postNotice_(url, title, description, timestamp) {
  const r = UrlFetchApp.fetch(url + '?wait=true', {
    method:'post',contentType:'application/json',muteHttpExceptions:true,followRedirects:false,
    payload:JSON.stringify({username:'NAVCORE Security',allowed_mentions:{parse:[]},
      embeds:[{title:title,description:description,color:65535,timestamp:new Date(timestamp).toISOString()}]})
  });
  if (r.getResponseCode() < 200 || r.getResponseCode() >= 300) {
    throw new Error('Discord notification failed: HTTP '+r.getResponseCode());
  }
}

function testNotification() {
  postNotice_(verifiedWebhook_(),'NAVCORE | Notification Test',
    'Admin notification connection is working. No email content or authentication codes are transmitted.',Date.now());
}

// Only a signed, fresh request accepted by NAVCORE can create a scan window.
function result_(ok) {
  return ContentService.createTextOutput(JSON.stringify({ok:ok})).setMimeType(ContentService.MimeType.JSON);
}
function signedWindow_(p, secret, now) {
  if (!/^[a-f0-9]{64}$/i.test(secret||'') || !p || typeof p.id!=='string' ||
      !/^[0-9]{17,20}$/.test(p.id) || !Number.isSafeInteger(p.start) ||
      p.start > now + 10000 || p.start < now - WINDOW_MS ||
      typeof p.signature!=='string' || !/^[a-f0-9]{64}$/.test(p.signature)) return false;
  const expected=Utilities.computeHmacSha256Signature(p.id+'.'+p.start,secret)
    .map(x=>(x&255).toString(16).padStart(2,'0')).join('');
  let diff=0;
  for(let i=0;i<64;i++) diff|=expected.charCodeAt(i)^p.signature.charCodeAt(i);
  return diff===0;
}
function schedule_() {
  const handler='checkNavigraphMail';
  const existing=ScriptApp.getProjectTriggers().filter(t=>t.getHandlerFunction()===handler);
  if (!existing.length) ScriptApp.newTrigger(handler).timeBased().after(60000).create();
}
function doPost(e) {
  let p;
  try {if (!e || !e.postData || e.postData.contents.length>2048) return result_(false); p=JSON.parse(e.postData.contents);}
  catch (_) {return result_(false);}
  const props=PropertiesService.getScriptProperties();
  if (!signedWindow_(p,props.getProperty('GMAIL_MONITOR_SECRET'),Date.now())) return result_(false);
  const lock=LockService.getScriptLock();
  if (!lock.tryLock(10000)) return result_(false);
  try {
    const key='window:'+p.id;
    const fresh=!props.getProperty(key);
    if (fresh) props.setProperty(key,JSON.stringify({start:p.start,end:p.start+WINDOW_MS,done:false,demoVersion:5}));
    const w=JSON.parse(props.getProperty(key));
    // Schedule the ordinary fallback before the immediate synthetic-only scan.
    if (!w.done) {
      schedule_();
      if(fresh && props.getProperty('DISCORD_DEMO_WEBHOOK')){
        try {scanDemo_(props,w,key);}
        catch (_) {console.warn('NAVCORE immediate synthetic scan failed; scheduled scan remains active');}
      }
    }
    return result_(true);
  } finally {lock.releaseLock();}
}
function prepareMonitor() {
  verifiedWebhook_();
  if (!/^[a-f0-9]{64}$/i.test(PropertiesService.getScriptProperties().getProperty('GMAIL_MONITOR_SECRET')||'')) throw new Error('Configure GMAIL_MONITOR_SECRET.');
  // No recurring trigger is installed.
  ScriptApp.getProjectTriggers().filter(t=>t.getHandlerFunction()==='checkNavigraphMail').forEach(t=>ScriptApp.deleteTrigger(t));
}
function scanWindow_(props,w) {
  const until=Math.min(Date.now(),w.end);
  if (until<w.start) return;
  let url,token;
  do {
    const page=Gmail.Users.Messages.list('me',{
      q:'from:'+SENDER+' subject:"'+SUBJECT+'" after:'+Math.floor(w.start/1000)+' before:'+Math.ceil((until+1000)/1000),
      maxResults:100,pageToken:token,fields:'messages(id),nextPageToken'
    }) || {};
    for(const item of (page.messages||[])){
      const key='seen:'+item.id;
      if(props.getProperty(key)) continue;
      const m=Gmail.Users.Messages.get('me',item.id,{format:'metadata',metadataHeaders:['From','Subject'],fields:'internalDate,payload(headers(name,value))'});
      const received=Number(m.internalDate);
      if(!Number.isFinite(received)||received<w.start||received>=w.end||received>until) continue;
      const h=Object.fromEntries((m.payload.headers||[]).map(x=>[x.name.toLowerCase(),x.value]));
      const raw=(h.from||'').trim(),match=raw.match(/<([^<>]+)>$/);
      if((match?match[1]:raw).toLowerCase()!==SENDER || (h.subject||'').trim()!==SUBJECT) continue;
      if(!url) url=verifiedWebhook_();
      postNotice_(url,'NAVCORE | Navigraph Security Notice','A new Navigraph sign-in verification email arrived during a request window. Review it directly in your own Gmail account. Timing does not identify who attempted to sign in.',received);
      props.setProperty(key,String(Date.now()));
    }
    token=page.nextPageToken;
  } while(token);
}
function checkNavigraphMail(e) {
  const lock=LockService.getScriptLock();
  lock.waitLock(30000);
  try {
    // Remove the fired one-shot trigger (and any stale duplicate) before scheduling another.
    ScriptApp.getProjectTriggers().filter(t=>t.getHandlerFunction()==='checkNavigraphMail').forEach(t=>ScriptApp.deleteTrigger(t));
    const props=PropertiesService.getScriptProperties(),all=props.getProperties(),now=Date.now();
    let pending=false;
    for(const key of Object.keys(all)){
      if(key.startsWith('seen:') && Number(all[key])<now-24*60*60*1000) props.deleteProperty(key);
      if(!key.startsWith('window:')) continue;
      const w=JSON.parse(all[key]);
      if(w.end<now-24*60*60*1000){props.deleteProperty(key);continue;}
      if(w.done) continue;
      if(now>w.end+RETRY_MS){w.done=true;props.setProperty(key,JSON.stringify(w));continue;}
      let failed=false;
      try {
        scanWindow_(props,w);
      } catch (_) {
        failed=true;
        console.warn('NAVCORE security metadata scan failed');
      }
      try {
        console.info('NAVCORE DEMO scan entry');
        scanDemo_(props,w,key);
      } catch (_) {
        failed=true;
        console.warn('NAVCORE synthetic demo scan failed');
      }
      if(failed || now<w.end) pending=true;
      else {w.done=true;props.setProperty(key,JSON.stringify(w));}
    }
    if(pending) schedule_();
  } finally {lock.releaseLock();}
}


// Optional isolated demo: fixed synthetic subject or marked project-reference body.
// No arbitrary email text, snippets, or login codes are forwarded.
const DEMO_CHANNEL_ID = '1577627526782656653';
function demoSender_(props) {
  const sender=(props.getProperty('DEMO_SENDER_EMAIL')||'').trim().toLowerCase();
  if(!/^[a-z0-9._+-]+@[a-z0-9.-]+\.[a-z]{2,}$/i.test(sender) || /(^|\.)navigraph\.com$/i.test(sender.split('@')[1])) throw new Error('Configure a non-Navigraph demo sender address.');
  return sender;
}
function demoWebhook_() {
  const url = PropertiesService.getScriptProperties().getProperty('DISCORD_DEMO_WEBHOOK') || '';
  if (!/^https:\/\/discord\.com\/api\/webhooks\/[0-9]{17,20}\/[A-Za-z0-9_-]+$/.test(url)) throw new Error('Configure DISCORD_DEMO_WEBHOOK.');
  const r = UrlFetchApp.fetch(url,{method:'get',muteHttpExceptions:true,followRedirects:false});
  if(r.getResponseCode()!==200 || String(JSON.parse(r.getContentText()).channel_id)!==DEMO_CHANNEL_ID) throw new Error('Demo webhook must belong to the configured request channel.');
  return url;
}
function demoReference_(m, sender, start, end, until) {
  const received=Number(m.internalDate);
  if (!Number.isFinite(received) || received<start || received>=end || received>until) return null;
  const h=Object.fromEntries((m.payload?.headers||[]).map(x=>[x.name.toLowerCase(),x.value]));
  const from=(h.from||'').trim(), match=from.match(/<([^<>]+)>$/);
  if((match?match[1]:from).toLowerCase()!==sender) return null;
  const ref=(h.subject||'').match(/^NAVCORE Simulation (DEMO-[A-Z0-9]{6,24})$/);
  return ref ? ref[1] : null;
}
// Synthetic project references only. Fixed subject, explicit demo marker,
// and DEMO-prefixed project reference. Do not forward arbitrary email text.
function demoBodyText_(html) {
  return html
    .replace(/<!--[\s\S]*?-->/g,'')
    .replace(/<(script|style)\b[^>]*>[\s\S]*?<\/\1\s*>/gi,'')
    .replace(/<\/?(?:p|div|br|tr|td|th|h[1-6]|li|table)\b[^>]*>/gi,'\n')
    .replace(/<[^>]*>/g,'')
    .replace(/&nbsp;|&#160;|&#xA0;/gi,' ')
    .replace(/&amp;/gi,'&');
}
function demoBodyReference_(text) {
  if(typeof text!=='string' || text.length>131072) return null;
  const lines=text.replace(/\r\n?/g,'\n').split('\n').map(x=>x.trim()).filter(Boolean);
  if(!lines.includes('NAVCORE DEMO ONLY')) return null;
  const found=[];
  for(let i=0;i<lines.length;i++){
    const same=lines[i].match(/^Project reference:\s*(DEMO-[A-Z0-9]{6,24})$/);
    if(same) found.push(same[1]);
    else if(lines[i]==='Project reference:' && /^DEMO-[A-Z0-9]{6,24}$/.test(lines[i+1]||'')) found.push(lines[i+1]);
  }
  return found.length===1 ? found[0] : null;
}
function demoBodyFromMessage_(id) {
  const full=Gmail.Users.Messages.get('me',id,{format:'full',fields:'payload'});
  const found=new Set();
  let partCount=0;
  function visit(part,depth) {
    if(!part || depth>8 || ++partCount>60) return;
    if(part.filename || (part.headers||[]).some(h=>String(h.name).toLowerCase()==='content-disposition' && /^\s*attachment\b/i.test(h.value))) return;
    if(/^multipart\/(?:alternative|mixed|related)$/i.test(part.mimeType||'')){
      for(const child of (part.parts||[])) visit(child,depth+1);
      return;
    }
    if(!/^text\/(?:plain|html)$/i.test(part.mimeType||'')) return;
    const data=part.body?.data;
    if(typeof data!=='string'||data.length>180000||Number(part.body.size)>131072) return;
    const bytes=Utilities.base64DecodeWebSafe(data+'='.repeat((4-data.length%4)%4));
    const text=Utilities.newBlob(bytes).getDataAsString('UTF-8');
    const ref=demoBodyReference_(/^text\/html$/i.test(part.mimeType)?demoBodyText_(text):text);
    if(ref) found.add(ref);
  }
  visit(full?.payload,0);
  return found.size===1 ? Array.from(found)[0] : null;
}
function isDemoBodyEnvelope_(m,sender,start,end,until) {
  const received=Number(m.internalDate);
  if(!Number.isFinite(received)||received<start||received>=end||received>until) return false;
  const h=Object.fromEntries((m.payload?.headers||[]).map(x=>[x.name.toLowerCase(),x.value]));
  const from=(h.from||'').trim(),match=from.match(/<([^<>]+)>$/);
  return (match?match[1]:from).toLowerCase()===sender && h.subject==='NAVCORE Simulation';
}
function prepareDemo() {
  const props=PropertiesService.getScriptProperties();
  demoSender_(props);
  demoWebhook_();
}
// V5: only newly accepted windows, synthetic references, one editable result per request.
function demoEmbeds_(items,w) {
  const sorted=items.slice().sort((a,b)=>a.received-b.received || a.id.localeCompare(b.id));
  const latest=sorted[sorted.length-1];
  const row=(x,n)=>'**ลำดับที่ '+n+' · '+x.ref+'**\nได้รับเมื่อ <t:'+Math.floor(x.received/1000)+':T>';
  const embeds=[];
  if(sorted.length>1) embeds.push({title:'รายการก่อนหน้า',description:sorted.slice(0,-1).map((x,i)=>row(x,i+1)).join('\n\n'),color:8421504});
  embeds.push({title:'🔴 รายการล่าสุด',description:row(latest,sorted.length),color:16724787,footer:{text:'ข้อมูลจำลอง'},timestamp:new Date(latest.received).toISOString()});
  return embeds;
}
function scanDemo_(props,w,windowKey) {
  if(!props.getProperty('DISCORD_DEMO_WEBHOOK') || w.demoVersion!==5) return;
  let phase='sender configuration';
  try {
    const sender=demoSender_(props);
    const start=w.start-WINDOW_MS, until=Math.min(Date.now(),w.end);
    if(until<start) return;
    const items=Array.isArray(w.demoItems)?w.demoItems.slice():[];
    const known=new Set(items.map(x=>x.id));
    const newItems=[];
    let token;
    do {
      phase='Gmail list';
      const page=Gmail.Users.Messages.list('me',{
        q:'from:'+sender+' subject:"NAVCORE Simulation" after:'+Math.floor(start/1000)+' before:'+Math.ceil((until+1000)/1000),
        maxResults:100,pageToken:token,fields:'messages(id),nextPageToken'
      }) || {};
      for(const item of (page.messages||[])){
        if(known.has(item.id) || props.getProperty('seen:demo:'+item.id)) continue;
        phase='Gmail metadata';
        const m=Gmail.Users.Messages.get('me',item.id,{format:'metadata',metadataHeaders:['From','Subject'],fields:'internalDate,payload(headers(name,value))'});
        let ref=demoReference_(m,sender,start,w.end,until);
        if(!ref && isDemoBodyEnvelope_(m,sender,start,w.end,until)){
          phase='synthetic project body';
          ref=demoBodyFromMessage_(item.id);
        }
        if(!ref) continue;
        known.add(item.id);
        newItems.push({id:item.id,ref:ref,received:Number(m.internalDate)});
      }
      token=page.nextPageToken;
    } while(token);
    if(!newItems.length){console.info('NAVCORE DEMO no new matching message');return;}
    // Bound script property and embed lengths. Keep the newest 20 in this request.
    const combined=items.concat(newItems).sort((a,b)=>a.received-b.received || a.id.localeCompare(b.id));
    const retained=combined.slice(-20);
    const embeds=demoEmbeds_(retained,w);
    if(combined.length>20) embeds[0].description+='\nแสดงเฉพาะ 20 รายการล่าสุด';
    phase='webhook verification';
    const url=demoWebhook_();
    const prior=typeof w.demoMessageId==='string' && /^[0-9]{17,20}$/.test(w.demoMessageId)?w.demoMessageId:null;
    phase='Discord demo delivery';
    const payload={allowed_mentions:{parse:[]},embeds:embeds};
    if(!prior) payload.username='NAVCORE Security';
    const response=UrlFetchApp.fetch(prior?url+'/messages/'+prior:url+'?wait=true',{
      method:prior?'patch':'post',contentType:'application/json',muteHttpExceptions:true,followRedirects:false,payload:JSON.stringify(payload)
    });
    const status=response.getResponseCode();
    if(status<200 || status>=300) throw new Error('Discord notification failed: HTTP '+status);
    const result=JSON.parse(response.getContentText());
    if(!result || !/^[0-9]{17,20}$/.test(String(result.id)) || String(result.channel_id)!==DEMO_CHANNEL_ID) throw new Error('Unexpected demo delivery response');
    phase='demo delivery bookkeeping';
    w.demoMessageId=String(result.id);
    w.demoItems=retained;
    const updates={};
    updates[windowKey]=JSON.stringify(w);
    for(const item of newItems) updates['seen:demo:'+item.id]=String(Date.now());
    props.setProperties(updates);
    console.info('NAVCORE DEMO delivered: '+newItems.length+' new reference(s)');
  } catch(err) {
    const msg=String(err && err.message || '');
    const status=msg.match(/^Discord notification failed: HTTP ([0-9]{3})$/);
    console.warn('NAVCORE DEMO failed at '+phase+(status?' (HTTP '+status[1]+')':''));
    throw new Error('Synthetic demo scan failed');
  }
}
