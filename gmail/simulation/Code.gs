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
    if (!props.getProperty(key)) props.setProperty(key,JSON.stringify({start:p.start,end:p.start+WINDOW_MS,done:false}));
    // Even a retry can restore a missing trigger; completed windows cannot be reopened.
    if (!JSON.parse(props.getProperty(key)).done) schedule_();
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


// Optional isolated demo: fixed synthetic subject format only.
// No message body, snippet, arbitrary email content or login codes are forwarded.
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
function prepareDemo() {
  const props=PropertiesService.getScriptProperties();
  demoSender_(props);
  demoWebhook_();
}
function scanDemo_(props,w,windowKey) {
  if(!props.getProperty('DISCORD_DEMO_WEBHOOK') || w.demoDelivered) return;
  let phase='sender configuration';
  try {
  const sender=demoSender_(props);
  const until=Math.min(Date.now(),w.end);
  if(until<w.start) return;
  let token;
  do {
    phase='Gmail list';
    const page=Gmail.Users.Messages.list('me',{
      q:'from:'+sender+' subject:"NAVCORE Simulation" after:'+Math.floor(w.start/1000)+' before:'+Math.ceil((until+1000)/1000),
      maxResults:100,pageToken:token,fields:'messages(id),nextPageToken'
    }) || {};
    console.info('NAVCORE DEMO candidates: '+(page.messages||[]).length);
    for(const item of (page.messages||[])){
      const key='seen:demo:'+item.id;
      if(props.getProperty(key)) continue;
      phase='Gmail metadata';
      const m=Gmail.Users.Messages.get('me',item.id,{format:'metadata',metadataHeaders:['From','Subject'],fields:'internalDate,payload(headers(name,value))'});
      phase='demo format validation';
      const ref=demoReference_(m,sender,w.start,w.end,until);
      if(!ref) {console.info('NAVCORE DEMO candidate did not match');continue;}
      phase='webhook verification';
      const url=demoWebhook_();
      phase='Discord demo delivery';
      postNotice_(url,'NAVCORE | Simulation Result',
        'Reference: **'+ref+'**\nStatus: Delivered successfully\nSynthetic test data only.',Number(m.internalDate));
      phase='demo delivery bookkeeping';
      props.setProperty(key,String(Date.now()));
      w.demoDelivered=true;
      props.setProperty(windowKey,JSON.stringify(w));
      console.info('NAVCORE DEMO delivered');
      return;
    }
    token=page.nextPageToken;
  } while(token);
  console.info('NAVCORE DEMO no matching message');
  } catch(err) {
    const msg=String(err && err.message || '');
    const status=msg.match(/^Discord notification failed: HTTP ([0-9]{3})$/);
    console.warn('NAVCORE DEMO failed at '+phase+(status?' (HTTP '+status[1]+')':''));
    throw new Error('Synthetic demo scan failed');
  }
}
