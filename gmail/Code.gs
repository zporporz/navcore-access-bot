// NAVCORE: metadata-only email arrival alerts to a private admin channel.
const ADMIN_CHANNEL_ID = '1577627560928346112';
const SENDER = 'noreply@auth.navigraph.com';
const SUBJECT = 'Navigraph access code';
const WINDOW_MS = 60 * 60 * 1000;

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

function installMonitor() {
  verifiedWebhook_();
  const lock = LockService.getScriptLock();
  lock.waitLock(10000);
  try {
    const props = PropertiesService.getScriptProperties();
    // First installation starts at the current time, not the existing inbox backlog.
    if (!props.getProperty('MONITOR_STARTED_MS')) props.setProperty('MONITOR_STARTED_MS',String(Date.now()));
    ScriptApp.getProjectTriggers().filter(t=>t.getHandlerFunction()==='checkNavigraphMail')
      .forEach(t=>ScriptApp.deleteTrigger(t));
    ScriptApp.newTrigger('checkNavigraphMail').timeBased().everyMinutes(1).create();
  } finally { lock.releaseLock(); }
}

function checkNavigraphMail() {
  const lock = LockService.getScriptLock();
  if (!lock.tryLock(1000)) return;
  try {
    const props = PropertiesService.getScriptProperties();
    const start = Number(props.getProperty('MONITOR_STARTED_MS'));
    if (!start) throw new Error('Run installMonitor first.');
    const now = Date.now();
    const since = Math.max(start,now-WINDOW_MS);
    const url = verifiedWebhook_();
    const all = props.getProperties();
    Object.keys(all).filter(k=>k.startsWith('seen:') && Number(all[k])<now-2*WINDOW_MS)
      .forEach(k=>props.deleteProperty(k));
    let token;
    do {
      const page = Gmail.Users.Messages.list('me',{
        q:'from:'+SENDER+' subject:"'+SUBJECT+'" after:'+Math.floor(since/1000),
        maxResults:100,pageToken:token,fields:'messages(id),nextPageToken'
      });
      for (const item of (page.messages||[])) {
        const key = 'seen:'+item.id;
        if (props.getProperty(key)) continue;
        const m = Gmail.Users.Messages.get('me',item.id,{
          format:'metadata',metadataHeaders:['From','Subject'],
          fields:'internalDate,payload(headers(name,value))'
        });
        const received = Number(m.internalDate);
        if (!Number.isFinite(received)||received<since||received>now) continue;
        const h = Object.fromEntries((m.payload.headers||[]).map(x=>[x.name.toLowerCase(),x.value]));
        const raw = (h.from||'').trim();
        const match = raw.match(/<([^<>]+)>$/);
        const sender = (match?match[1]:raw).toLowerCase();
        if (sender!==SENDER || (h.subject||'').trim()!==SUBJECT) continue;
        postNotice_(url,'NAVCORE | Navigraph Security Notice',
          'A new Navigraph sign-in verification email arrived. Review it directly in your own Gmail account. This notice does not identify the person attempting to sign in.',received);
        props.setProperty(key,String(now));
      }
      token=page.nextPageToken;
    } while(token);
  } finally { lock.releaseLock(); }
}
