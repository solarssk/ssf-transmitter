const fs=require("node:fs");
const assert=require("node:assert/strict");
const screens=JSON.parse(fs.readFileSync(process.argv[2]));
const offline=`
const sample = el("sample");
const sampleTime = Math.floor(Date.now()/1000);
const completed = {history_recorded:true,status:"ok",created:2,updated:5,skipped:0,conflicts:0,errors:0};
const partial = {status:"partial",created:1,updated:3,skipped:2,conflicts:1,errors:0};
let demoData, authorized;
function initialData(ready) {
  const supported=["credential-change","session-revoked","verification"];
  return {
    receiver:{revision:"1",pending:0,host:ready?"receiver.example.org":"",status:ready?"enabled":null,
      audience:ready?"https://receiver.example.org":"",supported,events:supported},
    webhook:{revision:"1",mode:"bearer",enabled:true,url:"https://ssf.example.org/webhook/authentik",sequence:0,received:ready?sampleTime-250:null},
    queue:{revision:"1",pending:0,blocked:0,reasons:{}},
    diagnostics:{version:"1.0.0-beta (preview)",preflight_passed:true,signing_key:{kid:"sample-key-id",algorithm:"RS256",count:1}},
    sync:{busy:false,retry_after:0,authorization_revision:"a".repeat(64)},
    oidc:{revision:"1",issuer:"https://sso.example.org/application/o/ssf/",client_id:"ssf-console",
      admin_group:"ssf-admins",viewer_group:"ssf-viewers",callback:"https://ssf.example.org/admin/oidc/callback"}
  };
}
let sampleConfig = {
  revision:0, values:{group_id:null,sync_interval:3600,update_mode:"patch_all",allow_username_recovery:false},
  sources:{group_id:"default",sync_interval:"default",update_mode:"default",allow_username_recovery:"default"}
};
async function request(endpoint, changes) {
  if(sample.value==="expired") { endSession(); throw new Error(); }
  if(endpoint==="connections") {
    if(listener && Object.hasOwn(listener,"initial")) {
      demoData.webhook.sequence++;
      demoData.webhook.received=Math.floor(Date.now()/1000);
    }
    return JSON.parse(JSON.stringify(demoData));
  }
  if(endpoint==="receiver") {
    const s=demoData.receiver;
    if(changes.action==="delete") demoData.receiver=initialData(false).receiver;
    if(changes.action==="register"||changes.action==="edit") {
      if(changes.endpoint) s.host=new URL(changes.endpoint).hostname;
      s.audience=changes.audience; s.events=changes.events;
      if(!s.status)s.status="enabled";
    }
    if(changes.action==="pause")s.status="paused";
    if(changes.action==="resume")s.status="enabled";
    return {ok:true};
  }
  if(endpoint==="webhook"){
    Object.assign(demoData.webhook,{enabled:changes.enabled,mode:changes.mode,received:null});return {ok:true};
  }
  if(endpoint==="probe")return {ok:true};
  if(endpoint==="sync")return completed;
  if(endpoint==="queue"){
    const queue=demoData.queue;
    const field=changes.action==="discard_pending"?"pending":"blocked";
    const affected=queue[field];queue[field]=0;
    if(field==="blocked")queue.reasons={};
    return {affected};
  }
  if(endpoint==="oidc"){
    for(const k of ["issuer","client_id","admin_group","viewer_group"])demoData.oidc[k]=changes[k];
    return {ok:true};
  }
  if(endpoint==="settings") {
    if(changes){
      sampleConfig.revision++;
      for(const field of Object.keys(sampleConfig.values)) {
        if (field in changes) {
          sampleConfig.values[field]=changes[field];
          sampleConfig.sources[field]=changes[field]===null?"default":"database";
        }
      }
    }
    return JSON.parse(JSON.stringify(sampleConfig));
  }
  const viewer=sample.value==="viewer";
  const ready=authorized || viewer || sample.value==="healthy";
  const t=sampleTime;
  const run=viewer?partial:completed;
  return {observed_at:Math.floor(Date.now()/1000),stream:demoData.receiver.status,pending:viewer?12:0,blocked:viewer?2:0,
    capacity:10000,oldest_pending_at:viewer?t-1800:null,next_retry_at:viewer?t+120:null,
    last_accepted_at:demoData.receiver.status && sample.value!=="setup"?t-240:null,scim_enabled:true,apple_grant_stored:ready,
    next_sync_at:ready?t+2700:null,last_sync_at:ready?t-900:null,last_sync:ready?run:null,
    last_complete_at:ready?t-4500:null,
    syncs:ready?[[t-900,run],[t-4500,completed]]:[],
    deliveries:sample.value==="setup"?[]:[...(viewer?[[t-60,"retry_timeout"],[t-75,"blocked_receiver"]]:[]),
        [t-240,"delivered"],[t-640,"delivered"],[t-1320,"delivered"]]};
}
`;
const toolbar=`<aside lang="pl"><div class="wrap"><span>Demo offline · użyj fikcyjnych danych</span><select id="sample" aria-label="Scenariusz">
<option value="setup">Pierwsze uruchomienie</option><option value="healthy">Skonfigurowany panel</option>
<option value="viewer">Obserwator</option><option value="login">Logowanie</option><option value="expired">Sesja wygasła</option></select></div></aside>`;
const css=`aside {background:var(--page);border-bottom:1px solid var(--line);font-size:12px;color:var(--muted)}
aside .wrap {display:flex;align-items:center;justify-content:space-between;padding:6px 0}
#sample {font-size:13px;width:auto;padding:0 12px}
.welcome {min-height:85svh}
.sample-line:has(button:not([hidden])) {display:flex;justify-content:flex-end;padding:10px 0}
#fill {color:var(--accent)}
@media(max-width:600px){aside .wrap {gap:12px} #sample{max-width:56%}}`;
const login=screens.login.body.match(/<main[\s\S]*?<\/main>/)[0].replace('class="welcome"','class="welcome" hidden').replace(/href="[^"]+"/,'href="#directory" id="start"');
const simulation=`
function demoScene(value) {
  sample.value=value;
  stopListening();
  expired=false;
  authorized=false;
  unsaved.clear();
  connections=undefined; snapshot=undefined; settings=undefined;
  step=-1;
  el("guide").hidden=el("guide-nav").hidden=el("setup").hidden=true;
  el("snapshot").hidden=true;
  text("setup-label","Setup guide");
  demoData=initialData(value!=="setup");
  for(const key of sections) { formFor(key).reset(); showResult(key,""); }
  try {history.replaceState(null,"",location.href.split("#")[0])} catch {}

  el("login").hidden=el("notice").hidden=true;
  el("refresh").hidden=el("logout").hidden=document.querySelector(".tabs").hidden=false;
  admin=value!=="viewer";
  for(const tab of allTabs){
    tab.hidden = !admin && tab.hasAttribute("data-manage");
    el(tab.getAttribute("aria-controls")).hidden=true;
  }
  tabs=allTabs.filter(tab=>!tab.hidden);
  el("open-stream").hidden=el("hook-overview").hidden=!admin;
  el("discovery").hidden=admin;
  el("apple").hidden=!admin;
  el("settings-panel").hidden=!admin;
  document.querySelector(".columns").classList.toggle("viewer",!admin);
  document.querySelector(".role").textContent=admin?"Administrator":"Viewer · Read only";
  const signIn=value==="login";
  document.querySelector(".welcome").hidden=!signIn;
  document.querySelector("header").hidden=workspace.hidden=signIn;
  if(signIn)return;
  selectTab("overview");
  refresh();
}
sample.onchange=()=>demoScene(sample.value);
el("logout").onsubmit=event=>{event.preventDefault();demoScene("login")};
for(const id of ["login","start"]) el(id).onclick=e=>{e.preventDefault();demoScene("setup")};
el("fill").onclick=()=>{
  el("endpoint").value="https://receiver.example.org/events";
  el("audience").value="https://receiver.example.org";
  el("endpoint").dispatchEvent(new Event("input",{bubbles:true}));
};
el("open-discovery").onclick=el("discovery").onclick=(e)=>{e.preventDefault();return confirmAction("Discovery document",["Issuer · https://idp.example.com/application/o/apple-id/","Delivery method · Push"],"This offline example uses sample data.","Close",()=>{});};
demoScene("setup");
`;
let html=screens.admin.body.replace('<body>','<body>'+toolbar+login)
.replace('</style>',css+'</style>').replace(/nonce="[^"]+"/g,"")
.replace('<head>',`<head><meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; form-action 'none'; base-uri 'none'">`)
.replaceAll(/<input type="hidden"[^>]+>/g,'')
.replaceAll(/method="post" action="[^"]+"/g,'')
.replaceAll(/data-(overview|settings)="[^"]+"/g,'')
.replace(/id="discovery" href="[^"]+"/,'id="discovery" href="#discovery"')
.replace('<fieldset class="card-body">','<fieldset class="card-body"><div class="sample-line"><button type="button" id="fill">Use sample receiver</button></div>')
.replace('Start listening, then send a test notification from Authentik. Any new authenticated request will count.', 'Listen to simulate an incoming Authentik request after four seconds.')
.replace('Received an authenticated request.', 'Demo · simulated webhook received.')
.replace('Listen for 60 seconds','Simulate incoming webhook')
.replace('Listen for 60 seconds','Simulate incoming webhook')
.replace('Local authentication and mapping passed.','Demo · simulated local check passed.')
.replace('Test SET accepted · HTTP 202.', 'Demo · simulated HTTP 202.')
.replace('Receiver verified · HTTP 202. Changes saved.', 'Demo · simulated HTTP 202. Changes saved.')
.replace('location.assign(result.url);','throw new Error();')
.replace('!location.hash && !data.receiver.status','sample.value==="setup" && !data.receiver.status')
.replace('el("open-discovery").href = el("discovery").href;', 'el("open-discovery").setAttribute("href","#discovery");')
.replace('existing = !!data.status;', 'existing = !!data.status; el("fill").hidden=existing;')
.replace('A successful admin login applies these settings and ends all console sessions. Sign in again to continue.', 'Simulate an administrator sign-in. Use sample values only.')
.replace('Administrator login verified.', 'Demo · administrator login simulated.')
.replace('Authorization starts a sync that can change Apple accounts.', 'Simulate Apple authorization with sample data.')
.replace(/href="https:[^"]+\/admin\/login"/g,'href="#directory"')
.replace(/async function request[\s\S]*?const timestamp =/,offline+'\nconst timestamp =')
.replace('const admin =','let admin =').replace('() => el("apple").submit()', '() => { authorized=true; refresh(); }')
.replace('selectTab(location.hash.slice(1));\nwindow.addEventListener("DOMContentLoaded", refresh);\n</script>',simulation+'\n</script>')
.replaceAll('ssf.theme','ssf.preview.theme');
assert(html.includes('demoScene("setup");'));
assert(!/name="csrf"|private-subject|test-client-secret|(?:src|href|action)="https?:|fetch\(|\.submit\(\)/.test(html));
fs.writeFileSync(process.argv[3],html);
