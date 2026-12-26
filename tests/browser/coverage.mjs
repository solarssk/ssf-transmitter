/** Exercise the unmodified console scripts in Chromium against an isolated, synthetic HTTP API. */
import assert from "node:assert/strict";
import {spawn} from "node:child_process";
import {readFile, writeFile, mkdtemp, rm} from "node:fs/promises";
import {createServer} from "node:http";
import {tmpdir} from "node:os";
import {join} from "node:path";

const fixtures = JSON.parse(await readFile(process.argv[2], "utf8"));
const paths = ["app/static/console/console.js", "app/static/console/integrations.js"];
const sources = await Promise.all(paths.map(path => readFile(path, "utf8")));
const [before, after] = sources[0].split("/* integrations */");
const coverage = sources.map(source => source.split("\n").map(() => 0));
const root = "/shared-signals/admin";
const now = Math.floor(Date.now()/1000);
const events = ["https://schemas.openid.net/secevent/caep/event-type/credential-change", "https://schemas.openid.net/secevent/ssf/event-type/verification"];
const completed = {history_recorded:true,status:"ok",created:2,updated:1,skipped:0,conflicts:0,errors:0};
const data = {
  queue:{revision:"1",pending:0,blocked:0,reasons:{}},
  diagnostics:{version:"beta",preflight_passed:true,signing_key:{kid:"public-key",algorithm:"RS256",count:1}},
  sync:{busy:false,retry_after:0,authorization_revision:"a".repeat(64)},
  receiver:{revision:"1",pending:0,host:"",status:null,audience:"",supported:events,events},
  webhook:{revision:"1",mode:"bearer",enabled:true,url:"https://ssf.example.test/webhook/authentik",sequence:0,received:null},
  oidc:{revision:"1",issuer:"https://id.example.test/application/o/console/",client_id:"console",admin_group:"admins",viewer_group:"viewers",callback:"https://ssf.example.test/admin/oidc/callback"}
};
const settings = {revision:0,values:{group_id:null,sync_interval:3600,update_mode:"patch_all",allow_username_recovery:false},
  sources:{group_id:"default",sync_interval:"default",update_mode:"default",allow_username_recovery:"default"}};
const received = [];
let scene = "admin", failure = null, scim = true, stored = false, history = false;
let latestSync = completed;
function overview() {
  const d = data.receiver;
  return {observed_at:now,stream:d.status,pending:d.pending,blocked:history?2:0,capacity:100,
    oldest_pending_at:history?now-7200:null,next_retry_at:history?now-10:null,last_accepted_at:history?now-20:null,
    scim_enabled:scim,apple_grant_stored:stored,next_sync_at:stored?now+600:null,last_sync_at:stored?now-50:null,
    last_sync:stored?latestSync:null,last_complete_at:stored?now-50:null,
    deliveries:history?[[now-20,"delivered"],[now-30,"cancelled"],[now-60,"retry_timeout"]]:[],
    syncs:stored?[[now-50,completed]]:[]};
}
let serverError;
let holdConnections = false, releaseConnections = null;
const waitForHeldConnection = async () => {
  for (let i=0;i<100;i++) {
    if (releaseConnections) return;
    await new Promise(resolve=>setTimeout(resolve,100));
  }
  throw new Error("Missing delayed connections request");
};
const server = createServer(async (req,res)=>{
  try {
    const url = new URL(req.url,"http://127.0.0.1");
    if (url.pathname === root && req.method === "GET") {
      const fixture=fixtures[scene];
      const body=fixture.body.replaceAll("https://idp.example.com",origin).replaceAll('name="csrf" value=""','name="csrf" value="fixture-csrf"');
      res.writeHead(200, {"Content-Type":"text/html; charset=utf-8",...fixture.headers});
      res.end(body);return;
    }
    const route=url.pathname.slice(root.length+1);
    if (!url.pathname.startsWith(root+"/")) {res.writeHead(404).end();return}
    if (route === "trial-done" || route === "apple-scim/authorize") {
      received.push({route,method:req.method});res.writeHead(200,{"Content-Type":"text/plain"}).end("Synthetic callback");return;
    }
    if(failure?.route===route && failure.method===req.method){
      const code=failure.status;failure=null;res.writeHead(code,{"Content-Type":"application/json"}).end("{}");return;
    }
    if (route==="connections" && req.method==="GET" && holdConnections) {
      holdConnections=false;
      await new Promise(resolve=>{releaseConnections=resolve;});
      releaseConnections=null;
    }
    let body, actionResult;
    if(req.method==="PATCH"){
      assert.equal(req.headers["x-csrf-token"],"fixture-csrf");
      const chunks=[];for await(const chunk of req)chunks.push(chunk);
      body=JSON.parse(Buffer.concat(chunks).toString());
      received.push({route,body});
      if(route==="receiver"){
        const s=data.receiver;
        if(body.revision!==s.revision){res.writeHead(409,{"Content-Type":"application/json"}).end("{}");return;}
        if(body.action==="delete"){Object.assign(s,{status:null,host:"",audience:"",pending:0})}
        if(["register","edit"].includes(body.action)){
          if(body.endpoint)s.host=new URL(body.endpoint).hostname;
          s.audience=body.audience;s.events=body.events;s.status??="enabled";
        }
        if(body.action==="pause")s.status="paused";
        if(body.action==="resume")s.status="enabled";
        if(body.action!=="verify")s.revision=String(Number(s.revision)+1);
      }else if(route==="webhook"){
        assert.equal(body.revision,data.webhook.revision);
        Object.assign(data.webhook,{mode:body.mode,enabled:body.enabled,received:null,revision:String(Number(data.webhook.revision)+1)});
      }else if(route==="queue"){
        assert.equal(body.confirm,true);
        assert.equal(body.revision,data.queue.revision);
        const pending = body.action==="discard_pending";
        actionResult={affected:pending?data.queue.pending:data.queue.blocked};
        if(pending)data.queue.pending=0;
        else {data.queue.blocked=0;data.queue.reasons={};}
        data.queue.revision=String(Number(data.queue.revision)+1);
        settings.revision++;
      }else if(route==="sync"){
        assert.equal(body.revision,String(settings.revision));
        assert.equal(body.authorization_revision,data.sync.authorization_revision);
        actionResult=completed;
      }else if(route==="settings"){
        assert.equal(body.revision,settings.revision);
        for(const key of Object.keys(settings.values))if(key in body){settings.values[key]=body[key];settings.sources[key]="database"}
        settings.revision++;
      }
    }
    const result = actionResult ?? (route==="overview"?overview():route==="connections"?data:route==="settings"?settings:
      route==="oidc"?{url:origin+root+"/trial-done"}:{ok:true});
    res.writeHead(200,{"Content-Type":"application/json","Cache-Control":"no-store"}).end(JSON.stringify(result));
  }catch(error){serverError=error;res.writeHead(500).end()}
});
await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
const origin="http://127.0.0.1:"+server.address().port;
const temp=await mkdtemp(join(tmpdir(),"ssf-coverage-"));
const browser=spawn(process.env.CHROME_BIN||"google-chrome",["--headless","--disable-dev-shm-usage","--no-first-run","--no-default-browser-check",
  "--remote-debugging-port=0","--remote-debugging-address=127.0.0.1","--user-data-dir="+temp,"about:blank"],
  {stdio:["ignore","ignore","inherit"]});
const sleep=ms=>new Promise(resolve=>setTimeout(resolve,ms));
let socket,sequence=0;
const pending=new Map(),errors=[];
try{
  let port;
  for(let i=0;i<600;i++){
    try {port=(await readFile(join(temp,"DevToolsActivePort"),"utf8")).split("\n")[0];break}
    catch {if(browser.exitCode!==null)throw new Error("Browser exited");await sleep(100)}
  }
  assert(port,"Chromium DevTools port missing");
  const targets=await (await fetch("http://127.0.0.1:"+port+"/json/list")).json();
  socket=new WebSocket(targets.find(t=>t.type==="page").webSocketDebuggerUrl);
  await new Promise((ok,fail)=>{socket.onopen=ok;socket.onerror=fail});
  socket.onmessage=event=>{
    const message=JSON.parse(event.data);
    if(message.id&&pending.has(message.id)){
      const {ok,fail}=pending.get(message.id);pending.delete(message.id);
      if(message.error)fail(new Error(message.error.message));else ok(message.result);
    }
    if(message.method==="Runtime.exceptionThrown")errors.push(message.params.exceptionDetails.text);
  };
  const call=(method,params={})=>new Promise((ok,fail)=>{
    const id=++sequence;pending.set(id,{ok,fail});socket.send(JSON.stringify({id,method,params}));
  });
  const js=async expression=>{
    const r=await call("Runtime.evaluate",{expression,returnByValue:true,awaitPromise:true});
    assert(!r.exceptionDetails,JSON.stringify(r.exceptionDetails));return r.result.value;
  };
  const wait=async expression=>{
    for(let i=0;i<100;i++){if(await js(expression))return;await sleep(100)}
    throw new Error("Timed out: "+expression);
  };
  const element=id=>"document.getElementById("+JSON.stringify(id)+")";
  const click=async id=>{await js(element(id)+".click()");await sleep(80)};
  const edit=async(id,value)=>js("(()=>{const e="+element(id)+";if(e.type==='checkbox')e.checked="+JSON.stringify(value)+";else e.value="+JSON.stringify(value)+";e.dispatchEvent(new Event('input',{bubbles:true}));})()");
  const expectText=async(id,f)=>wait(element(id)+".textContent.includes("+JSON.stringify(f)+")");
  const tab=async id=>{await click("tab-"+id);await wait("!"+element(id)+".hidden")};
  const confirm=async()=>{await wait(element("review")+".open");await click("confirm")};
  const submit=async id=>js(element(id)+".dispatchEvent(new Event('submit',{bubbles:true,cancelable:true}))");
  await call("Runtime.enable");await call("Page.enable");await call("Debugger.enable");await call("Profiler.enable");
  await call("Page.addScriptToEvaluateOnNewDocument",{source:`
    window.fixtureCspViolations=[];
    document.addEventListener("securitypolicyviolation",event=>{
      window.fixtureCspViolations.push(event.violatedDirective);
    });
  `});

  await call("Profiler.startPreciseCoverage",{callCount:true,detailed:true});

  function record(index, start, end, ranges, originalOffset){
    let pos=0;
    for(const [line,text] of sources[index].split("\n").entries()){
      const first=text.search(/\S/);
      const offset=pos+first;
      if(first>=0 && offset>=originalOffset && offset<originalOffset+(end-start) && !text.trim().startsWith("//") && !text.trim().startsWith("/*")){
        const at=start+offset-originalOffset;
        const covering=ranges.filter(r=>r.startOffset<=at&&at<r.endOffset).sort((a,b)=>(a.endOffset-a.startOffset)-(b.endOffset-b.startOffset));
        if(covering.length)coverage[index][line]=Math.max(coverage[index][line],covering[0].count);
      }
      pos+=text.length+1;
    }
  }
  async function collect(){
    assert.deepEqual(await js("window.fixtureCspViolations"),[],"Unexpected console CSP violation");
    const report=await call("Profiler.takePreciseCoverage");
    for(const script of report.result){
      if(!script.url.startsWith(origin+root))continue;
      const {scriptSource:source}=await call("Debugger.getScriptSource",{scriptId:script.scriptId});
      const start=source.indexOf(before);
      if(start<0)continue;
      const ranges=script.functions.flatMap(f=>f.ranges);
      record(0,start,start+before.length,ranges,0);
      const middle=source.indexOf(sources[1],start+before.length);
      if(middle>=0)record(1,middle,middle+sources[1].length,ranges,0);
      const rest=source.indexOf(after,start+before.length+(middle>=0?sources[1].length:0));
      assert(rest>=0,"console source mapping failed");
      record(0,rest,rest+after.length,ranges,before.length+"/* integrations */".length);
    }
  }
  const navigate=async (kind,suffix="")=>{
    scene=kind;
    const search="?scene="+kind+suffix;
    await call("Page.navigate",{url:origin+root+search});
    await wait("location.search===" + JSON.stringify(search) + " && !!document.getElementById('snapshot') && !document.getElementById('snapshot').hidden");
  };
  await navigate("admin");
  await wait("!"+element("guide")+".hidden");
  assert(await js(element("continue")+".disabled"));
  await edit("endpoint","https://receiver.example.test/events");await edit("audience","apple");
  await submit("receiver-form");await confirm();await expectText("receiver-state","Enabled");
  await click("continue");await wait("!"+element("hook")+".hidden");
  await click("test-hook");await expectText("webhook-result","Local authentication");
  await click("listen");await expectText("arrival","Waiting");
  data.webhook.sequence++;data.webhook.received=now;
  await expectText("arrival","Received an authenticated request");
  await click("continue");await wait("!"+element("editor")+".hidden");
  await edit("sync_interval","2");await click("save");await confirm();await expectText("save-status","Changes saved");
  await click("continue");await click("previous");await click("continue");await click("continue");await click("continue");
  await wait(element("guide")+".hidden");
  await tab("stream");
  assert.equal(await js("document.querySelector('#events').closest('fieldset').getAttribute('aria-labelledby')"),"events-label");
  await click("toggle-stream");await confirm();await expectText("receiver-state","Paused");
  await click("toggle-stream");await confirm();await expectText("receiver-state","Enabled");
  // Only a change of destination, audience or events threatens the queue.
  data.receiver.pending=3;await click("refresh");await wait("!"+element("refresh")+".disabled");
  await edit("token","replacement-token");await submit("receiver-form");
  await expectText("consequence","3 pending deliveries stay queued.");
  await expectText("consequence","register again instead");await click("cancel");
  await edit("audience","other");await submit("receiver-form");
  await expectText("consequence","A change of audience, URL or events discards 3 pending deliveries.");await click("cancel");
  await js("document.querySelector('#receiver-form [data-discard]').click()");
  data.receiver.pending=0;await click("refresh");await wait("!"+element("refresh")+".disabled");
  await click("verify");await expectText("receiver-result","Test SET accepted");
  failure={route:"receiver",method:"PATCH",status:502};
  await click("verify");await expectText("receiver-result","did not confirm");
  await edit("audience","discarded");await js("document.querySelector('#receiver-form [data-discard]').click()");assert.equal(await js(element("audience")+".value"),"apple");
  holdConnections=true;
  await click("refresh");await waitForHeldConnection();
  await click("remove-stream");await wait(element("review")+".open");
  const reviewedRevision=data.receiver.revision;
  data.receiver.revision=String(Number(reviewedRevision)+1);
  data.receiver.host="replacement.example.test";
  releaseConnections();await wait("!"+element("refresh")+".disabled");
  await confirm();await expectText("receiver-result","Configuration or queue changed");
  assert.equal(received.at(-1).body.revision,reviewedRevision);
  assert.equal(data.receiver.host,"replacement.example.test");
  await click("refresh");await wait("!"+element("refresh")+".disabled");
  await tab("hook");await edit("intake",false);
  await submit("webhook-form");await confirm();await expectText("intake-state","Paused");
  assert(await js(element("test-hook")+".disabled"));
  await edit("intake",true);await edit("auth-mode","hmac");await edit("credential","fixture-secret".repeat(4));
  await submit("webhook-form");await confirm();await expectText("webhook-result","Webhook saved");
  await tab("directory");await wait("!"+element("editor")+".hidden");
  await edit("scope","group");await edit("group_id","705333c9-4088-47db-9572-a3386001c7d3");await edit("allow_username_recovery",true);
  failure={route:"settings",method:"PATCH",status:409};
  await click("save");await confirm();await expectText("settings-message","Someone saved newer settings");
  await click("reload");await confirm();await wait(element("settings-error")+".hidden");
  await tab("access");await edit("admins","new-admins");
  failure={route:"oidc",method:"PATCH",status:422};
  await submit("oidc-form");await confirm();await expectText("oidc-result","trusted issuer");
  await js("document.querySelector('#oidc-form [data-discard]').click()");
  await tab("overview");
  data.receiver.pending=1;
  await click("refresh");await expectText("queue-state","Pending");
  history=true;stored=true;latestSync={...completed,status:"failed",reason:"authorization_failed"};
  await click("refresh");await expectText("queue-state","Needs attention");
  await tab("directory");await expectText("connection-help","Apple rejected");
  await edit("unit","60");await edit("sync_interval","3");
  await click("save");await confirm();await expectText("save-status","Changes saved");
  assert.equal(await js(element("unit")+".value"),"60");
  await edit("unit","1");await edit("sync_interval","59");
  await click("save");await confirm();await expectText("save-status","Changes saved");
  assert.equal(await js(element("unit")+".value"),"1");
  await tab("overview");
  latestSync=completed;data.receiver.pending=100;
  await click("refresh");await expectText("queue-state","Queue full");
  await tab("deliveries");await expectText("attempts","Cancelled");
  Object.assign(data.queue,{pending:3,blocked:2,reasons:{key:1,receiver:1}});
  await click("refresh");await expectText("blocked-reasons","Encryption key unavailable");
  await click("discard-pending");await wait(element("review")+".open");
  await click("cancel");assert.equal(data.queue.pending,3);
  failure={route:"queue",method:"PATCH",status:409};
  await click("discard-pending");await confirm();await expectText("queue-result","The queue changed");
  await wait("!"+element("refresh")+".disabled");
  await click("discard-pending");await confirm();await expectText("queue-result","3 deliveries discarded");
  await wait("!"+element("refresh")+".disabled");
  await click("retry-blocked");await confirm();await expectText("queue-result","2 deliveries requeued for verification.");
  await wait("!"+element("refresh")+".disabled");
  Object.assign(data.queue,{blocked:2,reasons:{invalid:1,destination:1}});
  await click("refresh");await expectText("blocked-reasons","Invalid event");await expectText("blocked-reasons","Original receiver configuration required");
  failure={route:"queue",method:"PATCH",status:503};
  await click("discard-blocked");await confirm();await expectText("queue-result","Action could not be confirmed");
  await wait("!"+element("refresh")+".disabled");
  await click("discard-blocked");await confirm();await expectText("queue-result","2 deliveries discarded");
  await wait("!"+element("refresh")+".disabled");
  await tab("directory");await wait("!"+element("manual-sync")+".disabled");
  await edit("sync_interval","61");
  await tab("deliveries");
  Object.assign(data.queue,{pending:1});
  await click("refresh");await wait("!"+element("discard-pending")+".disabled");
  await click("discard-pending");await confirm();await expectText("queue-result","1 deliveries discarded");
  await wait("!"+element("refresh")+".disabled");
  await tab("directory");
  assert.equal(await js(element("sync_interval")+".value"),"61");
  assert(await js(element("manual-sync")+".disabled"));
  await click("discard");await click("refresh");await wait("!"+element("manual-sync")+".disabled");
  const grant=data.sync.authorization_revision;
  data.sync.authorization_revision=null;await click("refresh");await expectText("sync-availability","could not be verified");
  assert(await js(element("manual-sync")+".disabled"));
  data.sync.authorization_revision=grant;
  data.sync.busy=true;await click("refresh");await expectText("sync-availability","in progress");
  assert(await js(element("manual-sync")+".disabled"));
  data.sync.busy=false;data.sync.retry_after=60;
  await click("refresh");await expectText("sync-availability","cooldown");
  assert(await js(element("manual-sync")+".disabled"));
  data.sync.retry_after=0;await click("refresh");await wait("!"+element("manual-sync")+".disabled");
  failure={route:"sync",method:"PATCH",status:429};
  await click("manual-sync");await confirm();await expectText("manual-sync-result","Rate limited");
  await wait("!"+element("manual-sync")+".disabled");
  await click("manual-sync");await confirm();await expectText("manual-sync-result","Complete");
  await wait("!"+element("manual-sync")+".disabled");
  completed.history_recorded=false;
  await click("manual-sync");await confirm();await expectText("manual-sync-result","History not saved");
  completed.history_recorded=true;
  await wait("!"+element("manual-sync")+".disabled");
  failure={route:"sync",method:"PATCH",status:503};
  await click("manual-sync");await confirm();await expectText("manual-sync-result","Outcome unknown");
  await wait("!"+element("refresh")+".disabled");
  await tab("overview");await expectText("key-id","public-key");
  data.diagnostics.signing_key=null;data.diagnostics.preflight_passed=false;
  await click("refresh");await expectText("key-info","Unavailable");
  await tab("deliveries");
  await js(element("tab-deliveries")+".dispatchEvent(new KeyboardEvent('keydown',{key:'End',bubbles:true}))");
  await wait("!"+element("access")+".hidden");
  await click("theme");
  failure={route:"overview",method:"GET",status:503};
  await click("refresh");await expectText("notice","Could not load service data");
  await click("refresh");await wait(element("notice")+".hidden");
  await tab("hook");
  holdConnections=true;
  await click("refresh");await waitForHeldConnection();
  failure={route:"connections",method:"GET",status:401};
  await click("listen");await expectText("title","Session ended");
  releaseConnections();await wait("!"+element("refresh")+".disabled");
  assert(await js(element("snapshot")+".hidden"));
  await collect();
  await navigate("admin");
  await tab("directory");
  await wait("!"+element("manual-sync")+".disabled");
  failure={route:"sync",method:"PATCH",status:401};
  await click("manual-sync");await confirm();await expectText("title","Session ended");
  await expectText("notice","Sync outcome unknown");
  assert(await js("!"+element("notice")+".hidden"));
  await collect();
  await navigate("viewer");
  await tab("directory");await expectText("connection-help","Only administrators");
  assert(await js(element("manual-sync")+".hidden"));
  await tab("deliveries");assert(await js(element("queue-recovery")+".hidden"));
  scim=false;stored=false;data.receiver.status="disabled";
  await click("refresh");
  assert(await js(element("tab-stream")+".hidden"));
  await expectText("grant","Not configured");
  await tab("directory");
  failure={route:"overview",method:"GET",status:401};
  await click("refresh");await expectText("title","Session ended");
  await collect();
  // Verify keyboard traversal and real (nonce-protected) layout at both widths
  // with a long issuer, blocked deliveries and a real simulated HTTP 401.
  const keyCodes={Tab:9,Space:32,Escape:27,Home:36,End:35,ArrowLeft:37,ArrowRight:39};
  const key=async name=>{
    const params={key:name==="Space"?" ":name,code:name,windowsVirtualKeyCode:keyCodes[name]};
    const down=name==="Space"?{type:"keyDown",text:" ",unmodifiedText:" "}:{type:"rawKeyDown"};
    await call("Input.dispatchKeyEvent",{...down,...params});
    await call("Input.dispatchKeyEvent",{type:"keyUp",...params});
  };
  const focusByTab=async id=>{
    for(let i=0;i<40;i++){
      if(await js("document.activeElement.id==="+JSON.stringify(id)))return;
      await key("Tab");
    }
    assert.fail("Cannot reach "+id+" using Tab");
  };
  const layout=async (width,label)=>{
    const metrics=await js(`(()=>{
      const shown=e=>e.getClientRects().length&&!e.closest('[hidden]');
      const controls=[...document.querySelectorAll('button:not([role=tab]),a.button,input:not([type=checkbox]),select')].filter(shown);
      return {viewport:innerWidth,scrollWidth:document.documentElement.scrollWidth,
        controls:controls.map(e=>({id:e.id||e.textContent.trim(),height:Math.round(e.getBoundingClientRect().height)}))};
    })()`);
    assert.equal(metrics.viewport,width,label);
    assert(metrics.scrollWidth<=width+1,label+" horizontal overflow "+JSON.stringify(metrics));
    assert(metrics.controls.every(e=>e.height===(width===375?44:36)),label+" uneven controls "+JSON.stringify(metrics.controls));
  };
  const focusedTab=async id=>{
    await wait(element("tab-"+id)+".getAttribute('aria-selected')==='true' && !"+element(id)+".hidden");
    assert.equal(await js("document.activeElement.id"),"tab-"+id);
    assert.equal(await js("document.querySelectorAll('[role=tabpanel]:not([hidden])').length"),1);
    assert.equal(await js(`document.querySelectorAll('[role=tab][tabindex="0"]').length`),1);
    await wait(`(()=>{const t=document.activeElement.getBoundingClientRect();
      const p=document.querySelector('[role=tablist]').getBoundingClientRect();
      return t.left>=p.left-1&&t.right<=p.right+1&&t.top>=0&&t.bottom<=innerHeight;})()`);
  };
  scim=true;stored=true;history=true;latestSync=completed;
  Object.assign(data.receiver,{status:"enabled",pending:3});
  Object.assign(data.queue,{pending:3,blocked:2,reasons:{key:1,destination:1}});
  for(const width of [1440,375]){
    const height=width===375?900:1000;
    const resize=height=>call("Emulation.setDeviceMetricsOverride",{width,height,deviceScaleFactor:1,mobile:false});
    await resize(height);
    for(const theme of ["light","dark"]){
      const label=width+"px "+theme;
      await navigate("admin","&layout="+width+"-"+theme);
      await wait("!"+element("refresh")+".disabled");
      if(await js("document.documentElement.dataset.theme")!==theme)await click("theme");
      assert.equal(await js("document.documentElement.dataset.theme"),theme);
      assert(await js(element("issuer")+".textContent.length>200"),"Long issuer fixture missing");
      await focusByTab("tab-overview");await focusedTab("overview");
      await layout(width,label+" overview");
      // A compact viewport guarantees real vertical overflow at both widths.
      // Keep focus on Overview while scrolling it fully out of view.
      await resize(320);
      await js("window.scrollTo(0,document.documentElement.scrollHeight)");
      await wait("document.activeElement.id==='tab-overview' && document.activeElement.getBoundingClientRect().bottom<=0");
      await key("ArrowRight");await focusedTab("stream");
      await resize(height);
      await focusedTab("stream");
      await layout(width,label+" stream");
      for(const id of ["hook","deliveries","directory","access"]){
        await key("ArrowRight");await focusedTab(id);
        if(id==="directory")await wait("!"+element("editor")+".hidden");
        if(id==="deliveries"){
          await expectText("blocked-reasons","Original receiver configuration required");
          await expectText("blocked-reasons","Encryption key unavailable");
        }
        await layout(width,label+" "+id);
      }
      await key("ArrowRight");await focusedTab("overview");
      await key("ArrowLeft");await focusedTab("access");
      await key("Home");await focusedTab("overview");
      await key("End");await focusedTab("access");
      await key("ArrowLeft");await focusedTab("directory");
      await key("ArrowLeft");await focusedTab("deliveries");
      await wait("!"+element("retry-blocked")+".disabled");
      await focusByTab("retry-blocked");await key("Space");await wait(element("review")+".open");
      await layout(width,label+" recovery confirmation");
      await key("Escape");await wait("!"+element("review")+".open");
      assert.equal(await js("document.activeElement.id"),"retry-blocked","Dialog must restore focus");
      assert.equal(data.queue.blocked,2,"Cancelling recovery changed the queue");
      failure={route:"overview",method:"GET",status:401};
      await click("refresh");await expectText("title","Session ended");
      assert(await js(element("snapshot")+".hidden"));
      assert(await js("!"+element("login")+".hidden"));
      await layout(width,label+" expired session");
      await collect();
      console.log("Verified real console keyboard, layout, blocked queue, session and CSP: "+label);
    }
  }
  assert.deepEqual(errors,[]);
  assert(!serverError,serverError?.message);
  assert(received.some(r=>r.route==="webhook"&&r.body.mode==="hmac"));
  assert(received.some(r=>r.route==="settings"&&r.body.sync_interval===7200));
  const lcov=paths.map((path,i)=>{
    const lines=sources[i].split("\n").flatMap((line,j)=>line.trim()&&!line.trim().startsWith("//")&&!line.trim().startsWith("/*")?["DA:"+(j+1)+","+coverage[i][j]]:[]);
    assert(coverage[i].filter(Boolean).length>100,"No coverage collected for "+path);
    console.log(path+": "+coverage[i].filter(Boolean).length+" executed source lines");
    return ["TN:","SF:"+path,...lines,"end_of_record"].join("\n");
  }).join("\n")+"\n";
  await writeFile(process.argv[3],lcov);
}finally{
  socket?.close();browser.kill();server.close();await sleep(500);
  await rm(temp,{recursive:true,force:true,maxRetries:3});
}
