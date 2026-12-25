/** Browser smoke test for the console using the offline fixture and Chromium CDP. */
import assert from "node:assert/strict";
import {spawn} from "node:child_process";
import {mkdir, mkdtemp, readFile, rm, writeFile} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join, resolve} from "node:path";
import {pathToFileURL} from "node:url";

const output = resolve(process.argv[3]);
const file = pathToFileURL(resolve(process.argv[2])).href;
await mkdir(output,{recursive:true});
const profile = await mkdtemp(join(tmpdir(),"ssf-browser-"));
const browser = spawn(process.env.CHROME_BIN || "google-chrome", [
  "--headless", "--disable-dev-shm-usage", "--no-first-run", "--no-default-browser-check",
  "--remote-debugging-port=0", "--remote-debugging-address=127.0.0.1",
  "--user-data-dir="+profile, "--window-size=1440,1000", "about:blank"
], {stdio:["ignore","ignore","inherit"]});
const sleep = ms => new Promise(resolve=>setTimeout(resolve,ms));
let socket, sequence=0;
const pending = new Map(), errors = [];
try {
  let port;
  for(let i=0;i<600;i++){
    try {port=(await readFile(join(profile,"DevToolsActivePort"),"utf8")).split("\n")[0];break}
    catch {if(browser.exitCode!==null)throw new Error("Browser exited");await sleep(100)}
  }
  assert(port,"Chromium DevTools port missing");
  const targets=await (await fetch("http://127.0.0.1:"+port+"/json/list")).json();
  socket=new WebSocket(targets.find(t=>t.type==="page").webSocketDebuggerUrl);
  await new Promise((ok,fail)=>{socket.onopen=ok;socket.onerror=fail});
  socket.onmessage=event=>{
    const message=JSON.parse(event.data);
    if(message.id && pending.has(message.id)){
      const {ok,fail}=pending.get(message.id);pending.delete(message.id);
      if(message.error)fail(new Error(message.error.message));else ok(message.result);
    }
    if(message.method==="Runtime.exceptionThrown")errors.push(message.params.exceptionDetails.text);
  };
  const call=(method,params={})=>new Promise((ok,fail)=>{
    const id=++sequence;pending.set(id,{ok,fail});socket.send(JSON.stringify({id,method,params}));
  });
  const js=async expression=>{
    const result=await call("Runtime.evaluate",{expression,returnByValue:true,awaitPromise:true});
    assert(!result.exceptionDetails,JSON.stringify(result.exceptionDetails));return result.result.value;
  };
  const wait=async expression=>{
    for(let i=0;i<100;i++){if(await js(expression))return;await sleep(100)}
    throw new Error("Timed out: "+expression);
  };
  const visible=id=>"!document.getElementById("+JSON.stringify(id)+").hidden";
  const click=async id=>{await js("document.getElementById("+JSON.stringify(id)+").click()");await sleep(120)};
  const viewport=async(width,height)=>call("Emulation.setDeviceMetricsOverride",{width,height,deviceScaleFactor:1,mobile:false});
  await call("Runtime.enable");await call("Page.enable");
  await viewport(1440,1000);
  await call("Page.navigate",{url:file});
  await wait("typeof demoScene==='function' && !document.getElementById('snapshot').hidden");
  const select=async scene=>{
    await js("demoScene("+JSON.stringify(scene)+")");
    if(scene!=="login")await wait(visible("snapshot"));
  };
  const capture=async (name, width=1440)=>{
    await js("window.scrollTo(0,0)");
    await sleep(180);
    const geometry=await js(JSON.stringify(null)+" || (()=>{const shown=e=>e.getClientRects().length&&!e.closest('[hidden]');const buttons=[...document.querySelectorAll('button:not([role=tab]),a.button,input:not([type=checkbox]),select')].filter(e=>shown(e)&&!e.closest('aside'));return {width:document.documentElement.scrollWidth, viewport:innerWidth, heights:buttons.map(e=>({id:e.id||e.textContent.trim(),h:Math.round(e.getBoundingClientRect().height)})),tabs:[...document.querySelectorAll('[role=tabpanel]')].filter(shown).length}})()");
    const ratio=await js("(() => {const e=document.getElementById('endpoint'); if(!e.getClientRects().length)return 21; const rgb=s=>s.match(/[0-9.]+/g).slice(0,3).map(Number); const lum=c=>c.map(x=>x/255).map(x=>x<=.04045?x/12.92:((x+.055)/1.055)**2.4).reduce((a,v,i)=>a+v*[.2126,.7152,.0722][i],0);const a=lum(rgb(getComputedStyle(e,'::placeholder').color)),b=lum(rgb(getComputedStyle(e).backgroundColor));return (Math.max(a,b)+.05)/(Math.min(a,b)+.05)})()");
    assert(ratio>=4.5,name+" placeholder contrast "+ratio);
    assert(geometry.width<=geometry.viewport+1, name+" horizontal overflow "+JSON.stringify(geometry));
    assert(geometry.heights.every(v=>v.h===(width<=600?44:36)),name+" control height "+JSON.stringify(geometry.heights));
    const metrics=await call("Page.getLayoutMetrics");
    const height=Math.max(width<=600?900:1000,Math.ceil(metrics.cssContentSize.height));
    const result=await call("Page.captureScreenshot",{format:"png",captureBeyondViewport:true,clip:{x:0,y:0,width,height,scale:1}});
    await writeFile(join(output,name+".png"),Buffer.from(result.data,"base64"));
    console.log("Verified "+name);
  };
  for(const width of [1440,375]){
    await viewport(width,width===375?900:1000);
    const prefix=width===375?"mobile-":"";
    for(const theme of ["light","dark"]){
      const shot=name=>capture(prefix+name+"-"+theme,width);
      await js("setTheme("+String(theme==="dark")+")");
      await select("login");await shot("setup-00-login");
      await select("setup");
      await wait(visible("guide")+" && "+visible("stream"));
      await shot("setup-01-receiver");
      await click("fill");await click("save-receiver");await wait("document.getElementById('review').open");await click("confirm");
      await wait("document.getElementById('receiver-state').textContent==='Enabled'");
      await click("continue");await wait(visible("hook"));await shot("setup-02-webhook");
      await click("continue");await wait(visible("directory")+" && "+visible("editor"));await shot("setup-03-directory");
      await click("continue");await wait(visible("access"));await shot("setup-04-oidc");
      await click("continue");await wait(visible("overview"));await shot("setup-05-review");await click("continue");
      await select("healthy");
      await js("document.getElementById('tab-overview').focus()");
      for(const [index,name,id] of [[1,"overview","overview"],[2,"stream","stream"],[3,"webhook","hook"],[4,"deliveries","deliveries"],[5,"directory","directory"],[6,"oidc","access"]]){
        if(index>1){
          await call("Input.dispatchKeyEvent",{type:"rawKeyDown",key:"ArrowRight",code:"ArrowRight",windowsVirtualKeyCode:39});
          await call("Input.dispatchKeyEvent",{type:"keyUp",key:"ArrowRight",code:"ArrowRight",windowsVirtualKeyCode:39});
        }
        await wait(visible(id));
        if(id==="directory")await wait(visible("editor"));
        await shot("panel-0"+index+"-"+name);
      }
    }
  }
  assert.deepEqual(errors,[]);
  // Contact sheets are composed from the actual captures without changing their pixels.
  for(const kind of ["setup","panel"]){
    for(const theme of ["light","dark"]){
      const names=(await import("node:fs/promises")).readdir(output).then(files=>files.filter(f=>f.startsWith(kind+"-")&&f.endsWith("-"+theme+".png")).sort());
      const files=await names;
      assert.equal(files.length,6);
      const imgs=await Promise.all(files.map(async f=>'<figure><figcaption>'+f.replace(".png","")+'</figcaption><img src="data:image/png;base64,'+(await readFile(join(output,f))).toString("base64")+'"></figure>'));
      const sheet='<html><style>body{margin:0;padding:16px;background:#dbe1e9;font:16px Arial;color:#1d273b;display:grid;grid-template-columns:repeat(2,1fr);gap:16px}figure{margin:0}figcaption{padding:8px;font-weight:bold}img{width:100%;display:block;border:1px solid #aeb8c7;box-sizing:border-box}</style><body>'+imgs.join("")+'</body></html>';
      await viewport(1440,1000);
      await call("Page.navigate",{url:"about:blank"});
      await sleep(200);
      const current=(await call("Page.getFrameTree")).frameTree.frame.id;
      await call("Page.setDocumentContent",{frameId:current,html:sheet});
      await wait("Array.from(document.images).every(i=>i.complete&&i.naturalWidth>0)&&document.images.length===6");
      const size=(await call("Page.getLayoutMetrics")).cssContentSize;
      const result=await call("Page.captureScreenshot",{format:"jpeg",quality:86,captureBeyondViewport:true,clip:{x:0,y:0,width:1440,height:Math.ceil(size.height),scale:1}});
      const name=kind+"-"+theme;
      await writeFile(join(output,name+".jpg"),Buffer.from(result.data,"base64"));

    }
  }
} finally {
  socket?.close();browser.kill();await sleep(500);
  await rm(profile,{recursive:true,force:true,maxRetries:3});
}
