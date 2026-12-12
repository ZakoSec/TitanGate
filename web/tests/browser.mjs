// Dependency-free browser regression against a disposable API fixture.
// Build web first; CHROME_BIN can select a local Chrome/Chromium executable.
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {readFile, mkdtemp, rm, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join, resolve, extname} from 'node:path';
import {spawn} from 'node:child_process';
const sleep = ms => new Promise(r => setTimeout(r, ms));
const dist = resolve(import.meta.dirname, '../dist');
const profile = await mkdtemp(join(tmpdir(), 'titangate-ui-'));
const project = {id:'p1',name:'UI fixture',description:'',http_port:18080,username:'fixture',running:false,mitm:true,
  bind:'127.0.0.1',host:'fixture.test',bind_addr:'127.0.0.1',connect_host:'fixture.test'};
const rows = ['a','b','c'].map(id => ({id,method:'POST',url:'http://fixture/'+id,state:'completed',status:200,created_at:1,duration_ms:1}));
let authorized = true, historyCalls = 0, historyDelay = 0, edited = null;
const server = createServer(async (req,res) => {
  const url = new URL(req.url, 'http://fixture');
  const send = data => {res.setHeader('Content-Type','application/json');res.end(JSON.stringify(data));};
  if (url.pathname.startsWith('/api/')) {
    const chunks=[]; for await (const chunk of req) chunks.push(chunk);
    const body = chunks.length ? JSON.parse(Buffer.concat(chunks)) : {};
    if (url.pathname === '/api/login') { authorized=true;send({username:'admin'});return; }
    if (!authorized) {res.statusCode=401;send({error:'请先登录'});return;}
    if (url.pathname === '/api/me') {send({username:'admin'});return;}
    if (url.pathname === '/api/projects') {send([project]);return;}
    if (url.pathname.endsWith('/settings')) {edited=body;Object.assign(project,{name:body.name||project.name,bind_addr:body.bind,connect_host:body.connect_host});send({ok:true});return;}
    if (url.pathname.endsWith('/history')) {historyCalls++;await sleep(historyDelay);send({items:rows,total:rows.length,stats:{total:rows.length,active:0,errors:0},snapshot:3});return;}
    const match=url.pathname.match(/\/flows\/([abc]|tunnel)$/);
    if (match) {
      const id=match[1];await sleep(id==='b'?15:250);
      if (id==='tunnel') {send({...rows.find(r=>r.id===id),request:'',response:'TCP 转发，仅连接记录'});return;}
      send({...rows.find(r=>r.id===id),request:`POST /${id} HTTP/1.1\nContent-Length: 999\n\n${id}`,response:`HTTP/1.1 200 OK\n\n${id}`,
        request_utf8:true,response_utf8:true,truncated:id==='b',request_truncated:id==='b',response_truncated:false});return;
    }
    res.statusCode=404;send({error:'fixture route missing'});return;
  }
  try {
    const file=resolve(dist, '.'+(url.pathname==='/'?'/index.html':url.pathname));
    assert.ok(file.startsWith(dist+'/'));
    res.setHeader('Content-Type',({'.js':'text/javascript','.css':'text/css','.html':'text/html'})[extname(file)]||'application/octet-stream');
    res.end(await readFile(file));
  } catch {res.statusCode=404;res.end();}
});
server.on('upgrade', (_req,socket)=>socket.destroy());
await new Promise(r=>server.listen(0,'127.0.0.1',r));
const base=`http://127.0.0.1:${server.address().port}`;
const chrome=spawn(process.env.CHROME_BIN||'/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  ['--headless','--no-first-run','--no-default-browser-check','--no-proxy-server','--remote-debugging-port=0',`--user-data-dir=${profile}`,'about:blank'],
  {stdio:'ignore'});
let ws, id=0;
const pending=new Map();
async function cdp(method,params={}) {
  const n=++id;
  const promise=new Promise((resolve,reject)=>pending.set(n,{resolve,reject}));
  ws.send(JSON.stringify({id:n,method,params}));
  return promise;
}
async function evaluate(expression) {
  const result=await cdp('Runtime.evaluate',{expression,returnByValue:true,awaitPromise:true});
  if(result.exceptionDetails) throw Error(JSON.stringify(result.exceptionDetails));
  return result.result.value;
}
async function wait(expression) {
  for(let i=0;i<100;i++){if(await evaluate(expression))return;await sleep(50);}
  throw Error('Timed out: '+expression);
}
try {
  let port;
  for(let i=0;i<100;i++){
    try {port=(await readFile(join(profile,'DevToolsActivePort'),'utf8')).split('\n')[0];break;} catch {await sleep(100);}
  }
  assert.ok(port,'Chrome did not start');
  const targets=await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
  ws=new WebSocket(targets.find(t=>t.type==='page').webSocketDebuggerUrl);
  await new Promise((resolve,reject)=>{ws.onopen=resolve;ws.onerror=reject;});
  ws.onmessage=event=>{const msg=JSON.parse(event.data);const p=pending.get(msg.id);if(p){pending.delete(msg.id);msg.error?p.reject(Error(JSON.stringify(msg.error))):p.resolve(msg.result);}};
  await cdp('Page.enable');
  await cdp('Emulation.setDeviceMetricsOverride',{width:1440,height:1000,deviceScaleFactor:1,mobile:false});
  await cdp('Page.navigate',{url:base});
  await wait("document.querySelector('.proj')");
  await evaluate("document.querySelector('.proj').click()");
  await wait("document.querySelectorAll('.tbl tbody tr').length===3");
  // Request A finishes after B; B must remain selected.
  await evaluate("document.querySelectorAll('.tbl tbody tr')[0].click()");
  await sleep(40);
  await evaluate("document.querySelectorAll('.tbl tbody tr')[1].click()");
  await wait("document.querySelector('.detail pre')?.textContent.includes('/b')");
  await sleep(300);
  assert.ok(await evaluate("document.querySelector('.detail pre').textContent.includes('/b')"));
  assert.equal(await evaluate("document.querySelectorAll('.pkt-sec')[0].textContent.includes('请求正文已截断')"),true);
  assert.equal(await evaluate("document.querySelectorAll('.pkt-sec')[1].textContent.includes('响应正文已截断')"),false);
  assert.equal(await evaluate("[...document.querySelectorAll('.d-actions button')].find(b=>b.textContent==='cURL').disabled"),true);
  // Closing during C's request cannot reopen the panel.
  await evaluate("document.querySelectorAll('.tbl tbody tr')[2].click();document.querySelector('.d-actions button:last-child').click()");
  await sleep(350);
  assert.equal(await evaluate("!!document.querySelector('.detail')"),false);
  // Pause also cancels an in-flight refresh; restore fetches immediately.
  historyDelay=300;
  await evaluate("[...document.querySelectorAll('.tb-right button')].find(b=>b.textContent.includes('刷新')&&!b.textContent.includes('暂停')).click()");
  await sleep(30);
  await evaluate("[...document.querySelectorAll('.tb-right button')].find(b=>b.textContent.includes('暂停刷新')).click()");
  await sleep(350);
  const pausedCalls=historyCalls;
  await sleep(400);
  assert.equal(historyCalls,pausedCalls);
  historyDelay=0;
  await evaluate("[...document.querySelectorAll('.tb-right button')].find(b=>b.textContent.includes('恢复刷新')).click()");
  await wait("document.querySelector('.tb-right').textContent.includes('暂停刷新')");
  await sleep(100);
  assert.ok(historyCalls>pausedCalls,'restoring live mode must fetch immediately');
  // Editing only the name must preserve both configured overrides.
  await evaluate("document.querySelector('[title=编辑项目]').click()");
  await wait("document.querySelector('.modal.slim .m-body input')");
  assert.equal(await evaluate("[...document.querySelectorAll('.modal input')].find(i=>i.placeholder.includes('0.0.0.0')).value"),'127.0.0.1');
  assert.equal(await evaluate("[...document.querySelectorAll('.modal input')].find(i=>i.title.includes('复制代理')).value"),'fixture.test');
  await evaluate("const name=document.querySelector('.modal input');name.value='renamed';name.dispatchEvent(new Event('input',{bubbles:true}));document.querySelector('.modal .m-foot .acc').click()");
  await wait("!document.querySelector('.modal')");
  assert.equal(edited.bind,'127.0.0.1');assert.equal(edited.connect_host,'fixture.test');assert.equal('connectHost' in edited,false);
  // A 401 returns to login; signing in restores the selected project.
  authorized=false;
  await evaluate("[...document.querySelectorAll('.tb-right button')].find(b=>b.textContent.includes('刷新')&&!b.textContent.includes('暂停')).click()");
  await wait("document.querySelector('.login-card')");
  assert.ok(await evaluate("document.querySelector('.login-card').textContent.includes('登录已失效')"));
  await evaluate("const pw=document.querySelector('input[type=password]');pw.value='fixture';pw.dispatchEvent(new Event('input',{bubbles:true}));document.querySelector('form').requestSubmit()");
  await wait("document.querySelector('.ph-title h2')?.textContent==='renamed'");
  await evaluate("document.querySelectorAll('.tbl tbody tr')[1].click()");
  await wait("document.querySelector('.detail pre')?.textContent.includes('/b')");
  // Opaque connections show their full authority and connection outcome, without fake HTTP packets.
  rows.push({id:'tunnel',method:'SOCKS5',url:'cip.cc:80',state:'completed',status:200,created_at:1,duration_ms:5});
  await evaluate("[...document.querySelectorAll('.tb-right button')].find(b=>b.textContent.includes('刷新')&&!b.textContent.includes('暂停')).click()");
  await wait("document.querySelectorAll('.tbl tbody tr').length===4");
  assert.equal(await evaluate("document.querySelectorAll('.tbl tbody tr')[3].querySelector('.c-url').textContent"),'cip.cc:80');
  assert.equal(await evaluate("document.querySelectorAll('.tbl tbody tr')[3].querySelector('.c-st').textContent"),'连接成功');
  await evaluate("document.querySelectorAll('.tbl tbody tr')[3].click()");
  await wait("document.querySelector('.d-info')?.textContent.includes('TCP 转发，仅连接记录')");
  assert.equal(await evaluate("document.querySelectorAll('.pkt-sec').length"),0);
  assert.equal(await evaluate("document.querySelector('.detail').textContent.includes('HTTP/1.1')"),false);
  const tunnelScreenshot=await cdp('Page.captureScreenshot',{format:'png'});
  await writeFile('/tmp/titangate-socks-tunnel.png',Buffer.from(tunnelScreenshot.data,'base64'));
  await evaluate("document.querySelectorAll('.tbl tbody tr')[1].click()");
  await wait("document.querySelector('.detail pre')?.textContent.includes('/b')");
  const screenshot=await cdp('Page.captureScreenshot',{format:'png'});
  await writeFile('/tmp/titangate-frontend.png',Buffer.from(screenshot.data,'base64'));
  console.log('PASS: browser request races, close cancellation, directional truncation, cURL gating, pause/resume, project config, session expiry/recovery and SOCKS tunnel details');
} finally {
  ws?.close();
  chrome.kill('SIGTERM');
  await Promise.race([new Promise(r=>chrome.once('exit',r)),sleep(3000)]);
  server.closeAllConnections();server.close();
  await rm(profile,{recursive:true,force:true});
}
