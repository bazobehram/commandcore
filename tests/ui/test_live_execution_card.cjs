const {fixtureURL}=require('./fixtures.cjs');
const {chromium}=require('playwright'),assert=require('node:assert/strict');
(async()=>{
 const browser=await chromium.launch({headless:true,...(process.env.CHROMIUM_PATH?{executablePath:process.env.CHROMIUM_PATH}:{}),args:['--no-sandbox']});
 try{
  const p=await browser.newPage({viewport:{width:390,height:800},isMobile:true,hasTouch:true});
  const errors=[];p.on('pageerror',e=>errors.push(e.message));
  await p.addInitScript(()=>{
   const id='12345678-1234-4234-8234-123456789abc';
   const procId='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
   window.stops=[];window.polls=0;window.stopped=false;
   const now=Math.floor(Date.now()/1000)-42;
   window.openai={
    toolOutput:{task_id:id,task:{id,started:now,ended:null,total:2,running:1,failed:0,last_tool:'process.start',device:'fixture-node'},session_available:true,session_ref:'fixture-ref'},
    notifyIntrinsicHeight:()=>{},requestDisplayMode:async()=>{},
    callTool:async(name,args)=>{
     if(name==='process.stop'){window.stops.push(args);window.stopped=true;return {structuredContent:{status:'ok'}};}
     if(name==='activity.feed'){
      window.polls++;
      const events=[
       {operation_id:'op-proc',tool:'process.start',status:'started',device:'fixture-node',duration_ms:120,detail:{managed_process_id:procId},timeline:{command:'npm test',output_policy:'bounded_visible',stdout:'124 tests passed\n2 running...',managed_process_id:procId,device_id:'dev-1',process_stopped:window.stopped}},
       {operation_id:'op-write',tool:'fs.write',status:'ok',device:'fixture-node',duration_ms:35,detail:{path:'/srv/app/login.js',verified_effect:'File written'},timeline:{path:'/srv/app/login.js',diff:'File written (420 bytes); file contents hidden.'}}
      ];
      for(let i=0;i<35;i++){
       events.push({operation_id:'op-extra-'+i,tool:'fs.read',status:'ok',device:'fixture-node',duration_ms:10,detail:{path:'/srv/app/file-'+i+'.js'}});
      }
      return {structuredContent:{task:{id,started:now,ended:null,total:37,running:window.stopped?0:1,failed:0,last_tool:'process.start',device:'fixture-node'},events}};
     }
     throw Error('Unexpected tool '+name);
    }
   };
  });
  await p.goto(await fixtureURL());
  await p.waitForFunction(()=>window.polls>=1&&document.getElementById('cc-task-summary').textContent.includes('37 calls'));
  assert(await p.locator('#cc-task-elapsed').textContent());
  assert.equal(await p.locator('#cc-task-steps').evaluate(e=>e.open),false,'details start collapsed');
  assert((await p.locator('body').boundingBox()).height<150,'compact card stays small');
  await p.locator('#cc-task-steps > summary').click();
  assert.equal(await p.locator('#cc-task-list li').count(),30,'list is bounded to 30 rows for mobile performance');
  const firstOp=p.locator('#cc-task-list .cc-op').first();
  await firstOp.locator('.cc-op-toggle').click();
  assert.equal(await firstOp.locator('.cc-op-toggle').getAttribute('aria-expanded'),'true');
  assert.equal(await firstOp.locator('.cc-op-body').isVisible(),true);
  assert(await firstOp.locator('.cc-op-cmd').textContent().then(t=>t.includes('$ npm test')));
  assert(await firstOp.locator('.cc-op-out').textContent().then(t=>t.includes('124 tests passed')));
  const pollsBefore=await p.evaluate(()=>window.polls);
  await p.waitForFunction(n=>window.polls>n,pollsBefore,{timeout:5000});
  assert.equal(await firstOp.locator('.cc-op-toggle').getAttribute('aria-expanded'),'true','expanded operation stays open across live polls');
  assert.equal(await firstOp.locator('.cc-op-body').isVisible(),true,'expanded operation body stays visible across live polls');
  await firstOp.locator('.cc-op-stop').click();
  await p.waitForFunction(()=>window.stops.length===1);
  assert.deepEqual(await p.evaluate(()=>window.stops[0]),{process_id:'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',device_id:'dev-1'});
  await p.evaluate(()=>dispatchEvent(new Event('pagehide')));
  const countAtHide=await p.evaluate(()=>window.polls);
  await p.waitForTimeout(1800);
  assert.equal(await p.evaluate(()=>window.polls),countAtHide,'pagehide stops polling');
  assert.deepEqual(errors,[]);
  // Verify MCP Apps ui/initialize -> ui/notifications/initialized runs even when window.openai.callTool exists.
  const host=await browser.newPage({viewport:{width:390,height:640}});
  await host.setContent('<iframe id="f" title="CommandCore"></iframe>');
  await host.evaluate(()=>{
   window.handshake=[];
   window.addEventListener('message',e=>{
    const f=document.getElementById('f');
    if(e.source!==f.contentWindow||!e.data||e.data.jsonrpc!=='2.0')return;
    window.handshake.push(e.data.method);
    if(e.data.method==='ui/initialize'){
     f.contentWindow.postMessage({jsonrpc:'2.0',id:e.data.id,result:{protocolVersion:'2026-01-26',hostCapabilities:{}}},'*');
    }
   });
  });
  const fs=require('node:fs'),path=require('node:path');
  const html=fs.readFileSync(path.join(process.env.COMMANDCORE_UI_FIXTURES,'task-rendered.html'),'utf8')
   .replace('<head>','<head><script>window.openai={callTool:async()=>({structuredContent:{}}),toolOutput:{task_id:"12345678-1234-4234-8234-123456789abc",task:{id:"12345678-1234-4234-8234-123456789abc",total:1,running:0,failed:0,ended:10,last_tool:"shell.exec"}}};<\/script>');
  await host.locator('#f').evaluate((el,doc)=>{el.srcdoc=doc;},html);
  await host.waitForFunction(()=>window.handshake.includes('ui/initialize')&&window.handshake.includes('ui/notifications/initialized'),null,{timeout:5000});
  await host.close();
  // Verify operation-receipt.html & shell-compact-v27.html adapt to dark hostContext and report compact auto-height.
  const cardHost=await browser.newPage({viewport:{width:390,height:640}});
  await cardHost.setContent('<iframe id="f" style="width:360px;height:200px;border:0" title="Receipt"></iframe>');
  await cardHost.evaluate(()=>{
   window.heights=[];window.inited=false;
   window.addEventListener('message',e=>{
    const f=document.getElementById('f');
    if(e.source!==f.contentWindow||!e.data||e.data.jsonrpc!=='2.0')return;
    if(e.data.method==='ui/initialize'){
     f.contentWindow.postMessage({jsonrpc:'2.0',id:e.data.id,result:{protocolVersion:'2026-01-26',hostContext:{theme:'dark'}}},'*');
    }else if(e.data.method==='ui/notifications/initialized'){
     window.inited=true;
     f.contentWindow.postMessage({jsonrpc:'2.0',method:'ui/notifications/tool-result',params:{structuredContent:{_ui_receipt:{tool:'system.metrics',device:'fixture-node'},activity_step:{device:'fixture-node',duration_ms:28,status:'ok'},result:{cpu_percent:12.4,memory:{percent:41.2}}}}},'*');
    }else if(e.data.method==='ui/notifications/size-changed'){
     window.heights.push(e.data.params.height);
    }
   });
  });
  const receiptHtml=fs.readFileSync(path.join(__dirname,'../../apps/web/operation-receipt.html'),'utf8');
  await cardHost.locator('#f').evaluate((el,doc)=>{el.srcdoc=doc;},receiptHtml);
  await cardHost.waitForFunction(()=>window.inited&&window.heights.length>=1,null,{timeout:5000});
  const receiptFrame=cardHost.frameLocator('#f');
  await receiptFrame.locator('#state[data-state="ok"]').waitFor({timeout:5000});
  const receiptBg=await receiptFrame.locator('body').evaluate(el=>getComputedStyle(el).backgroundColor);
  assert.notEqual(receiptBg,'rgb(255, 255, 255)','operation-receipt dark mode must not stay white');
  const collapsedH=await cardHost.evaluate(()=>window.heights[window.heights.length-1]);
  assert(collapsedH>40&&collapsedH<150,'collapsed receipt auto-height should be tight, got '+collapsedH);
  await receiptFrame.locator('#details summary').click();
  await cardHost.waitForFunction(h=>window.heights[window.heights.length-1]>h,collapsedH,{timeout:5000});
  const shellHtml=fs.readFileSync(path.join(__dirname,'../../apps/web/shell-compact-v27.html'),'utf8');
  await cardHost.evaluate(()=>{window.inited=false;window.heights=[];});
  await cardHost.locator('#f').evaluate((el,doc)=>{el.srcdoc=doc;},shellHtml);
  await cardHost.waitForFunction(()=>window.inited,null,{timeout:5000});
  const shellBg=await receiptFrame.locator('body').evaluate(el=>getComputedStyle(el).backgroundColor);
  assert.notEqual(shellBg,'rgb(255, 255, 255)','shell-compact dark mode must not stay white');
  assert.notEqual(shellBg,'rgb(0, 0, 0)','shell-compact dark mode uses neutral gray, not pitch black');
  await cardHost.evaluate(()=>{
   const f=document.getElementById('f');
   const op='12345678-1234-4234-8234-123456789abc';
   f.contentWindow.postMessage({jsonrpc:'2.0',method:'ui/notifications/tool-result',params:{structuredContent:{shell_card:{operation_id:op,command:'git status -s',command_visibility:'visible',status:'completed',exit_code:0,device:'fixture-node',duration_ms:42,stdout:'M app.py\n'}}}},'*');
  });
  await receiptFrame.locator('#cmd-preview').waitFor({state:'visible',timeout:5000});
  assert.equal(await receiptFrame.locator('#cmd-preview').textContent(),'$ git status -s');
  assert.equal(await receiptFrame.locator('#toggle').textContent(),'Show details ▾');
  await receiptFrame.locator('#details summary').click();
  await receiptFrame.locator('#toggle').filter({hasText:'Hide details ▴'}).waitFor({timeout:5000});
  await cardHost.evaluate(()=>{
   const f=document.getElementById('f');
   const op='12345678-1234-4234-8234-123456789abc';
   f.contentWindow.postMessage({jsonrpc:'2.0',method:'ui/notifications/tool-result',params:{structuredContent:{shell_card:{operation_id:op,command:'git status -s',command_visibility:'visible',status:'completed',exit_code:0,device:'fixture-node',duration_ms:55,stdout:'M app.py\nM ui.html\n'}}}},'*');
  });
  await receiptFrame.locator('#out').filter({hasText:'M ui.html'}).waitFor({timeout:5000});
  assert.equal(await receiptFrame.locator('#details').evaluate(e=>e.open),true,'open shell card must stay open on output update');
  await cardHost.close();
  console.log('PASS live task card + neutral-gray receipt & shell cards + sticky open + auto-height');
 }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exit(1);});
