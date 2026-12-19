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
  console.log('PASS live task card: compact default, 30-row cap, clickable redacted output, open state preserved across polls, Stop button, pagehide');
 }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exit(1);});
