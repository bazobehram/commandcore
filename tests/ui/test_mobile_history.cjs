const {chromium} = require('playwright');
const assert = require('node:assert/strict');
const path = require('node:path');
const asset = name => path.join(__dirname, '../../apps/web', name);
(async () => {
 const browser = await chromium.launch({headless:true, ...(process.env.CHROMIUM_PATH ? {executablePath:process.env.CHROMIUM_PATH} : {})});
 try {
  const page = await browser.newPage({viewport:{width:320,height:640},isMobile:true,hasTouch:true});
  const errors = [];
  page.on('pageerror', e => errors.push(e.message));
  await page.goto('file://' + asset('shell-compact-v27.html'));
  await page.evaluate(() => {
   const id='12345678-1234-4234-8234-123456789abc';
   window.sendCard = (operation_id=id) => {
    const shell_card = {operation_id,command:'git status',command_visibility:'visible',status:'completed',exit_code:0,stdout:'x'.repeat(4096)};
    dispatchEvent(new CustomEvent('openai:set_globals',{detail:{globals:{toolOutput:{shell_card}}}}));
   };
   window.sendCard();
  });
  const details = page.locator('#details');
  assert.equal(await details.evaluate(e=>e.open),false);
  await page.locator('summary').tap();
  assert.equal(await details.evaluate(e=>e.open),true);
  assert.equal(await page.locator('#prompt').textContent(),'$ git status');
  await page.locator('summary').tap();
  await page.evaluate(() => {for(let i=0;i<1000;i++)window.sendCard();});
  assert.equal(await details.evaluate(e=>e.open),false);
  assert(await page.evaluate(()=>document.body.scrollWidth<=innerWidth));
  await page.addInitScript(()=>{
   window.calls=0;
   window.openai={toolOutput:{session_ref:'fixture-verified-reference'},callTool:async(name,args)=>{
    if(name!=='execution.timeline')throw Error('Unexpected tool');
    window.calls++;
    const events=Array.from({length:100},(_,i)=>({operation_id:'operation-'+(args.after_seq+i),
      seq:args.after_seq+i+1,tool:'shell.exec',status:'completed',summary:{command:'git status'},
      kind:'output',stream:'stdout',chunk:'y'.repeat(6000)}));
    return {structuredContent:{events}};
   }};
  });
  await page.goto('file://' + asset('live-execution-v02.html'));
  await page.waitForFunction(()=>window.calls>=3,null,{timeout:10000});
  await page.evaluate(()=>dispatchEvent(new Event('pagehide')));
  const calls = await page.evaluate(()=>window.calls);
  assert.equal(await page.locator('.entry').count(),30);
  assert.equal((await page.locator('pre').last().textContent()).length,4096);
  await page.waitForTimeout(1600);
  assert.equal(await page.evaluate(()=>window.calls),calls);
  assert.deepEqual(errors,[]);
  console.log('PASS 320px touch, 1000 replayed updates, 300 timeline entries, bounded DOM and pagehide');
 } finally { await browser.close(); }
})().catch(error=>{console.error(error);process.exitCode=1;});
