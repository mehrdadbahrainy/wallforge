import { fixtureSession, refreshFixtureClock,renewFixtureSession} from './session-test-fixture.mjs';
let authenticationFixture;
import { chromium } from 'playwright';
import assert from 'node:assert/strict';
import {ruleRow,ruleSnapshot} from './firewall-fixture.mjs';
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { resolve, extname } from 'node:path';

const root = resolve('dist/wallforge/browser');
const types = {'.html':'text/html','.js':'text/javascript','.css':'text/css','.svg':'image/svg+xml','.json':'application/json'};
const server = createServer(async (req,res)=>{
  try {
    const path = resolve(root, '.' + new URL(req.url,'http://localhost').pathname);
    if (!path.startsWith(root+'/') && path!==root) {res.writeHead(403);res.end();return;}
    const file=path===root?resolve(root,'index.html'):path;
    res.writeHead(200,{'Content-Type':types[extname(file)]||'application/octet-stream'});
    res.end(await readFile(file));
  } catch {res.end(); }
});
await new Promise(r=>server.listen(0,'127.0.0.1',r));
const browser=await chromium.launch({headless:true,...(process.env.WF_LOCAL_CHROMIUM?{executablePath:process.env.WF_LOCAL_CHROMIUM}:{})});
try {
  for (const role of ['admin','viewer']) {
    const page=await browser.newPage({viewport:{width:1280,height:800}});
    let signed=false, mode='active', audits=0, deny=false;
    await page.route('**/api/**',async route=>{
      const path=new URL(route.request().url()).pathname;
      const reply=(status,json)=>route.fulfill({status,contentType:'application/json',body:JSON.stringify(json)});
      if(path.endsWith('/csrf'))return reply(200,{token:'fixture-token',instance:signed?authenticationFixture.instance:null});
      if(path.endsWith('/login')){if(deny)return reply(401,{});signed=true;authenticationFixture=fixtureSession('fixture',role,'native');return reply(200,authenticationFixture);}
      if(path.endsWith('/logout')){signed=false;return route.fulfill({status:204});}
      if(!signed)return reply(401,{});
      if(path.endsWith('/me'))return reply(200,refreshFixtureClock(authenticationFixture));if(path.endsWith('/renew'))return reply(200,authenticationFixture=renewFixtureSession(authenticationFixture));
      if(path.endsWith('/firewall/rules'))return reply(200,ruleSnapshot(mode==='active'?[ruleRow(1,{family:6,port:443,raw:'443/tcp (v6)'})]:[]));
      if(path.endsWith('/firewall'))return reply(200,{available:mode!=='unavailable',status:mode,rules:mode==='active'?['443/tcp (v6)']:[],error:mode==='unavailable'?'Test unavailable':null});
      if(path.endsWith('/users'))return reply(200,{users:[{userName:'fixture',uid:1001,gid:1001,home:'/home/fixture',shell:'/bin/bash',systemAccount:false},{userName:'daemon',uid:1,gid:1,home:'/usr/sbin',shell:'/usr/sbin/nologin',systemAccount:true},...Array.from({length:70},(_,i)=>({userName:'fixture-user-'+i,uid:3000+i,gid:3000+i,home:'/home/fixture-user-'+i+'/some-long-directory',shell:'/usr/sbin/nologin',systemAccount:false}))],groups:[{name:'fixture',gid:1001,members:['fixture']},{name:'empty',gid:1002,members:[]},...Array.from({length:50},(_,i)=>({name:'group'+i,gid:2000+i,members:['fixture']}))]});
      if(path.endsWith('/audit')){audits++;return reply(role==='admin'?200:403,Array.from({length:80},()=>({when:'now',event:'login',actor:'fixture'})));}
      return reply(404,{});
    });
    await page.goto('http://127.0.0.1:'+server.address().port);
    await page.getByRole('heading',{name:'Secure sign in'}).waitFor();
    await page.locator('#loginName').fill('fixture'); await page.locator('#loginPassword').fill('test-only');
    deny=true; await page.getByRole('button',{name:'Sign in'}).click(); await page.getByRole('alert').waitFor();
    deny=false; await page.locator('#loginPassword').fill('test-only'); await page.getByRole('button',{name:'Sign in'}).click();
    await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();
    await page.getByRole('button',{name:'Firewall',exact:true}).click();
    await page.getByRole('region',{name:/Structured firewall rule table/}).getByText('IPv6',{exact:true}).waitFor();
    mode='inactive'; await page.getByRole('button',{name:'Refresh',exact:true}).click(); await page.getByText('No authoritative rules found.').waitFor();
    mode='unavailable'; await page.getByRole('button',{name:'Refresh',exact:true}).click(); await page.getByText('Test unavailable').waitFor();
    await page.getByRole('button',{name:'Local users'}).click(); await page.getByText('Human',{exact:true}).first().waitFor(); await page.getByText('System',{exact:true}).waitFor();
    // Real Chromium: user inventory is long enough to reproduce the original document-scroll defect.
    const main=page.locator('main.content');
    const desktopGeometry=()=>page.evaluate(()=>{
      const main=document.querySelector('main.content'),nav=document.querySelector('.sidebar'),header=document.querySelector('.topbar');
      const rect=e=>{const r=e.getBoundingClientRect();return {x:r.x,y:r.y,width:r.width,height:r.height,bottom:r.bottom,right:r.right};};
      return {main:rect(main),nav:rect(nav),header:rect(header),scroll:main.scrollTop,contentHeight:main.scrollHeight,viewportHeight:main.clientHeight,docScroll:window.scrollY,docHeight:document.documentElement.scrollHeight,docWidth:document.documentElement.scrollWidth,width:innerWidth,height:innerHeight,mainPaddingTop:parseFloat(getComputedStyle(main).paddingTop),innerWidth:main.querySelector('.content-inner')?.clientWidth??main.clientWidth,mainClientWidth:main.clientWidth,tableHeadY:main.querySelector('table th').getBoundingClientRect().y};
    });
    const close=(a,b)=>Math.abs(a-b)<=1;
    const initial=await desktopGeometry();
    assert.ok(initial.contentHeight>initial.viewportHeight+300,'Long inventory must overflow the main pane');
    assert.ok(initial.docHeight<=initial.height+1 && initial.docWidth<=initial.width+1,'Authenticated desktop document must not overflow');
    assert.ok(close(initial.main.y,initial.header.bottom),'Main content starts immediately below the header');
    await page.mouse.move(initial.main.x+initial.main.width/2,initial.main.y+initial.main.height/2);
    await page.mouse.wheel(0,600);
    await page.waitForFunction(()=>document.querySelector('main.content').scrollTop>350);
    const scrolled=await desktopGeometry();
    assert.equal(scrolled.docScroll,0,'Wheel scroll moved the document instead of main');
    assert.deepEqual(scrolled.header,initial.header,'Header moved during main scrolling');
    assert.deepEqual(scrolled.nav,initial.nav,'Side navigation moved during main scrolling');
    assert.ok(close(scrolled.tableHeadY,initial.main.y+initial.mainPaddingTop),'Wide inventory table header lost column context: '+JSON.stringify({initial,scrolled}));
    // At the owner's wide viewport, keep the vertical scrollbar on the OUTER edge
    // of the content viewport; the readable inner wrapper must not own that scroll.
    await page.setViewportSize({width:1920,height:889});
    const wide=await desktopGeometry();
    assert.ok(close(wide.main.right,wide.width),'Main scroll pane must span to the viewport outer-right');
    assert.ok(wide.innerWidth<wide.mainClientWidth,'Readable content wrapper should be narrower than the wide scroll pane');
    assert.equal(await main.locator('.content-inner').evaluate(e=>e.scrollHeight>e.clientHeight && getComputedStyle(e).overflowY!=='visible'),false,'Inner content wrapper must not create vertical scrolling');
    assert.equal(wide.docScroll,0);
    await page.setViewportSize({width:1280,height:800});
    // Main is in the normal tab sequence, and keyboard scrolling reaches long content.
    await page.getByRole('button',{name:role==='admin'?'Activity':'Local users',exact:true}).focus();
    await page.keyboard.press('Tab');
    assert.equal(await main.evaluate(e=>document.activeElement===e),true,'Main must be keyboard reachable from navigation');
    const scrollMainTo=async top=>{
      await main.evaluate((e,top)=>e.scrollTo({top,left:0,behavior:'instant'}),top);
      await page.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve))));
      assert.equal(await main.evaluate(e=>e.scrollTop),top);
    };
    const keyboardScroll=async(key,predicate)=>{
      await main.evaluate(e=>{
        window.wfKeyboardScrollEnded=false;
        e.addEventListener('scrollend',()=>{window.wfKeyboardScrollEnded=true;},{once:true});
      });
      await page.keyboard.press(key);
      await page.waitForFunction(predicate);
      // Do not resize or navigate while Chromium still animates this keyboard input.
      await page.waitForFunction(()=>window.wfKeyboardScrollEnded);
    };
    await scrollMainTo(500);
    await keyboardScroll('Home',()=>document.querySelector('main.content').scrollTop===0);
    await keyboardScroll('PageDown',()=>document.querySelector('main.content').scrollTop>150);
    assert.equal(await page.evaluate(()=>window.scrollY),0);
    // Short desktop viewport: nav can independently scroll without clipping buttons.
    await page.setViewportSize({width:1280,height:260});
    const short=await desktopGeometry();
    assert.ok(short.docHeight<=short.height+1 && short.viewportHeight>0);
    const nav=page.locator('.sidebar');
    assert.ok(await nav.evaluate(e=>e.scrollHeight>e.clientHeight),'Short desktop navigation needs its own scroll');
    await page.getByRole('button',{name:role==='admin'?'Activity':'Local users',exact:true}).focus();
    assert.ok(await nav.evaluate(e=>e.scrollTop>0),'Focused navigation action must become visible');
    await page.setViewportSize({width:1280,height:800});
    // Test route reset from a known settled long-pane offset separately from key animation.
    await scrollMainTo(500);
    if(role==='admin'){await page.getByRole('button',{name:'Activity'}).click();await page.getByRole('heading',{name:/Recent events/}).waitFor();assert.ok(audits>0);await page.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve))));assert.equal(await main.evaluate(e=>e.scrollTop),0,'New long page starts at its top after render');}
    else {assert.equal(await page.getByRole('button',{name:'Activity'}).count(),0);assert.equal(audits,0);}
    await page.setViewportSize({width:390,height:844});
    await page.getByRole('button',{name:'Local users'}).click();
    await page.getByRole('heading',{name:'Local users',exact:true}).waitFor();
    assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),'Mobile must not overflow horizontally');
    const wrapper=page.locator('main.content .table-wrap').first();
    assert.ok(await wrapper.evaluate(e=>e.scrollWidth>e.clientWidth),'Mobile inventory table keeps horizontal scroll');
    await wrapper.evaluate(e=>e.scrollLeft=e.scrollWidth);
    assert.ok(await wrapper.evaluate(e=>e.scrollLeft>0));
    await page.evaluate(()=>window.scrollTo(0,document.documentElement.scrollHeight));
    assert.ok(await page.evaluate(()=>window.scrollY>100),'Mobile document content remains scrollable');
    await page.getByRole('button',{name:'Overview'}).click(); await page.getByText(role==='admin'?'Firewall Safe Apply':'Read-only mode',{exact:true}).waitFor();
    await page.getByRole('button',{name:'Sign out'}).click(); await page.getByRole('heading',{name:'Secure sign in'}).waitFor();
    assert.ok(await page.locator('#loginPassword').isVisible());
    await page.close(); console.log('PASS browser UI, fixed desktop shell, keyboard scrolling, table context and mobile: '+role);
  }
} finally {await browser.close(); await new Promise(r=>server.close(r));}
