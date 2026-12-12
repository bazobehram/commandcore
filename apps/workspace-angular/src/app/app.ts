import { Component, computed, effect, signal, OnInit, OnDestroy } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { request } from './api-client';
import { SessionEpoch, isUnauthorized } from './session-epoch';
import { deviceDisplayRole, deviceDisplayType, deviceDisplayOS, deviceDisplayOSSymbol, isDeviceDisplayRole } from './device-presentation';

type View = 'workspace'|'hardware'|'activity'|'access'|'files';
type WakeCandidate = { relay_device_id:string; relay_name:string; mac_address:string; broadcast_address:string; network:string };
type WakeDiscoveryResult = { status:string; wake_config?:Device['wake_config']; candidates?:WakeCandidate[]; message?:string };
type Device = {
 id:string; display_name:string; hostname?:string; platform?:string; architecture?:string;
 wake_config?:{mac_address:string;relay_device_id:string;broadcast_address:string;updated_at?:string}|null;
 wake_discovery?:{status:string;source:string;last_attempt_at:number}|null;
 power_policy?:{auto_suspend_enabled:boolean;idle_minutes:number;wake_verified_at?:number|null;updated_at?:number|null;transition_state?:"suspending"|"waking"|"wake_unconfirmed"|null;recovery_deadline_at?:number|null;last_wake_outcome?:string|null};
 status?:string; connected?:boolean; revoked_at?:string|null; is_owner?:boolean; approved_at?:string; agent_protocol_version?:string; key_generation?:number|string; recommended_agent_version?:string; agent_update_available?:boolean; agent_update?:{state?:string;installed_version?:string|null;recommended_version?:string|null;available?:boolean;can_start?:boolean;blockers?:string[]};
 permission_profile?:string; access_max_permission_profile?:string; agent_version?:string; active_jobs?:any[];
 last_seen?:number|string; managed_by_me?:boolean; capabilities?:Record<string,any>; grants?:any[];
};
type Inspect = {system_info?:Record<string,any>;system_metrics?:Record<string,any>};
type Pending = {id:string;metadata?:Record<string,any>;verification_code?:string;expires_at?:number};
@Component({
 selector:'app-root', standalone:true, imports:[CommonModule,FormsModule],
 templateUrl:'./app.html'
})
export class App implements OnInit, OnDestroy {
 loggedIn=signal(false); loading=signal(true); error=signal(''); notice=signal('');
 session=signal<any>(null); devices=signal<Device[]>([]); pending=signal<Pending[]>([]);
 accountMenu=signal(false); logoutBusy=signal(false); syncHealthy=signal(true); syncing=signal(false); lastSynced=signal(0);
 jobsById=signal<Record<string,number>>({}); anyWorking=computed(()=>Object.values(this.jobsById()).some(n=>n>0));
 roleOverrides=signal<Record<string,string>>({});

 selected=signal(0); view=signal<View>('workspace'); inspect=signal<Inspect|null>(null);
 activity=signal<any[]>([]); activityLoading=signal(false); activityLoaded=signal(false); activityError=signal('');
 activityFilter=signal(''); activityPage=signal(1); readonly activityPageSize=12;
 overlay=signal<'none'|'add'|'palette'|'confirm'|'pending'|'settings'|'permission-confirm'|'permission-reauthorize'|'grant-confirm'|'restore-confirm'|'audit'>('none');
 commandQuery=signal(''); typedCode=''; grantMyself=true; confirmName=''; confirmation: (()=>Promise<void>)|null=null;
 search=signal(''); helperAvailable=signal(false); standardAvailable=signal(false); installChecked=signal(false); windowsInstallChecked=signal(false); windowsAvailable=signal(false); private windowsInstallSerial=0; installPlatform=signal<'linux'|'windows'>('linux'); migratePrivate=signal(false); windowsStandardOnly=signal(false); windowsRepairMode=signal<'enable_full'|'reset_standard'>('enable_full'); lastRevokedDevice=signal<{name:string;isWindows:boolean}|null>(null);
 updateBusy=signal(false); updateStatus=signal(''); updateError=signal('');
 wakeBusy=signal(false); wakeError=signal(''); wakeNotice=signal('');
 wakeDiscoverBusy=signal(false); wakeDiscoverState=signal(''); wakeDiscoverCandidates=signal<WakeCandidate[]>([]);
 private wakeDiscoverySeen=new Set<string>();
 wakeMac=''; wakeBroadcast='255.255.255.255'; wakeRelay='';
 sleepBusy=signal(false); powerPolicyBusy=signal(false);
 autoSuspendEnabled=false; idleMinutes=30;

 cancellingJobId=signal('');
 theme=signal<'light'|'dark'>('light');
 permissionChoice='STANDARD'; userIntent=''; installPrompt:any=null;
 managerError=signal(false); permissionBusy=signal(false); permissionError=signal(''); pendingPermission:{deviceId:string;level:string;expected_profile:string|null;expected_grant:string|null}|null=null; renameValue=''; grantSubject=''; grantLevel='STANDARD'; initialPermission='FULL_CONTROL';
 selectedGrantSubject=''; grantToRemove=''; awaitingGrantRemoval=false;
 audit=signal<any[]>([]); auditBusy=signal(false);
 detail=signal<Device|null>(null); detailedDeviceId='';
 capabilities=['filesystem','shell','process','git','docker','services','packages','system_power','desktop','screen','keyboard','mouse','clipboard','agent_update','privileged_helper'];
 private staleInspect=0; private staleActivity=0;
 private timer:any; private metricsTimer:any; private fastTimer:any; private activityTimer:any;
 private deviceRefreshStarted=0; private deviceRefreshApplied=0;
 private fastBusy=false; private jobsBusy=false; private jobsTimer:any; private destroyed=false;
 private modalReturnFocus:HTMLElement|null=null;
 private readonly sessionEpoch=new SessionEpoch();

 selectedDevice=computed(()=>this.devices()[this.selected()] ?? null);
 wakeRelays(target:Device):Device[]{
  return this.devices().filter(d=>d.id!==target.id && (d.is_owner||d.managed_by_me) && !d.revoked_at && /linux|win/i.test(d.platform||''));
 }
 async discoverWakeConfig(background=false){
  const d=this.selectedDevice();
  if(!d||( !d.is_owner&&!d.managed_by_me)||!this.deviceOnline(d)||d.wake_config||this.wakeDiscoverBusy())return;
  if(background&&this.wakeDiscoverySeen.has(d.id))return;
  this.wakeDiscoverySeen.add(d.id);
  this.wakeDiscoverBusy.set(true);this.wakeError.set('');this.wakeDiscoverState.set('');
  const currentId=d.id;
  try{
   const result=await request<WakeDiscoveryResult>('/api/devices/'+encodeURIComponent(d.id)+'/wake-discover','POST',{});
   if(this.selectedDevice()?.id!==currentId)return;
   this.wakeDiscoverState.set(result.status);
   const candidates=result.candidates||[];
   this.wakeDiscoverCandidates.set(candidates);
   if(result.status==='configured_unverified'){
     await this.refresh(true);this.loadWakeDraft();
     this.wakeNotice.set('Wake settings discovered automatically. Verify a real suspend/wake cycle before automatic sleep.');
   }else if(candidates.length===1){
     this.wakeMac=candidates[0].mac_address;
     this.wakeBroadcast=candidates[0].broadcast_address;
     this.wakeRelay=candidates[0].relay_device_id;
   }else if(candidates.length>1){
     this.wakeNotice.set('Several possible wake paths were detected. Select the correct relay below, then save. A shared subnet alone cannot prove devices are on the same LAN.');
   }else if(!background){
     this.wakeNotice.set('No safe automatic wake path found. Check that another authorized Agent is online in the same network, or use Advanced manual setup.');
   }
  }catch(e){if(!background)this.wakeError.set('Automatic detection failed: '+this.err(e));}
  finally{this.wakeDiscoverBusy.set(false);}
 }
 wakeDiscoveryLabel(){
  const d=this.selectedDevice();
  if(d?.wake_config)return d.power_policy?.wake_verified_at?'Wake path configured — authenticated recovery observed.':'Wake path configured — physical wake unverified until tested.';
  const s=this.wakeDiscoverState()||d?.wake_discovery?.status||'';
  const msg:Record<string,string>={
   'no_relay':'No authorized online relay found.',
   'no_authorized_online_relay':'No authorized online relay found.',
   'network_mismatch':'No matching local network detected.',
   'unsupported_target':'No eligible Ethernet wake target detected. Wi-Fi can still act as a relay.',
   'ambiguous_relay':'Multiple possible routes — choose in Advanced settings.',
   'no_interface':'No compatible active Ethernet interface detected.',
   'no_compatible_interface':'No compatible active Ethernet interface detected.',
   'probe_failed':'Could not read network interfaces. Check Agent permissions.',
   'not_available':'Automatic discovery not available yet.',
   'device_offline':'Device must be online for initial discovery.',
  };
  return msg[s]||'Discover Wake-on-LAN settings without entering network addresses.';
 }
 loadWakeDraft(){
  const c=this.selectedDevice()?.wake_config;
  this.wakeMac=c?.mac_address||'';
  this.wakeBroadcast=c?.broadcast_address||'255.255.255.255';
  this.wakeRelay=c?.relay_device_id||'';
  this.autoSuspendEnabled=this.selectedDevice()?.power_policy?.auto_suspend_enabled||false;
  this.idleMinutes=this.selectedDevice()?.power_policy?.idle_minutes||30;
  this.wakeError.set('');this.wakeNotice.set('');
  this.wakeDiscoverCandidates.set([]);this.wakeDiscoverState.set('');
 }
 async saveWakeConfig(){
  const d=this.selectedDevice();if(!(d?.is_owner||d?.managed_by_me)||this.wakeBusy())return;
  this.wakeBusy.set(true);this.wakeError.set('');
  try{
   await request('/api/devices/'+encodeURIComponent(d.id)+'/wake-config','PUT',{
    mac_address:this.wakeMac.trim(),relay_device_id:this.wakeRelay,broadcast_address:this.wakeBroadcast.trim()
   });
   await this.refresh(true);this.loadWakeDraft();
   this.wakeNotice.set('Wake-on-LAN settings saved for this device.');
   this.message('Wake-on-LAN configured.');
  }catch(e){this.wakeError.set('Could not save: '+this.err(e));}
  finally{this.wakeBusy.set(false);}
 }
 async removeWakeConfig(){
  const d=this.selectedDevice();if(!(d?.is_owner||d?.managed_by_me)||this.wakeBusy())return;
  this.wakeBusy.set(true);this.wakeError.set('');
  try{
   await request('/api/devices/'+encodeURIComponent(d.id)+'/wake-config','DELETE');
   await this.refresh(true);this.loadWakeDraft();
   this.wakeNotice.set('Wake settings removed.');
   this.message('Wake configuration removed.');
  }catch(e){this.wakeError.set('Could not remove: '+this.err(e));}
  finally{this.wakeBusy.set(false);}
 }
 async wakeDevice(){
  const d=this.selectedDevice();if(!(d?.is_owner||d?.managed_by_me)||!d.wake_config||this.deviceOnline(d)||this.wakeBusy())return;
  this.wakeBusy.set(true);this.wakeError.set('');
  try{
   await request('/api/devices/'+encodeURIComponent(d.id)+'/wake','POST');
   this.wakeNotice.set('Wake signal sent. Waiting for the device to reconnect…');
   this.message('Wake-on-LAN signal sent to '+d.display_name+'.');
   void this.refreshDeviceStates();
  }catch(e){this.wakeError.set('Wake failed: '+this.err(e));this.message('Wake failed: '+this.err(e));}
  finally{this.wakeBusy.set(false);}
 }

 async suspendDevice(guarded=false){
  const d=this.selectedDevice();
  if(!d||( !d.is_owner&&!d.managed_by_me)||this.sleepBusy()||!this.deviceOnline(d)||!d.wake_config||d.power_policy?.transition_state==="suspending")return;
  if(!window.confirm('Suspend '+d.display_name+'? Active applications and hosted services may become unavailable. The configured wake relay must remain online.'+(guarded?' A one-shot four-minute recovery timer will be requested; recovery is not guaranteed. Automatic sleep will be disabled until the test is verified.':'')))return;
  this.sleepBusy.set(true);this.wakeError.set('');
  try{
   await request('/api/devices/'+encodeURIComponent(d.id)+'/suspend','POST',{confirm:true,dry_run:false,...(guarded?{recovery_seconds:240}:{})});
   this.wakeNotice.set(guarded?'Guarded suspend scheduled. Wake the device before the recovery timer expires.':'Suspend scheduled. The status will change after the Agent disconnects.');
   if(guarded)this.autoSuspendEnabled=false;
   this.message('Suspend scheduled for '+d.display_name+'.');
   void this.refreshDeviceStates();
  }catch(e){this.wakeError.set('Suspend failed: '+this.err(e));}
  finally{this.sleepBusy.set(false);}
 }
 async savePowerPolicy(){
  const d=this.selectedDevice();if(!d||(!d.is_owner&&!d.managed_by_me)||this.powerPolicyBusy())return;
  if(this.autoSuspendEnabled&&!d.power_policy?.wake_verified_at){
   this.wakeError.set('Verify a successful wake from suspend before enabling automatic sleep.');return;
  }
  if(this.autoSuspendEnabled&&!window.confirm('Enable automatic sleep after '+this.idleMinutes+' minutes of verified inactivity? It will be blocked by active work, services or missing wake relay.'))return;
  this.powerPolicyBusy.set(true);this.wakeError.set('');
  try{
   await request('/api/devices/'+encodeURIComponent(d.id)+'/power-policy','PUT',{
    enabled:this.autoSuspendEnabled,idle_minutes:this.idleMinutes,confirm:this.autoSuspendEnabled
   });
   await this.refresh(true);this.loadWakeDraft();
   this.wakeNotice.set('Automatic sleep policy saved.');
  }catch(e){this.wakeError.set('Could not update sleep policy: '+this.err(e));}
  finally{this.powerPolicyBusy.set(false);}
 }
 deviceSuspended(d:Device){return !this.deviceOnline(d)&&d.status==='suspended';}
 deviceStateLabel(d:Device){
  switch(d.power_policy?.transition_state){
   case 'suspending':return 'Suspending';
   case 'waking':return 'Waking';
   case 'wake_unconfirmed':return 'Wake unconfirmed';
   default:return this.deviceOnline(d)?'Online':this.deviceSuspended(d)?'Suspended':'Offline';
  }
 }

 filteredActivity=computed(()=>{const filter=this.activityFilter().trim().toLowerCase();return filter?this.activity().filter(e=>(this.dataItem(e)+' '+this.dataDetail(e)+' '+String(e.status||'')).toLowerCase().includes(filter)):this.activity();});
 pageCount=computed(()=>Math.max(1,Math.ceil(this.filteredActivity().length/this.activityPageSize)));
 pagedActivity=computed(()=>this.filteredActivity().slice((this.activityPage()-1)*this.activityPageSize,this.activityPage()*this.activityPageSize));
 activeOperations=computed(()=>this.jobsById()[this.selectedDevice()?.id||'']||0);
 logoFor(status:'online'|'offline'|'loading'|'working'|'attention'|'completed'|'idle'){return '/brand/octopus-'+status+'.svg?v=20261029-v8';}
 deviceOnline(d:Device){return d.status!=='suspended'&&(typeof d.connected==='boolean'?d.connected:d.status==='online');}
 deviceWorking(d:Device){return this.deviceOnline(d)&&(this.jobsById()[d.id]||0)>0;}
 devicePermission(d:Device){return this.levelName(d.permission_profile||null);}
 deviceRole(d:Device){return deviceDisplayRole(d, this.roleOverrides());}
 deviceType(d:Device){return deviceDisplayType(this.deviceRole(d));}
 deviceOS(d:Device){return deviceDisplayOS(d.platform);}
 roleSelection(d:Device){return this.roleOverrides()[d.id]||'auto';}
 setDeviceRole(d:Device,role:string){
   if(role!=='auto'&&!isDeviceDisplayRole(role))return;
   const next={...this.roleOverrides()};if(role==='auto')delete next[d.id];else next[d.id]=role;
   this.roleOverrides.set(next);
   try{localStorage.setItem('commandcore:display-types:'+String(this.session()?.subject||'local'),JSON.stringify(next));}catch{}
 }
 loadDeviceRoles(){try{
  const raw=localStorage.getItem('commandcore:display-types:'+String(this.session()?.subject||'local'));
  if(raw){const obj=JSON.parse(raw);if(obj&&typeof obj==='object'&&!Array.isArray(obj))this.roleOverrides.set(obj);}
 }catch{}
 }
 osSymbol(d:Device){return deviceDisplayOSSymbol(d.platform);}

 resetActivity(){this.activityPage.set(1);this.activityFilter.set('');this.activityLoaded.set(false);this.activity.set([]);this.activityError.set('');}
 activitySearch(v:string){this.activityFilter.set(v);this.activityPage.set(1);}

 onlineCount=computed(()=>this.devices().filter(d=>this.deviceOnline(d)).length);
 displayDevices=computed(()=>this.devices().filter(d=>!d.revoked_at));
 selectedMetrics=computed(()=>this.inspect()?.system_metrics||null);
 selectedInfo=computed(()=>this.inspect()?.system_info||null);
 oauthProfile=computed(()=>{
   const session=this.session();
   // The first-party Workspace is an authenticated device manager.
   // API OAuth scopes are not device permission tiers; the device grant,
   // server policy and local Agent ceiling remain authoritative.
   if(['oauth2-panel','panel-cookie','bootstrap-bearer'].includes(session?.auth_kind))return 'NOT_APPLICABLE';
   const scopes=Array.isArray(session?.scopes)?session.scopes:[];
   return scopes.includes('commandcore:full')?'FULL_CONTROL':scopes.includes('commandcore:standard')?'STANDARD':scopes.includes('commandcore:read')?'READ_ONLY':'NO_ACCESS';
 });
 ownGrant=computed(()=>{
  const d=this.selectedDevice();if(!d)return null;
  const grant=Array.isArray(d.grants)?d.grants.find((g:any)=>g.subject===this.session()?.subject)?.max_permission_profile:null;
  if(d.managed_by_me&&Array.isArray(d.grants)&&grant)return grant;
  return grant||d.access_max_permission_profile||(d.is_owner?'FULL_CONTROL':null);
 });
 localCeiling=computed(()=>this.selectedDevice()?.capabilities?.['local_max_permission_profile']||'STANDARD');
 helperReady=computed(()=>this.selectedDevice()?.capabilities?.['privileged_helper']===true);
 localFullReady=computed(()=>this.localCeiling()==='FULL_CONTROL'&&this.helperReady()&&!!this.selectedDevice()?.connected);
 fullEligible=computed(()=>this.localFullReady()&&['FULL_CONTROL','NOT_APPLICABLE'].includes(this.oauthProfile()));
 oauthFullReady=computed(()=>['FULL_CONTROL','NOT_APPLICABLE'].includes(this.oauthProfile()));
 oauthStandardReady=computed(()=>['STANDARD','FULL_CONTROL','NOT_APPLICABLE'].includes(this.oauthProfile()));
 permissionOAuthReady(level:string){return level==='FULL_CONTROL'?this.oauthFullReady():this.oauthStandardReady();}

 permissionLayers=computed(()=>{
   const d=this.selectedDevice();if(!d)return [];
   return [
     // External API clients may retain scoped OAuth permission ceilings,
     // but a signed-in first-party Workspace has no account-wide device tier.
     ...(this.oauthProfile()==='NOT_APPLICABLE'?[]:[{name:'API client scope',value:this.oauthProfile(),help:'An external OAuth client may have its own access restriction.'}]),
     {name:'Server policy',value:d.permission_profile||'UNKNOWN',help:'Configured permission profile for this device; may also restrict other accounts.'},
     {name:'Account grant',value:this.ownGrant()||'NOT_GRANTED',help:d.is_owner?'Owner permission.':'The current account’s explicit device grant.'},
     {name:'Local ceiling',value:this.localCeiling(),help:this.helperReady()?'Helper available; local ceiling is still authoritative.':'Full Control requires a locally approved, healthy privileged helper.'}
   ];
 });
 effectivePermission=computed(()=>{
   const d=this.selectedDevice();if(!d)return 'UNKNOWN';
   const ranks:Record<string,number>={READ_ONLY:0,STANDARD:1,FULL_CONTROL:2};
   if(!this.ownGrant()&&d.managed_by_me&&!d.is_owner)return 'NOT_GRANTED';
   const layers=this.permissionLayers().map(l=>l.value).filter(v=>v!=='NOT_APPLICABLE');
   if(layers.some(v=>v==='NO_ACCESS'))return 'NO_ACCESS';
   if(layers.some(v=>!(v in ranks)))return 'UNKNOWN';
   return Object.keys(ranks).find(k=>ranks[k]===Math.min(...layers.map(v=>ranks[v])))||'UNKNOWN';
 });
 canFull=computed(()=>this.localFullReady()&&!!this.selectedDevice()?.managed_by_me);
 updateTrustReady=computed(()=>this.selectedDevice()?.capabilities?.['agent_update_trust_configured']!==false);
 needsLocalRepair=computed(()=>{const d=this.selectedDevice();if(!d)return false;return !this.localFullReady()||!!d.capabilities?.['policy_error']||d.capabilities?.['agent_update_trust_configured']===false;});
 canStandard=computed(()=>this.localCeiling()!=='READ_ONLY');
 myGrantNeedsRestore=computed(()=>!!this.selectedDevice()?.managed_by_me&&!this.ownGrant());
 updateAvailable=computed(()=>this.selectedDevice()?.agent_update_available===true);
 tabs:{key:View;label:string;icon:string}[]=[
  {key:'workspace',label:'Workspace',icon:'◈'}, {key:'hardware',label:'Hardware',icon:'▤'},
  {key:'activity',label:'Activity',icon:'≋'},
  {key:'access',label:'Access',icon:'◇'},{key:'files',label:'Files',icon:'▦'}
 ];
 constructor(){
  window.addEventListener('keydown',this.onKey);
  window.addEventListener('beforeinstallprompt',this.onInstall as any);
  // Focus changes only after Angular has rendered the dialog.
  effect(()=>{
   const state=this.overlay();
   queueMicrotask(()=>this.syncDialogFocus(state));
  });
 }
 ngOnInit(){this.initTheme();void this.init();}
 initTheme(){let t:'light'|'dark'='light';try{const s=localStorage.getItem('cc-theme');if(s==='dark'||s==='light')t=s;}catch{}this.applyTheme(t);}
 toggleTheme(){const next=this.theme()==='dark'?'light':'dark';try{localStorage.setItem('cc-theme',next);}catch{}this.applyTheme(next);}
 private applyTheme(t:'light'|'dark'){this.theme.set(t);if(typeof document!=='undefined'&&document.documentElement){document.documentElement.dataset['theme']=t;}}
 ngOnDestroy(){this.destroyed=true;this.sessionEpoch.end();clearInterval(this.timer);clearInterval(this.fastTimer);clearInterval(this.jobsTimer);clearInterval(this.activityTimer);clearInterval(this.metricsTimer);document.removeEventListener('visibilitychange',this.onResume);window.removeEventListener('focus',this.onResume);window.removeEventListener('online',this.onResume);window.removeEventListener('keydown',this.onKey);window.removeEventListener('beforeinstallprompt',this.onInstall as any);this.modalReturnFocus=null;}
 private syncDialogFocus(state:string){
  if(this.destroyed||this.overlay()!==state)return;
  if(state==='none'){
   const previous=this.modalReturnFocus;this.modalReturnFocus=null;
   if(previous?.isConnected)previous.focus();
   return;
  }
  const dialog=document.querySelector<HTMLElement>('.sheet[role="dialog"], .command-palette[role="dialog"]');
  if(!dialog)return;
  const active=document.activeElement;
  if(!this.modalReturnFocus&&active instanceof HTMLElement&&active!==document.body&&!dialog.contains(active))this.modalReturnFocus=active;
  if(!dialog.contains(document.activeElement)){
   const first=state==='palette'?dialog.querySelector<HTMLElement>('input'):dialog.querySelector<HTMLElement>('.x-close');
   (first||dialog).focus();
  }
 }
 private trapDialogTab(event:KeyboardEvent){
  const dialog=document.querySelector<HTMLElement>('.sheet[role="dialog"], .command-palette[role="dialog"]');
  if(!dialog)return;
  const selector='button:not([disabled]),a[href],input:not([disabled]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex="-1"])';
  const focusable=Array.from(dialog.querySelectorAll<HTMLElement>(selector)).filter(el=>
   !el.closest('details:not([open]),[hidden],[inert]') &&
   getComputedStyle(el).display!=='none' && getComputedStyle(el).visibility!=='hidden'
  );
  if(!focusable.length){event.preventDefault();dialog.focus();return;}
  const at=focusable.indexOf(document.activeElement as HTMLElement);
  if(at<0||(event.shiftKey&&at===0)||(!event.shiftKey&&at===focusable.length-1)){
   event.preventDefault();(event.shiftKey?focusable[focusable.length-1]:focusable[0]).focus();
  }
 }
 private onKey=(event:KeyboardEvent)=>{
  if((event.ctrlKey||event.metaKey)&&event.key.toLowerCase()==='k'&&this.loggedIn()&&this.overlay()==='none'){
   event.preventDefault();this.accountMenu.set(false);this.overlay.set('palette');return;
  }
  if(event.key==='Escape'){
   if(this.overlay()!=='none'){event.preventDefault();this.overlay.set('none');return;}
   if(this.accountMenu()){event.preventDefault();this.accountMenu.set(false);}
   return;
  }
  if(this.overlay()!=='none'){
   if(event.key==='Tab')this.trapDialogTab(event);
   return;
  }
  // Arrow keys should not change devices while users operate other controls.
  const target=event.target as HTMLElement|null;
  if(!event.altKey&&!event.ctrlKey&&!event.metaKey&&target?.closest('.device-rail .device-tile')){
   if(event.key==='ArrowRight'||event.key==='ArrowLeft'){
    event.preventDefault();void this.move(event.key==='ArrowRight'?1:-1);
   }
  }
 };
 private onInstall=(event:Event)=>{event.preventDefault();this.installPrompt=event;};
 private onResume=()=>{if(!document.hidden&&this.loggedIn()){void this.refreshDeviceStates();void this.refresh(true);void this.loadSelectedJobs();if(this.view()==='activity'||this.view()==='workspace'||this.view()==='files')void this.loadActivity();}};
 toggleAccount(){this.overlay.set('none');this.accountMenu.update(x=>!x);}

 mobileFocusWorkspace(){if(typeof window!=='undefined'&&typeof window.matchMedia==='function'&&window.matchMedia('(max-width:720px)').matches){requestAnimationFrame(()=>document.querySelector('.workspace-frame')?.scrollIntoView({behavior:window.matchMedia('(prefers-reduced-motion:reduce)').matches?'instant':'smooth',block:'start'}));}}
 async installApp(){if(this.installPrompt){await this.installPrompt.prompt();this.installPrompt=null;}else this.message('Use your browser menu to add CommandCore to your home screen.');}
 /** Clear user-specific cached data immediately when authentication ends. */
 private endSession(message=''){
  this.sessionEpoch.end();
  this.staleInspect++;this.staleActivity++;
  this.loggedIn.set(false);this.session.set(null);this.error.set(message);
  this.devices.set([]);this.pending.set([]);this.detail.set(null);this.inspect.set(null);
  this.activity.set([]);this.activityLoaded.set(false);this.activityError.set('');
  this.jobsById.set({});this.audit.set([]);this.roleOverrides.set({});this.lastRevokedDevice.set(null);
  this.pendingPermission=null;this.confirmation=null;this.typedCode='';this.grantSubject='';
  this.grantToRemove='';this.selectedGrantSubject='';this.commandQuery.set('');
  this.notice.set('');this.selected.set(0);this.activityLoading.set(false);
  this.auditBusy.set(false);this.permissionBusy.set(false);
  this.accountMenu.set(false);this.overlay.set('none');this.syncHealthy.set(false);
 }
 async init(){
  this.loading.set(true);try{const session=await request('/api/session');if(this.destroyed)return;this.sessionEpoch.start();this.session.set(session);this.loggedIn.set(true);this.error.set('');this.loadDeviceRoles();await this.refresh();if(!this.loggedIn())return;await this.loadSelectedJobs();if(!this.loggedIn())return;this.restorePermissionIntent();
   this.fastTimer=setInterval(()=>{if(!document.hidden)void this.refreshDeviceStates();},4000);
   this.timer=setInterval(()=>{if(this.loggedIn()&&!document.hidden)void this.refresh(true);},16000);
   this.activityTimer=setInterval(()=>{if(this.loggedIn()&&!document.hidden&&['workspace','activity','files'].includes(this.view()))void this.loadActivity();if(this.loggedIn()&&!document.hidden)void this.loadSelectedJobs();},5000);
   this.jobsTimer=setInterval(()=>{if(!document.hidden)void this.refreshActiveJobs();},8000);
   void this.refreshActiveJobs();
   this.metricsTimer=setInterval(()=>{if(this.loggedIn()&&!document.hidden&&(this.view()==='workspace'||this.view()==='hardware'))void this.loadInspect();},45000);
     document.addEventListener('visibilitychange',this.onResume);window.addEventListener('focus',this.onResume);window.addEventListener('online',this.onResume);
  }catch(e){if(isUnauthorized(e))this.endSession('Session expired. Sign in again.');else if(!this.loggedIn())this.error.set(this.err(e));else this.message(this.err(e));}finally{this.loading.set(false);}
 }
 async signOut(){
   if(this.logoutBusy())return;this.logoutBusy.set(true);
   try{
    if(this.session()?.identity_signout_required){
      const response=await fetch('/identity/api/sign-out',{
        method:'POST',credentials:'same-origin',cache:'no-store',
        headers:{'Content-Type':'application/json'},body:'{}'
      });
      const result=await response.json().catch(()=>null);
      if(!response.ok||result?.success!==true)throw new Error('Identity session could not be revoked');
    }
    await request('/api/session','DELETE');this.endSession();
    location.replace('/');
   }catch(e){this.message('Sign out failed: '+this.err(e));this.logoutBusy.set(false);}
 }
 async refreshDeviceStates(){
  if(this.fastBusy||!this.loggedIn())return;const sessionVersion=this.sessionEpoch.snapshot();const generation=++this.deviceRefreshStarted;this.fastBusy=true;this.syncing.set(true);
  try{
   const result=await request<{devices:Device[]}>('/api/devices');
   if(!this.sessionEpoch.isCurrent(sessionVersion)||generation<this.deviceRefreshApplied)return;
   this.deviceRefreshApplied=generation;
   const previous=this.devices();const retained=new Map(previous.map(d=>[d.id,d]));
   const updated:Device[]=(result.devices||[]).filter(d=>!d.revoked_at).map(d=>({...retained.get(d.id),...d,managed_by_me:retained.get(d.id)?.managed_by_me||d.managed_by_me,grants:retained.get(d.id)?.grants||d.grants}));
   for(const old of previous){if(old.managed_by_me&&!old.revoked_at&&!updated.some(d=>d.id===old.id))updated.push(old);}
   const prior=this.selectedDevice()?.id;this.devices.set(updated);if(prior){const index=updated.findIndex(d=>d.id===prior);if(index>=0)this.selected.set(index);else this.selected.set(0);}
   this.syncHealthy.set(true);this.lastSynced.set(Date.now());
  }catch(e){if(this.sessionEpoch.isCurrent(sessionVersion)){if(generation>=this.deviceRefreshApplied)this.syncHealthy.set(false);if(isUnauthorized(e))this.endSession('Session expired. Sign in again.');}}
  finally{this.fastBusy=false;this.syncing.set(false);}
 }
 async refreshActiveJobs(){
   if(this.jobsBusy||!this.loggedIn())return;const sessionVersion=this.sessionEpoch.snapshot();this.jobsBusy=true;
   const candidates=this.devices().filter(d=>this.deviceOnline(d)).slice(0,6);
   try{
     const results=await Promise.allSettled(candidates.map(d=>request<{device:Device}>('/api/devices/'+encodeURIComponent(d.id))));
     if(!this.sessionEpoch.isCurrent(sessionVersion))return;
     const next={...this.jobsById()};
     candidates.forEach((d,i)=>{const result=results[i];next[d.id]=result.status==='fulfilled'&&Array.isArray(result.value.device?.active_jobs)?result.value.device.active_jobs.length:0;});
     for(const d of this.devices())if(!this.deviceOnline(d))next[d.id]=0;
     this.jobsById.set(next);
   }finally{this.jobsBusy=false;}
 }
 async loadSelectedJobs(){
   const sessionVersion=this.sessionEpoch.snapshot();
   const d=this.selectedDevice();if(!d||!this.deviceOnline(d)){this.detail.set(null);return;}
   try{const payload=await request<{device:Device}>('/api/devices/'+encodeURIComponent(d.id));if(this.sessionEpoch.isCurrent(sessionVersion)&&this.selectedDevice()?.id===d.id){this.detail.set(payload.device);this.jobsById.update(map=>({...map,[d.id]:Array.isArray(payload.device.active_jobs)?payload.device.active_jobs.length:0}));}}
   catch{ /* a temporarily unavailable detail endpoint must not invent an active job */if(this.sessionEpoch.isCurrent(sessionVersion)&&this.selectedDevice()?.id===d.id){this.detail.set(null);this.jobsById.update(map=>({...map,[d.id]:0}));} }
 }

 async refresh(quiet=false){
  const sessionVersion=this.sessionEpoch.snapshot();
  if(!this.sessionEpoch.isCurrent(sessionVersion))return;
  const generation=++this.deviceRefreshStarted;
  try{
   const [d,m,p]=await Promise.all([
    request<{devices:Device[]}>('/api/devices'),
    request<{devices:Device[]}>('/api/managed-devices').then(v=>({devices:v.devices,failed:false})).catch(()=>({devices:[],failed:true})),
    request<{enrollments:Pending[]}>('/api/enrollment/pending').catch(()=>({enrollments:[]}))
   ]);
   const merged=new Map<string,Device>();
   for(const device of d.devices||[])merged.set(device.id,device);
   for(const item of m.devices||[]){
    const accessible=merged.get(item.id);
    // The operational device list is authoritative for presence. Management
    // metadata must not overwrite its connection snapshot.
    merged.set(item.id,{...accessible,...item,managed_by_me:true,...(accessible?{
      connected:accessible.connected,status:accessible.status,last_seen:accessible.last_seen
    }:{})});
   }
   const list=Array.from(merged.values()).filter(x=>!x.revoked_at);
   if(!this.sessionEpoch.isCurrent(sessionVersion)||generation<this.deviceRefreshApplied)return;
   this.deviceRefreshApplied=generation;this.managerError.set(m.failed);
   const prior=this.selectedDevice()?.id;
   this.devices.set(list);this.pending.set(p.enrollments||[]);
   if(!quiet)this.loadWakeDraft();
   if(prior){const idx=list.findIndex(x=>x.id===prior);this.selected.set(idx>=0?idx:0);}
   if(!quiet){this.lastSynced.set(Date.now());this.syncHealthy.set(true);this.permissionChoice=this.ownGrant()||'STANDARD';this.renameValue=this.selectedDevice()?.display_name||'';if(this.view()==='workspace'||this.view()==='hardware')await this.loadInspect();if(this.view()==='activity'||this.view()==='workspace')await this.loadActivity();await this.loadSelectedJobs();}
  }catch(e){if(!this.sessionEpoch.isCurrent(sessionVersion))return;if(isUnauthorized(e))this.endSession('Your session expired. Sign in again to continue.');else if(!quiet)this.message('Devices: '+this.err(e));}
 }
 async move(step:number){const n=this.devices().length;if(!n)return;await this.select((this.selected()+step+n)%n);}
 async select(i:number){this.selected.set(i);this.loadWakeDraft();if(this.view()==='hardware')void this.discoverWakeConfig(true);this.detail.set(null);this.inspect.set(null);this.resetActivity();this.permissionError.set('');this.updateStatus.set('');this.updateError.set('');this.permissionChoice=this.ownGrant()||'STANDARD';this.renameValue=this.selectedDevice()?.display_name||'';this.mobileFocusWorkspace();if(this.view()==='workspace'||this.view()==='hardware')await this.loadInspect();if(this.view()==='activity'||this.view()==='workspace')await this.loadActivity();await this.loadSelectedJobs();}
 async show(view:View){this.view.set(view);this.accountMenu.set(false);this.overlay.set('none');this.mobileFocusWorkspace();if(view==='hardware')void this.discoverWakeConfig(true);if(view==='hardware'||(view==='workspace'&&!this.inspect()))await this.loadInspect();if(view==='access')this.onAccess();if(view==='activity'||view==='workspace'||view==='files')await this.loadActivity();}
 async loadInspect(){const sessionVersion=this.sessionEpoch.snapshot();const device=this.selectedDevice();if(!device)return;if(!this.deviceOnline(device)){this.inspect.set(null);return;}
  const generation=++this.staleInspect;
  try{const result=await request<Inspect>('/api/devices/'+encodeURIComponent(device.id)+'/inspect','POST');if(this.sessionEpoch.isCurrent(sessionVersion)&&generation===this.staleInspect&&this.selectedDevice()?.id===device.id)this.inspect.set(result);}catch{if(this.sessionEpoch.isCurrent(sessionVersion)&&generation===this.staleInspect)this.inspect.set(null);}
 }
 fileActivity=computed(()=>this.activity().filter((e:any)=>/^(fs\.|transfer\.|file\.)/i.test(String(e.tool||e.operation||''))).slice(0,12));
 async loadActivity(){const sessionVersion=this.sessionEpoch.snapshot();const d=this.selectedDevice();if(!d)return;const generation=++this.staleActivity;const first=!this.activityLoaded();if(first)this.activityLoading.set(true);
  try{const result=await request<any>('/api/devices/'+encodeURIComponent(d.id)+'/activity');if(!this.sessionEpoch.isCurrent(sessionVersion)||generation!==this.staleActivity||this.selectedDevice()?.id!==d.id)return;
  this.activityError.set('');this.activityLoaded.set(true);
  this.activity.set(Array.isArray(result)?result:Array.isArray(result.events)?result.events:Array.isArray(result.activity)?result.activity:Array.isArray(result.rows)?result.rows:[]);
  this.activityPage.set(Math.min(this.activityPage(),Math.max(1,Math.ceil(this.filteredActivity().length/this.activityPageSize))));
 }catch(e){if(this.sessionEpoch.isCurrent(sessionVersion)&&generation===this.staleActivity){this.activityError.set(this.err(e));this.activityLoaded.set(true);}}finally{if(this.sessionEpoch.isCurrent(sessionVersion)&&generation===this.staleActivity)this.activityLoading.set(false);}}
 async checkInstall(){this.installChecked.set(false);this.helperAvailable.set(false);this.standardAvailable.set(false);const available=async(path:string)=>{try{return (await fetch(path,{method:'HEAD',credentials:'same-origin',cache:'no-store'})).ok;}catch{return false;}};const [full,standard]=await Promise.all([available('/install/linux-ready'),available('/install/linux-standard-ready')]);this.helperAvailable.set(full);this.standardAvailable.set(standard);this.installChecked.set(true);}
 openAdd(platform?:'linux'|'windows'){const visitor=typeof navigator!=='undefined'&&/Windows/i.test(navigator.userAgent)?'windows':'linux';this.installPlatform.set(platform||visitor);this.migratePrivate.set(false);this.windowsStandardOnly.set(false);this.overlay.set('add');if(this.installPlatform()==='linux')void this.checkInstall();else void this.checkWindowsInstall();}
 async checkWindowsInstall(){
  const serial=++this.windowsInstallSerial;
  this.windowsInstallChecked.set(false);this.windowsAvailable.set(false);
  let available=false;
  try{available=(await fetch('/install/windows-standard-ready',{method:'HEAD',credentials:'same-origin',cache:'no-store',redirect:'error'})).ok;}catch{}
  if(serial!==this.windowsInstallSerial)return;
  this.windowsAvailable.set(available);this.windowsInstallChecked.set(true);
 }
 windowsCmd():string{
  const suffix=this.windowsStandardOnly()?' -NoFullControlPreparation':'';
  return "$setup = Join-Path $env:TEMP ('commandcore-install-' + [Guid]::NewGuid().ToString('N') + '.ps1'); Invoke-WebRequest -ErrorAction Stop -UseBasicParsing -Uri '"+location.origin+"/install/windows-standard-ready' -OutFile $setup; powershell.exe -NoProfile -ExecutionPolicy Bypass -File $setup"+suffix;
 }
 windowsRepairCmd():string{
  const flag=this.windowsRepairMode()==='reset_standard'?' -ResetLocalPolicyToStandard':' -EnableFullControl';
  return "$setup = Join-Path $env:TEMP ('commandcore-install-' + [Guid]::NewGuid().ToString('N') + '.ps1'); Invoke-WebRequest -ErrorAction Stop -UseBasicParsing -Uri '"+location.origin+"/install/windows-standard-ready' -OutFile $setup; powershell.exe -NoProfile -ExecutionPolicy Bypass -File $setup"+flag;
 }
 linuxRepairCmd():string{
  return 'curl -fsSL '+location.origin+'/install/linux-ready | bash -s -- --upgrade';
 }
 windowsUninstallCmd():string{
  return "$un = Join-Path $env:TEMP ('commandcore-uninstall-' + [Guid]::NewGuid().ToString('N') + '.ps1'); Invoke-WebRequest -ErrorAction Stop -UseBasicParsing -Uri '"+location.origin+"/install/uninstall-windows' -OutFile $un; powershell.exe -NoProfile -ExecutionPolicy Bypass -File $un -Complete";
 }
 windowsReenrollCmd():string{
  return "$setup = Join-Path $env:TEMP ('commandcore-install-' + [Guid]::NewGuid().ToString('N') + '.ps1'); Invoke-WebRequest -ErrorAction Stop -UseBasicParsing -Uri '"+location.origin+"/install/windows-standard-ready' -OutFile $setup; powershell.exe -NoProfile -ExecutionPolicy Bypass -File $setup -Reenroll";
 }
 linuxUninstallCmd():string{
  return 'curl -fsSL '+location.origin+'/install/uninstall-linux | bash -s -- --complete';
 }
 linuxReenrollCmd():string{
  return 'curl -fsSL '+location.origin+'/install/linux-ready | bash -s -- --reenroll';
 }
 policyErrorLabel(code:string|null|undefined):string{
  if(!code)return '';
  if(code==='invalid_or_unreadable_or_untrusted')return 'Local policy file failed ACL/integrity validation; remote jobs are paused until repaired or reset to Standard.';
  return code;
 }
 updateBlockerLabel(code:string):string{
  return ({
   no_newer_recommended_release:'Already at or ahead of the recommended release',
   device_offline:'Device must be online',
   signed_release_feed_not_configured:'Signed release feed is not published yet',
   operator_full_scope_required:'Account Full Control authorization required',
   server_full_control_required:'Device server permission must be Full Control',
   account_full_grant_required:'Your account grant must allow Full Control',
   local_full_control_required:'Device local ceiling must allow Full Control',
   agent_update_not_supported:'Agent does not advertise remote update support',
   signed_update_trust_not_configured:'Device local update trust is not configured (use Repair local setup in the Access tab)'
  } as Record<string,string>)[code]||code;
 }
 activeJobs():any[]{return Array.isArray(this.detail()?.active_jobs)?this.detail()!.active_jobs!:[];}
 async cancelJob(executionId:string){
  if(!executionId||this.cancellingJobId())return;
  this.cancellingJobId.set(executionId);
  try{
   await request('/api/jobs/'+encodeURIComponent(executionId)+'/cancel','POST');
   this.message('Stop signal sent to operation.');
   await Promise.all([this.loadSelectedJobs(),this.loadActivity()]);
  }catch(e){
   this.message('Could not stop operation: '+this.err(e));
  }finally{
   this.cancellingJobId.set('');
  }
 }
 async startAgentUpdate(){
  const d=this.selectedDevice();
  if(!d||this.updateBusy()||!d.agent_update?.can_start)return;
  this.updateBusy.set(true);this.updateError.set('');this.updateStatus.set('Creating signed update rollout…');
  try{
   const created=await request<{rollout:{id:string}}>('/api/devices/'+encodeURIComponent(d.id)+'/agent-update','POST');
   const rolloutId=created.rollout?.id;
   if(!rolloutId)throw Error('Missing rollout id');
   this.updateStatus.set('Staging signed Agent release…');
   let step=await request<{action:string;rollout?:any}>('/api/devices/'+encodeURIComponent(d.id)+'/agent-update/'+encodeURIComponent(rolloutId)+'/advance','POST');
   if(step.action==='staged'){
    this.updateStatus.set('Activating signed release & restarting Agent…');
    step=await request<{action:string;rollout?:any}>('/api/devices/'+encodeURIComponent(d.id)+'/agent-update/'+encodeURIComponent(rolloutId)+'/advance','POST');
   }
   if(step.action==='activating'||step.action==='completed'){
    this.updateStatus.set('Update activated; waiting for Agent reconnect to confirm version.');
    this.message('Agent update activated for '+d.display_name+'.');
   }else if(step.action==='waiting'){
    this.updateStatus.set('Update rollout queued; waiting for device.');
   }else{
    this.updateError.set('Update paused ('+(step.action||'unknown')+').');
   }
   await this.refresh(true);
  }catch(e){
   this.updateError.set(this.err(e));
   this.updateStatus.set('');
   this.message('Agent update failed: '+this.err(e));
  }finally{
   this.updateBusy.set(false);
  }
 }
 openPending(){this.initialPermission=this.oauthFullReady()?'FULL_CONTROL':'STANDARD';this.overlay.set('pending');void this.refresh(true);}
 cmd(kind:'full'|'standard'|'migrate'='full'):string{
  if(kind==='migrate'){
   // Explicit existing-Agent coexistence: keep the original identity, service
   // and signed privileged helper untouched. Local Full Control migration
   // needs a separately reviewed machine-wide helper upgrade.
   return 'XDG_CONFIG_HOME="$HOME/.config/commandcore-public" XDG_DATA_HOME="$HOME/.local/share/commandcore-public" COMMANDCORE_SYSTEMD_CONFIG_HOME="$HOME/.config" COMMANDCORE_AGENT_BIN_DIR="$HOME/.local/share/commandcore-public/bin" COMMANDCORE_AGENT_SERVICE_NAME=commandcore-agent-public.service bash -o pipefail -c \'curl -fsSL '+location.origin+'/install/linux-standard-ready | bash\'';
  }
  return kind==='full'?'bash -o pipefail -c \'curl -fsSL '+location.origin+'/install/linux-ready | bash\'':'bash -o pipefail -c \'curl -fsSL '+location.origin+'/install/linux-standard-ready | bash\'';
 }
 async copy(value:string){try{await navigator.clipboard.writeText(value);this.message('Copied to clipboard');}catch{this.message('Copy unavailable. Select the command and copy manually.');}}
 async decide(enrollment:Pending,approve:boolean){
  if(!/^[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(this.typedCode.trim().toUpperCase())){this.message('Enter the 9-character verification code displayed by your device.');return;}
  if(approve&&this.initialPermission==='FULL_CONTROL'&&!this.oauthFullReady()){this.message('An external API client cannot request Full Control with its current OAuth scope.');return;}
  try{await request('/api/enrollment/pending/'+encodeURIComponent(enrollment.id)+'/decision','POST',{code:this.typedCode.trim().toUpperCase(),approve,grant_to_me:this.grantMyself,initial_permission:approve?this.initialPermission:'STANDARD'});
  this.typedCode='';this.message(approve?'Enrollment approved; wait for the device to connect.':'Enrollment rejected.');this.overlay.set('none');await this.refresh();
  }catch(e){this.message(this.err(e));}
 }
 choosePending(e:Pending){this.userIntent=e.id;this.typedCode='';this.overlay.set('pending');}
 async grantPermission(){
  const d=this.selectedDevice();if(!d?.managed_by_me||this.permissionBusy())return;
  if(this.permissionChoice==='FULL_CONTROL'&&!this.localFullReady()){this.permissionError.set('Full Control is not available locally: the device must be online, its local ceiling must be FULL_CONTROL and its privileged helper must be healthy.');return;}
  if(!this.permissionOAuthReady(this.permissionChoice)){this.overlay.set('permission-reauthorize');return;}
  if(this.permissionChoice==='STANDARD'&&!this.canStandard()){this.permissionError.set('The device local ceiling only allows Read Only.');return;}
  this.permissionError.set('');
  this.pendingPermission={deviceId:d.id,level:this.permissionChoice,expected_profile:d.permission_profile||null,expected_grant:(d.grants||[]).find((g:any)=>g.subject===this.session()?.subject)?.max_permission_profile||null};
  this.overlay.set('permission-confirm');
 }
 beginFullOAuthReconnection(){this.permissionChoice='FULL_CONTROL';this.beginPermissionOAuthReconnection();}
 beginPermissionOAuthReconnection(){
  const d=this.selectedDevice();
  if(!d||!d.managed_by_me)return;
  const level=this.permissionChoice;
  if(level==='FULL_CONTROL'&&!this.localFullReady())return;
  const access=level==='FULL_CONTROL'?'full':'standard';
  try{sessionStorage.setItem('commandcore:pending-permission-reauthorize',JSON.stringify({deviceId:d.id,subject:this.session()?.subject,level,expiresAt:Date.now()+15*60*1000}));}catch{}
  window.location.assign('/auth/login?access='+access);
 }
 restorePermissionIntent(){
  let raw:string|null=null;
  try{raw=sessionStorage.getItem('commandcore:pending-permission-reauthorize');sessionStorage.removeItem('commandcore:pending-permission-reauthorize');}catch{}
  if(!raw)return;
  try{
    const intent=JSON.parse(raw),i=this.devices().findIndex(d=>d.id===intent.deviceId);
    if(i<0||intent.subject!==this.session()?.subject||intent.expiresAt<Date.now()||!['FULL_CONTROL','STANDARD','READ_ONLY'].includes(intent.level))return;
    this.selected.set(i);this.view.set('access');this.onAccess();this.mobileFocusWorkspace();
    this.permissionChoice=intent.level;
    if(this.permissionOAuthReady(intent.level)&&(intent.level!=='FULL_CONTROL'||this.localFullReady())){
      this.message(this.levelName(intent.level)+' OAuth authorization is ready. Review and confirm the change for '+this.selectedDevice()?.display_name+'.');
    } else if(!this.permissionOAuthReady(intent.level)){
      this.permissionError.set('Your OAuth session still lacks '+(intent.level==='FULL_CONTROL'?'commandcore:full':'commandcore:standard')+'. This scope must be granted by the authorization server before changing device permissions.');
    }else{
      this.permissionError.set('Local Full Control is no longer available. Refresh device status and check the privileged helper.');
    }
  }catch{}
 }
 async applyPermission(){
  const d=this.selectedDevice(),pending=this.pendingPermission;
  if(!d||!d.managed_by_me||!pending||d.id!==pending.deviceId||this.permissionBusy())return;
  if(!this.permissionOAuthReady(pending.level)){this.overlay.set('permission-reauthorize');return;}
  this.permissionBusy.set(true);this.permissionError.set('');
  const level=pending.level;
  try{
   await request('/api/managed-devices/'+encodeURIComponent(pending.deviceId)+'/my-permission','PUT',{profile:level,expected_profile:pending.expected_profile,expected_grant:pending.expected_grant});
   this.overlay.set('none');await this.refresh();this.message('Server policy and your grant set to '+this.levelName(level)+'.');
  }catch(e){this.overlay.set('none');this.permissionError.set(this.err(e));await this.refresh();this.message('Permission not changed: '+this.err(e));}
  finally{this.pendingPermission=null;this.permissionBusy.set(false);}
 }
 levelName(level:string|null|undefined){return ({FULL_CONTROL:'Full Control',STANDARD:'Standard',READ_ONLY:'Read Only',NOT_APPLICABLE:'Not applicable',NOT_GRANTED:'Not granted',NO_ACCESS:'No access',UNKNOWN:'Unknown'} as Record<string,string>)[level||'']||level||'Not reported';}
 beginRestoreMyGrant(){const d=this.selectedDevice();if(!d?.managed_by_me||!this.myGrantNeedsRestore())return;this.overlay.set('restore-confirm');}
 async restoreMyGrant(){const d=this.selectedDevice();const subject=this.session()?.subject;
  if(!d?.managed_by_me||!subject||this.permissionBusy())return;
  const level=d.permission_profile==='READ_ONLY'||this.localCeiling()==='READ_ONLY'?'READ_ONLY':'STANDARD';
  this.permissionBusy.set(true);
  try{await request('/api/managed-devices/'+encodeURIComponent(d.id)+'/grants','PUT',{subject,profile:level});this.overlay.set('none');await this.refresh();this.message('Your grant restored without re-enrolling the device.');}
  catch(e){this.message('Restore failed: '+this.err(e));}finally{this.permissionBusy.set(false);}
 }
 beginGrant(){const d=this.selectedDevice();if(!d?.managed_by_me||!this.grantSubject.trim())return;
  if(!['READ_ONLY','STANDARD'].includes(this.grantLevel)){this.message('Account grant API supports Read Only or Standard. Use the device permission control for your own Full Control.');return;}
  this.awaitingGrantRemoval=false;this.overlay.set('grant-confirm');
 }
 beginRemoveGrant(subject:string){if(!this.selectedDevice()?.managed_by_me)return;this.confirmName='';this.grantToRemove=subject;this.awaitingGrantRemoval=true;this.overlay.set('grant-confirm');}
 async applyGrant(){
  const d=this.selectedDevice();if(!d||this.permissionBusy())return;
  this.permissionBusy.set(true);
  try{
   if(this.awaitingGrantRemoval)await request('/api/managed-devices/'+encodeURIComponent(d.id)+'/grants?subject='+encodeURIComponent(this.grantToRemove),'DELETE');
   else await request('/api/managed-devices/'+encodeURIComponent(d.id)+'/grants','PUT',{subject:this.grantSubject.trim(),profile:this.grantLevel});
   this.overlay.set('none');this.grantSubject='';await this.refresh();
   this.message(this.awaitingGrantRemoval?'Account grant removed.':'Account grant saved.');
  }catch(e){this.message('Grant update failed: '+this.err(e));}
  finally{this.permissionBusy.set(false);}
 }
 async loadAudit(){const sessionVersion=this.sessionEpoch.snapshot();const d=this.selectedDevice();if(!d?.managed_by_me||!this.sessionEpoch.isCurrent(sessionVersion))return;this.auditBusy.set(true);this.overlay.set('audit');
  try{const result=await request<any>('/api/managed-devices/'+encodeURIComponent(d.id)+'/audit');if(this.sessionEpoch.isCurrent(sessionVersion)&&this.selectedDevice()?.id===d.id)this.audit.set(result.events||[]);}
  catch(e){if(this.sessionEpoch.isCurrent(sessionVersion)){this.audit.set([]);this.message('Audit unavailable: '+this.err(e));}}finally{if(this.sessionEpoch.isCurrent(sessionVersion))this.auditBusy.set(false);}
 }
 async reloadDeviceDetail(){const sessionVersion=this.sessionEpoch.snapshot();const d=this.selectedDevice();if(!d||!this.sessionEpoch.isCurrent(sessionVersion))return;try{const result=await request<{device:Device}>('/api/devices/'+encodeURIComponent(d.id));if(this.sessionEpoch.isCurrent(sessionVersion)&&this.selectedDevice()?.id===d.id)this.detail.set(result.device);}catch(e){if(this.sessionEpoch.isCurrent(sessionVersion))this.message(this.err(e));}}
 onAccess(){this.permissionChoice=this.ownGrant()||'STANDARD';this.renameValue=this.selectedDevice()?.display_name||'';void this.reloadDeviceDetail();}
 confirmDanger(task:()=>Promise<void>){this.confirmation=task;this.confirmName='';this.overlay.set('confirm');}
 async confirmAction(){if(this.confirmName!==this.selectedDevice()?.display_name)return;try{await this.confirmation?.();this.overlay.set('none');}catch(e){this.message(this.err(e));}}
 async revokeDevice(){const d=this.selectedDevice();if(!d)return;const revokedInfo={name:d.display_name||d.id,isWindows:this.isWindowsDevice(d)};try{await request('/api/managed-devices/'+encodeURIComponent(d.id)+'/revoke','POST');this.lastRevokedDevice.set(revokedInfo);this.message('Device revoked. Run the uninstall or re-enroll command below on the machine.');await this.refresh();}catch(e){this.message(this.err(e));throw e;}}
 async renameDevice(name:string){const d=this.selectedDevice();if(!d||!name.trim())return;try{await request('/api/managed-devices/'+encodeURIComponent(d.id),'PATCH',{display_name:name.trim()});this.message('Name updated');await this.refresh();this.renameValue=name.trim();}catch(e){this.message(this.err(e));}}
 isWindowsDevice(d:Device|null|undefined):boolean{return /win/i.test(String(d?.platform||d?.capabilities?.['platform']||''));}
 runPalette(term:string){const q=term.toLowerCase();this.overlay.set('none');if(q.includes('pending')||q.includes('approv'))this.openPending();else if(q.includes('activity'))void this.show('activity');else if(q.includes('hardware'))void this.show('hardware');else if(q.includes('access')||q.includes('permission'))void this.show('access');else if(q.includes('device')||q.includes('add'))this.openAdd();else if(q.includes('file'))void this.show('files');else void this.show('workspace');}
 message(value:string){this.notice.set(value);setTimeout(()=>{if(this.notice()===value)this.notice.set('');},6500);}
 err(e:unknown){return e instanceof Error?e.message:String(e);}
 pct(n:any){return Number.isFinite(+n)?Math.max(0,Math.min(100,+n)):0;}
 fmtBytes(value:any){const n=Number(value);if(!Number.isFinite(n))return '—';return n>=1e12?(n/1e12).toFixed(1)+' TB':n>=1e9?(n/1e9).toFixed(1)+' GB':(n/1e6).toFixed(0)+' MB';}
 fmtTime(value:any){if(!value)return '—';const date=new Date(typeof value==='number'?value*1000:value);return Number.isNaN(+date)?'—':date.toLocaleString();}
 dataItem(row:any){return typeof row==='object'?row.tool||row.operation||row.action||row.event||row.status||'Operation':String(row);}
 dataDetail(row:any){return typeof row==='object'?row.summary||row.args_summary||row.result_summary||row.device_name||row.status||'': '';}
 json(row:any){return JSON.stringify(row,null,2);}
 relative(i:number,n:number){return (i-this.selected()+n)%n;}
}
