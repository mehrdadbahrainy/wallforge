import { Component, OnInit, OnDestroy, OnChanges, input, output, signal } from '@angular/core';
import { HttpClient, HttpErrorResponse } from '@angular/common/http';
import { FormsModule } from '@angular/forms';
import { firstValueFrom } from 'rxjs';

export interface FirewallRule {
  family: 4 | 6; action: 'allow' | 'deny' | 'reject'; protocol: 'tcp' | 'udp';
  source: string; destination: string; portStart: number; portEnd: number;
}
interface Preview { changeId: string; operation: string; before: string | null; after: FirewallRule | null;
  expiresIn: number; rollbackSeconds: number; protectedPorts: number[]; warning: string; }
interface Pending { pending: boolean; changeId?: string; actor?: string; deadlineUtc?: number; before?: string[]; after?: string[]; }
const emptyRule = (): FirewallRule => ({ family:4, action:'allow', protocol:'tcp', source:'0.0.0.0/0', destination:'0.0.0.0/0', portStart:443, portEnd:443 });

@Component({selector:'wf-safe-apply',standalone:true,imports:[FormsModule],templateUrl:'./safe-apply.component.html'})
export class SafeApplyComponent implements OnInit, OnDestroy, OnChanges {
  readonly rules = input.required<string[]>();
  readonly firewallState = input('active');
  readonly token = input.required<string>();
  readonly actor = input.required<string>();
  readonly changed = output<void>();
  readonly preview = signal<Preview|null>(null);
  readonly pending = signal<Pending|null>(null);
  readonly busy = signal(false);
  readonly error = signal('');
  readonly now = signal(Date.now());
  readonly acknowledged = signal(false);
  readonly verified = signal(false);
  readonly available = signal(false);
  operation: 'create'|'update'|'delete'|'enable'|'disable' = 'create';
  index: number|null = null;
  rule: FirewallRule = emptyRule();
  private timer?: ReturnType<typeof setInterval>;
  private destroyed = false;
  private lastRefresh = 0;
  constructor(private readonly http:HttpClient) {}
  ngOnChanges():void { if(this.firewallState()==='inactive') this.operation='enable'; else if(this.operation==='enable') this.operation='create'; }
  ngOnInit(): void {
    if(this.firewallState()==='inactive') this.operation='enable';
    void this.refreshPending();
    this.timer = setInterval(()=>{
      this.now.set(Date.now());
      if(this.pending()?.pending && this.remaining()===0 && this.now()-this.lastRefresh>5000) void this.refreshPending();
    },1000);
  }
  ngOnDestroy():void { this.destroyed=true; if(this.timer) clearInterval(this.timer); }
  remaining():number { return Math.max(0,Math.ceil((this.pending()?.deadlineUtc??0)-this.now()/1000)); }
  invalidate():void { this.preview.set(null); this.acknowledged.set(false); }
  changeOperation():void { this.index=null; this.invalidate(); }
  changeFamily():void {
    this.rule.source=this.rule.family===6?'::/0':'0.0.0.0/0';
    this.rule.destination=this.rule.source;this.invalidate();
  }
  async refreshPending():Promise<void> {
    if(this.busy()||this.destroyed)return;
    this.lastRefresh=Date.now(); this.busy.set(true);
    try {
      const p=await firstValueFrom(this.http.get<Pending>('/api/host/firewall/changes/pending'));
      if(this.destroyed)return;
      const wasPending=this.pending()?.pending;
      this.pending.set(p); this.available.set(true); this.error.set('');
      if(wasPending&&!p.pending)this.changed.emit();
    } catch(e) { if(!this.destroyed){this.available.set(false);this.showError(e);} }
    finally {this.busy.set(false);}
  }
  async requestPreview():Promise<void> {
    if(this.busy()||this.pending()?.pending||!this.available())return;
    this.invalidate(); this.error.set('');this.busy.set(true);
    try {
      const result=await this.post<Preview>('preview',{operation:this.operation,index:['update','delete'].includes(this.operation)?this.index:null,rule:['create','update'].includes(this.operation)?this.rule:null});
      if(!this.destroyed)this.preview.set(result);
    }catch(e){this.showError(e);}finally{this.busy.set(false);}
  }
  async apply():Promise<void> {
    const p=this.preview();
    if(!p||!this.acknowledged()||this.busy())return;
    this.verified.set(false);
    await this.perform('apply',p.changeId);
  }
  async confirm():Promise<void> {
    const p=this.pending();
    if(p?.actor!==this.actor()||!p.changeId||!this.verified()||this.remaining()===0||this.busy())return;
    await this.perform('confirm',p.changeId);
  }
  async rollback():Promise<void> {
    const id=this.pending()?.changeId;
    if(!id||this.busy())return;
    await this.perform('rollback',id);
  }
  private async perform(operation:string,changeId:string):Promise<void> {
    this.busy.set(true);this.error.set('');this.invalidate();
    let failed=false;
    try {
      const p=await this.post<Pending>(operation,{changeId});
      if(!this.destroyed){this.pending.set(p);this.changed.emit();}
    }catch(e){failed=true;this.showError(e);}finally{this.busy.set(false);}
    if(failed&&!this.destroyed){
      // Query actual state instead of claiming the interrupted mutation did not run.
      const warning=this.error(); await this.refreshPending();
      if(!this.destroyed)this.error.set(warning);
    }
  }
  private post<T>(operation:string,body:unknown):Promise<T> {
    return firstValueFrom(this.http.post<T>('/api/host/firewall/changes/'+operation,body,
      {headers:{'X-WallForge-CSRF':this.token()},withCredentials:true}));
  }
  private showError(e:unknown):void {
    if(this.destroyed)return;
    this.error.set(e instanceof HttpErrorResponse && typeof e.error?.error==='string' ? e.error.error : 'Safe Apply service unavailable. Unconfirmed changes roll back independently.');
  }
}

interface DurableAudit {whenUtc:string;event:string;actor:string;changeId:string;}
@Component({selector:'wf-safe-apply-history',standalone:true,template:`
<section class="panel"><h2>Persistent firewall audit</h2>
<p class="muted">Root-owned bounded host records survive API and agent restart. Journal and local recovery logs may contain more detail.</p>
<button type="button" class="button outline" (click)="refresh()" [disabled]="busy()">Refresh firewall audit</button>
@if(error()){<p role="status">{{error()}}</p>}
@else {<div class="table-wrap"><table><thead><tr><th>UTC</th><th>Event</th><th>Actor</th><th>Changeset</th></tr></thead><tbody>
@for(item of events();track $index){<tr><td>{{item.whenUtc}}</td><td>{{item.event}}</td><td>{{item.actor}}</td><td class="audit-id">{{item.changeId}}</td></tr>}
</tbody></table></div>}
</section>`})
export class SafeApplyHistoryComponent implements OnInit,OnDestroy {
  readonly events=signal<DurableAudit[]>([]);readonly error=signal('');readonly busy=signal(false);
  private destroyed=false;
  constructor(private readonly http:HttpClient){}
  ngOnInit():void{void this.refresh();}
  ngOnDestroy():void{this.destroyed=true;}
  async refresh():Promise<void>{if(this.busy()||this.destroyed)return;this.busy.set(true);
    try{const response=await firstValueFrom(this.http.get<{events:DurableAudit[]}>('/api/host/firewall/changes/history'));if(!this.destroyed){this.events.set(response.events??[]);this.error.set('');}}
    catch{if(!this.destroyed){this.events.set([]);this.error.set('Persistent firewall audit unavailable in this environment.');}}
    finally{this.busy.set(false);}}
}

interface ServiceUnit {unit:string;boot:string;load:string;active:string;sub:string;actions:string[];}
interface ServicePackage {package:string;unit:string;installed:string;candidate:string;job:string[];}
interface ServiceLog {timestamp:string;message:string;}
@Component({selector:'wf-service-management',standalone:true,imports:[FormsModule],template:`
<section class="panel"><h2>Ubuntu services</h2>
@if(readOnly()){<p class="notice">Read-only environment. Inventory describes the local container only; service changes, package installation and journal access are unavailable.</p>}
@else {<p class="muted">Inventory distinguishes current runtime state and boot policy. Only selected non-critical lifecycle operations are allowed. SSH stop/restart/disable and WallForge/system services are protected. UFW enable or disable is in Firewall Safe Apply.</p>}
<button class="button outline" (click)="refresh()" [disabled]="busy()">Refresh services</button>
@if(error()){<p role="alert" class="alert">{{error()}}</p>}
@if(message()){<p role="status">{{message()}}</p>}
@if(loading()){<p role="status">Reading service inventory…</p>}
@else if(!loaded()){<p class="muted">No service information is available. Refresh to retry.</p>}
@else {
<h3>Selected packages</h3>
@if(readOnly()){<p class="muted">Versions come from the container’s local package database and APT cache, which may be incomplete or out of date.</p>}
@else {<p class="muted">Installation uses Ubuntu's configured APT repositories and may start network listeners automatically. Review exposure and verify the resulting status. No arbitrary packages, removals or upgrades.</p>}
<div class="table-wrap"><table><thead><tr><th>Package</th><th>Installed version</th><th>Candidate</th><th>Install job</th><th>Action</th></tr></thead><tbody>
@for(p of packages();track p.package){<tr><td>{{p.package}}</td><td>{{p.installed}}</td><td>{{p.candidate}}</td><td>{{readOnly()?'Unavailable':p.job.join(' / ')}}</td><td>@if(!readOnly()){@if(p.installed==='(none)'&&p.candidate!=='(none)'){<button class="button outline" [disabled]="busy()" (click)="choose(p.package,'install')">Install</button>}<button class="button outline" [disabled]="busy()" (click)="loadLogs(p.unit)">Logs</button>}@else {Read-only}</td></tr>} @empty {<tr><td colspan="5">No selected package records reported.</td></tr>}
</tbody></table></div>
<h3>Installed service units</h3><label>Filter services<input [ngModel]="filter()" (ngModelChange)="filter.set($event)" maxlength="180"></label>
<div class="table-wrap"><table><thead><tr><th>Unit</th><th>Load state</th><th>Runtime</th><th>Boot policy</th><th>Actions</th></tr></thead><tbody>
@for(u of filteredUnits();track u.unit){<tr><td>{{u.unit}}</td><td>{{u.load}}</td><td>{{u.active}} / {{u.sub}}</td><td>{{u.boot}}</td><td>@if(!readOnly()){@for(a of u.actions;track a){<button class="button outline" [disabled]="busy()" (click)="choose(u.unit,a)">{{a}}</button>}}@else {Read-only}</td></tr>} @empty {<tr><td colspan="5">{{units().length===0?'No service units reported by the local manager.':'No services match the filter.'}}</td></tr>}
</tbody></table></div>}
@if(selection();as s){<div class="notice"><h3>Confirm {{s.action}}: {{s.unit}}</h3><p>Changes may affect network exposure or running applications. Installation is asynchronous; use Refresh services to verify completion. They are audited but are not generally reversible.</p><label><input type="checkbox" [ngModel]="acknowledged()" (ngModelChange)="acknowledged.set($event)"> I understand and approve this operation.</label><button class="button primary" (click)="apply()" [disabled]="!acknowledged()||busy()">Apply service operation</button><button class="button outline" (click)="selection.set(null)">Cancel</button></div>}
@if(logUnit()){<h3>Recent journal: {{logUnit()}}</h3><p class="muted">Last 50 bounded log entries, selected units only; sensitive content may remain. Do not copy externally.</p>@for(l of logs();track $index){<pre>{{l.message}}</pre>}}
</section>`})
export class ServiceManagementComponent implements OnInit,OnDestroy {
  readonly token=input.required<string>();readonly deploymentMode=input("native");readonly loaded=signal(false);readonly loading=signal(false);readonly responseReadOnly=signal(false);readonly units=signal<ServiceUnit[]>([]);readonly packages=signal<ServicePackage[]>([]);readonly logs=signal<ServiceLog[]>([]);readonly logUnit=signal('');readonly filter=signal('');readonly error=signal('');readonly message=signal('');readonly busy=signal(false);readonly acknowledged=signal(false);readonly selection=signal<{unit:string;action:string}|null>(null);
  private destroyed=false;
  constructor(private readonly http:HttpClient){}
  ngOnInit():void{void this.refresh();}
  ngOnDestroy():void{this.destroyed=true;}
  readOnly():boolean{return this.deploymentMode()!=="native"||this.responseReadOnly();}
  filteredUnits():ServiceUnit[]{return this.units().filter(u=>u.unit.includes(this.filter()));}
  private showError(e:unknown):void{if(!this.destroyed)this.error.set(e instanceof HttpErrorResponse&&typeof e.error?.error==='string'?e.error.error:'Service information or operation unavailable. Refresh before retrying.');}
  async refresh():Promise<void>{
    if(this.busy()||this.destroyed)return;
    this.busy.set(true);this.loading.set(true);this.loaded.set(false);this.error.set('');this.message.set('');
    this.units.set([]);this.packages.set([]);this.logs.set([]);this.logUnit.set('');this.selection.set(null);
    try{const data=await firstValueFrom(this.http.get<{units:ServiceUnit[];catalog:ServicePackage[];readOnly?:boolean}>('/api/host/services/inventory'));
      if(!this.destroyed){this.units.set(data.units);this.packages.set(data.catalog);this.responseReadOnly.set(data.readOnly===true);this.loaded.set(true);}
    }catch(e){this.showError(e);}finally{this.busy.set(false);this.loading.set(false);}
  }
  choose(unit:string,action:string):void{if(this.readOnly()||!this.loaded())return;this.selection.set({unit,action});this.acknowledged.set(false);}
  async apply():Promise<void>{const s=this.selection();if(!s||!this.acknowledged()||this.busy()||this.readOnly()||!this.loaded())return;this.busy.set(true);this.error.set('');this.message.set('');try{await firstValueFrom(this.http.post('/api/host/services/action',{...s,acknowledged:true},{headers:{'X-WallForge-CSRF':this.token()},withCredentials:true}));if(!this.destroyed){this.selection.set(null);this.message.set('Operation accepted. Verify resulting service or package state.');}}catch(e){this.showError(e);}finally{this.busy.set(false);}}
  async loadLogs(unit:string):Promise<void>{if(this.busy()||this.destroyed||this.readOnly()||!this.loaded())return;this.busy.set(true);this.error.set('');this.logs.set([]);this.logUnit.set('');try{const result=await firstValueFrom(this.http.get<{entries:ServiceLog[]}>('/api/host/services/logs',{params:{unit}}));if(!this.destroyed){this.logs.set(result.entries);this.logUnit.set(unit);}}catch(e){this.showError(e);}finally{this.busy.set(false);}}
}
