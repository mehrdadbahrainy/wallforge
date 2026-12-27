import { Component, OnInit, OnDestroy, ViewEncapsulation, input, signal, computed } from '@angular/core';
import { HttpClient, HttpErrorResponse } from '@angular/common/http';
import { FormsModule } from '@angular/forms';
import { firstValueFrom } from 'rxjs';

interface ServiceUnit {unit:string;boot:string;load:string;active:string;sub:string;actions:string[];}
interface ServicePackage {package:string;unit:string;installed:string;candidate:string;job:string[];metadataState?:'ready'|'retryable'|'unavailable';}
interface ServiceLog {timestamp:string;message:string;}
@Component({selector:'wf-service-management',standalone:true,imports:[FormsModule],styleUrl:'../inventory-patterns.css',encapsulation:ViewEncapsulation.None,template:`
<section class="panel">
  <div class="section-toolbar">
    <h2>Ubuntu services</h2>
    <button type="button" class="button outline" (click)="refresh()" [disabled]="busy()">Refresh services</button>
  </div>
  @if(readOnly()){<p class="notice">Read-only environment. Inventory describes the local container only; service changes, package installation and journal access are unavailable.</p>}
  @else {<p class="muted">Inventory distinguishes current runtime state and boot policy. Only selected non-critical lifecycle operations are allowed. SSH stop/restart/disable and WallForge/system services are protected. UFW enable or disable is in Firewall Safe Apply.</p>}
  @if(error()){<p role="alert" class="alert">{{error()}}</p>}
  @if(message()){<p role="status" class="state-message success">{{message()}}</p>}
  @if(loading()){<p role="status" class="state-message">Reading service inventory…</p>}
  @else if(!loaded()){<p class="state-message">No service information is available. Refresh to retry.</p>}
  @else {
    <details class="package-details" [open]="!readOnly()">
      <summary><span>Selected packages</span><span class="text-small">{{packages().length}} records · View package details</span></summary>
      @if(readOnly()){<p class="section-caption">Versions come from the container’s local package database and APT cache, which may be incomplete or out of date.</p>}
      @else {<p class="section-caption">Installation uses Ubuntu's configured APT repositories and may start network listeners automatically. Review exposure and verify the resulting status. No arbitrary packages, removals or upgrades.</p>}
      <div class="table-wrap sticky-table" tabindex="0" role="region" aria-label="Selected packages table">
      <table><thead><tr><th scope="col">Package</th><th scope="col">Installed version</th><th scope="col">Candidate</th>@if(!readOnly()){<th scope="col">Install job</th><th scope="col">Action</th>}</tr></thead><tbody>
      @for(p of packages();track p.package){
        <tr><td class="mono">{{p.package}}</td><td>{{p.installed}}</td><td>{{p.candidate}}
          @if(p.metadataState==='retryable'){<p class="muted text-small" role="status">Package metadata is temporarily unavailable. Refresh after the package operation.</p>}
          @else if(p.metadataState==='unavailable'){<p class="muted text-small" role="status">Package metadata unavailable. Inspect local APT.</p>}</td>
        @if(!readOnly()){<td>{{p.job.join(' / ')}}</td><td><div class="action-group">
          @if(canInstall(p)){<button type="button" class="button outline compact" [disabled]="busy()" (click)="choose(p.package,'install')">Install</button>}
          <button type="button" class="button outline compact" [disabled]="busy()" (click)="loadLogs(p.unit)">Logs</button>
        </div></td>}</tr>
      } @empty {<tr><td class="empty-state" [attr.colspan]="readOnly()?3:5">No selected package records reported.</td></tr>}
      </tbody></table>
      </div>
    </details>

    <div class="service-inventory">
    <div class="filter-toolbar">
      <div>
        <h3>Installed service units</h3>
        <span class="filter-summary" role="status">{{filteredUnits().length}} of {{units().length}} units</span>
      </div>
      <div class="filter-field">
        <label for="serviceFilter">Filter services</label>
        <div class="filter-control">
          <svg viewBox="0 0 24 24" aria-hidden="true"><use href="/ui/icons.svg#search"/></svg>
          <input id="serviceFilter" type="search" placeholder="Search unit name" [ngModel]="filter()" (ngModelChange)="filter.set($event)" maxlength="180">
          @if(filter()){<button type="button" class="button ghost compact" (click)="filter.set('')">Clear</button>}
        </div>
      </div>
    </div>
    <div class="table-wrap sticky-table" tabindex="0" role="region" aria-label="Installed service units table">
      <table><thead><tr><th scope="col">Unit</th><th scope="col">Load state</th><th scope="col">Runtime</th><th scope="col">Boot policy</th>@if(!readOnly()){<th scope="col">Actions</th>}</tr></thead><tbody>
      @for(u of filteredUnits();track u.unit){
        <tr><td class="mono">{{u.unit}}</td><td>{{u.load}}</td><td><span class="state-pill" [attr.data-state]="u.active">{{u.active}} / {{u.sub}}</span></td><td>{{u.boot}}</td>
        @if(!readOnly()){<td><div class="action-group">
          @for(a of u.actions;track a){<button type="button" class="button outline compact" [attr.data-action]="a" [disabled]="busy()" (click)="choose(u.unit,a)">{{a}}</button>}
          @empty {<span class="muted text-small">No allowed actions</span>}
        </div></td>}</tr>
      } @empty {<tr><td class="empty-state" [attr.colspan]="readOnly()?4:5">{{units().length===0?'No service units reported by the local manager.':'No services match the filter.'}}</td></tr>}
      </tbody></table>
    </div>
    </div>
  }
  @if(selection();as s){
    <div class="notice warning">
      <h3>Confirm {{s.action}}: {{s.unit}}</h3>
      <p>Changes may affect network exposure or running applications. Installation is asynchronous; use Refresh services to verify completion. They are audited but are not generally reversible.</p>
      <label class="checkline"><input type="checkbox" [ngModel]="acknowledged()" (ngModelChange)="acknowledged.set($event)"> I understand and approve this operation.</label>
      <div class="action-row"><button type="button" class="button primary" (click)="apply()" [disabled]="!acknowledged()||busy()">Apply service operation</button><button type="button" class="button outline" (click)="selection.set(null)">Cancel</button></div>
    </div>
  }
  @if(logUnit()){
    <h3>Recent journal: {{logUnit()}}</h3>
    <p class="muted">Last 50 bounded log entries, selected units only; sensitive content may remain. Do not copy externally.</p>
    <div class="journal">@for(l of logs();track $index){<article class="journal-entry"><time>{{l.timestamp}}</time><pre>{{l.message}}</pre></article>} @empty {<p class="state-message">No journal entries reported for this unit.</p>}</div>
  }
</section>`})
export class ServiceManagementComponent implements OnInit,OnDestroy {
  readonly token=input.required<string>();readonly deploymentMode=input("native");readonly loaded=signal(false);readonly loading=signal(false);readonly responseReadOnly=signal(false);readonly units=signal<ServiceUnit[]>([]);readonly packages=signal<ServicePackage[]>([]);readonly logs=signal<ServiceLog[]>([]);readonly logUnit=signal('');readonly filter=signal('');readonly error=signal('');readonly message=signal('');readonly busy=signal(false);readonly acknowledged=signal(false);readonly selection=signal<{unit:string;action:string}|null>(null);
  private destroyed=false;
  constructor(private readonly http:HttpClient){}
  ngOnInit():void{void this.refresh();}
  ngOnDestroy():void{this.destroyed=true;}
  readOnly():boolean{return this.deploymentMode()!=="native"||this.responseReadOnly();}
  readonly filteredUnits=computed(()=>this.units().filter(u=>u.unit.includes(this.filter())));
  private showError(e:unknown):void{if(!this.destroyed)this.error.set(e instanceof HttpErrorResponse&&typeof e.error?.error==='string'?e.error.error:'Service information or operation unavailable. Refresh before retrying.');}
  async refresh():Promise<void>{
    if(this.busy()||this.destroyed)return;
    this.busy.set(true);this.loading.set(true);this.loaded.set(false);this.error.set('');this.message.set('');
    this.units.set([]);this.packages.set([]);this.logs.set([]);this.logUnit.set('');this.selection.set(null);
    try{const data=await firstValueFrom(this.http.get<{units:ServiceUnit[];catalog:ServicePackage[];readOnly?:boolean}>('/api/host/services/inventory'));
      if(!this.destroyed){this.units.set(data.units);this.packages.set(data.catalog);this.responseReadOnly.set(data.readOnly===true);this.loaded.set(true);}
    }catch(e){this.showError(e);}finally{this.busy.set(false);this.loading.set(false);}
  }
  canInstall(p:ServicePackage):boolean{return (p.metadataState===undefined||p.metadataState==='ready')&&p.installed==='(none)'&&p.candidate!=='(none)'&&p.candidate!=='unknown'&&p.candidate!==''&&!this.packages().some(x=>x.job.some(state=>['active','activating','deactivating','reloading'].includes(state)));}
  choose(unit:string,action:string):void{if(this.readOnly()||!this.loaded()||(action==='install'&&!this.packages().some(p=>p.package===unit&&this.canInstall(p))))return;this.selection.set({unit,action});this.acknowledged.set(false);}
  async apply():Promise<void>{const s=this.selection();if(!s||!this.acknowledged()||this.busy()||this.readOnly()||!this.loaded())return;this.busy.set(true);this.error.set('');this.message.set('');try{await firstValueFrom(this.http.post('/api/host/services/action',{...s,acknowledged:true},{headers:{'X-WallForge-CSRF':this.token()},withCredentials:true}));if(!this.destroyed){this.selection.set(null);this.message.set('Operation accepted. Verify resulting service or package state.');}}catch(e){this.showError(e);}finally{this.busy.set(false);}}
  async loadLogs(unit:string):Promise<void>{if(this.busy()||this.destroyed||this.readOnly()||!this.loaded())return;this.busy.set(true);this.error.set('');this.logs.set([]);this.logUnit.set('');try{const result=await firstValueFrom(this.http.get<{entries:ServiceLog[]}>('/api/host/services/logs',{params:{unit}}));if(!this.destroyed){this.logs.set(result.entries);this.logUnit.set(unit);}}catch(e){this.showError(e);}finally{this.busy.set(false);}}
}
