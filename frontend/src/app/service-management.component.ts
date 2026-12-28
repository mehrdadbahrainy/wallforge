import { Component, OnInit, OnDestroy, ViewEncapsulation, input, signal, computed, inject } from '@angular/core';
import { HttpClient, HttpErrorResponse } from '@angular/common/http';
import { FormsModule } from '@angular/forms';
import { firstValueFrom, Subject, takeUntil } from 'rxjs';
import { ServiceReads } from './service-reads';
import { AptCatalogueComponent } from './apt-catalogue.component';
import { PackageTransactionsComponent } from './package-transactions.component';

import { ServiceUnit, UnitSortKey, UnitSort, defaultUnitSort, stateOptions, unitView, displayState, runtimeGroup } from './service-unit-view';
interface ServicePackage {package:string;unit:string;installed:string;candidate:string;job:string[];metadataState?:'ready'|'retryable'|'unavailable';}
interface ServiceLog {timestamp:string;message:string;}
@Component({selector:'wf-service-management',standalone:true,providers:[ServiceReads],imports:[FormsModule,AptCatalogueComponent,PackageTransactionsComponent],styleUrl:'../inventory-patterns.css',encapsulation:ViewEncapsulation.None,template:`
<section class="panel">
  <div class="section-toolbar">
    <h2 id="service-inventory-heading" tabindex="-1">Ubuntu services</h2>
    <div class="action-group"><a href="#package-updates" class="button ghost compact jump-link">Package updates</a><a href="#apt-package-catalogue" class="button ghost compact jump-link">APT package catalogue</a>
    <button type="button" class="button outline" (click)="refresh()" [disabled]="busy()">Refresh services</button></div>
  </div>
  @if(readOnly()){<p class="notice">Read-only environment. Inventory describes the local container only; service changes, package installation and journal access are unavailable.</p>}
  @else {<p class="muted">Inventory distinguishes current runtime state and boot policy. Only selected non-critical lifecycle operations are allowed. SSH stop/restart/disable and WallForge/system services are protected. UFW enable or disable is in Firewall Safe Apply.</p>}
  @if(transactions.isRunning()){<p class="notice warning" role="status">Package operation running. Service changes are temporarily unavailable; inventory and logs remain readable.</p>}
  @if(error()){<p role="alert" class="alert">{{error()}}</p>}
  @if(message()){<p role="status" class="state-message success">{{message()}}</p>}
  @if(loading()){<p role="status" class="state-message">Reading service inventory…</p>}
  @else if(!loaded()){<p class="state-message">No service information is available. Refresh to retry.</p>}
  @else {
    <details class="package-details" [open]="!readOnly()">
      <summary><span>Selected packages</span><span class="text-small">{{packages().length}} records · View package details</span></summary>
      @if(readOnly()){<p class="section-caption">Versions come from the container’s local package database and APT cache, which may be incomplete or out of date.</p>}
      @else {<p class="section-caption">Selected service package information. Other package installation and updates use reviewed APT plans below. Package scripts may start network listeners; review exposure and verify resulting state.</p>}
      <div class="table-wrap sticky-table" tabindex="0" role="region" aria-label="Selected packages table">
      <table><thead><tr><th scope="col">Package</th><th scope="col">Installed version</th><th scope="col">Candidate</th>@if(!readOnly()){<th scope="col">Install job</th><th scope="col">Action</th>}</tr></thead><tbody>
      @for(p of packages();track p.package){
        <tr><td class="mono">{{p.package}}</td><td>{{p.installed}}</td><td>{{p.candidate}}
          @if(p.metadataState==='retryable'){<p class="muted text-small" role="status">Package metadata is temporarily unavailable. Refresh after the package operation.</p>}
          @else if(p.metadataState==='unavailable'){<p class="muted text-small" role="status">Package metadata unavailable. Inspect local APT.</p>}</td>
        @if(!readOnly()){<td>{{p.job.join(' / ')}}</td><td><div class="action-group">
          @if(canInstall(p)){@if(legacyInstall(p)){<button type="button" class="button outline compact" [disabled]="busy()||transactions.transactionBlocked()" (click)="choose(p.package,'install')">{{p.package==='ufw'?'Install UFW':'Install OpenSSH Server'}}</button><span class="text-small muted">Fixed initial install only</span>}@else {<button type="button" class="button outline compact" [disabled]="busy()||transactions.transactionBlocked()" (click)="transactions.previewInstall(p.package)">Preview install</button>}}
          <button type="button" class="button outline compact" [disabled]="busy()" (click)="loadLogs(p.unit)">Logs</button>
        </div></td>}</tr>
      } @empty {<tr><td class="empty-state" [attr.colspan]="readOnly()?3:5">No selected package records reported.</td></tr>}
      </tbody></table>
      </div>
    </details>

    <div class="service-inventory">
    <div class="filter-toolbar unit-filter-toolbar">
      <div class="unit-filter-heading">
        <h3>Installed service units</h3>
        <span class="filter-summary" role="status">{{filteredUnits().length}} of {{units().length}} units</span>
        <div class="unit-filter-actions"><a href="#package-updates" class="button ghost compact jump-link">Package updates</a><a href="#apt-package-catalogue" class="button ghost compact jump-link">Go to catalogue</a><button type="button" class="button ghost compact" (click)="resetFilters()" [disabled]="!modifiedFilters()">Reset filters &amp; sort</button></div>
      </div>
      <div class="unit-filter-fields">
        <div class="filter-field">
          <label for="serviceFilter">Filter services</label>
          <div class="filter-control">
            <svg viewBox="0 0 24 24" aria-hidden="true"><use href="/ui/icons.svg#search"/></svg>
            <input id="serviceFilter" type="search" placeholder="Search unit name" [ngModel]="filter()" (ngModelChange)="filter.set($event)" maxlength="180">
            @if(filter()){<button type="button" class="button ghost compact" (click)="filter.set('')">Clear</button>}
          </div>
        </div>
        <div class="filter-field">
          <label for="serviceRuntime">Runtime</label>
          <select id="serviceRuntime" [ngModel]="runtimeFilter()" (ngModelChange)="runtimeFilter.set($event)">
            <option value="">All runtime states</option><option value="active">Active</option><option value="inactive">Inactive</option><option value="failed">Failed</option><option value="transitioning">Transitioning</option><option value="unknown">Unknown / other</option>
          </select>
        </div>
        <div class="filter-field">
          <label for="serviceLoad">Load state</label><select id="serviceLoad" [ngModel]="loadFilter()" (ngModelChange)="loadFilter.set($event)"><option value="">All load states</option>@for(v of loadStates();track v){<option [value]="v">{{v}}</option>}</select>
        </div>
        <div class="filter-field">
          <label for="serviceBoot">Boot policy</label><select id="serviceBoot" [ngModel]="bootFilter()" (ngModelChange)="bootFilter.set($event)"><option value="">All boot policies</option>@for(v of bootStates();track v){<option [value]="v">{{v}}</option>}</select>
        </div>
      </div>
    </div>
    <div class="table-wrap sticky-table" tabindex="0" role="region" aria-label="Installed service units table">
      <table><thead><tr>@for(col of sortingColumns;track col.key){
        <th scope="col" [attr.aria-sort]="sort().key===col.key?sort().direction:null"><button type="button" class="sort-heading" (click)="sortBy(col.key)" [attr.aria-label]="'Sort by '+col.label"><span>{{col.label}}</span><span aria-hidden="true">{{sort().key===col.key?(sort().direction==='ascending'?'▲':'▼'):'↕'}}</span></button></th>
      }@if(!readOnly()){<th scope="col">Actions</th>}</tr></thead><tbody>
      @for(u of filteredUnits();track u.unit){
        <tr><td class="mono">{{u.unit}}</td><td>{{displayState(u.load)}}</td><td><span class="state-pill" [attr.data-state]="runtimeGroup(u.active)">{{displayState(u.active)}} / {{displayState(u.sub)}}</span></td><td>{{displayState(u.boot)}}</td>
        @if(!readOnly()){<td><div class="action-group">
          @for(a of u.actions;track a){<button type="button" class="button outline compact" [attr.data-action]="a" [disabled]="busy()||transactions.isRunning()||transactions.readInProgress()" (click)="choose(u.unit,a)">{{a}}</button>}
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
      @if(s.action==='install'){<p>This fixed, named initial installation is for an absent selected package only, not an upgrade or removal. It may add dependencies and start network listeners or services. If safe signed-source dependencies cannot be resolved without upgrades, use authorized local maintenance. Installation is asynchronous; refresh services to verify installed state. There is no guaranteed rollback.</p>}@else {<p>Changes may affect network exposure or running applications. They are audited but are not generally reversible.</p>}
      <label class="checkline"><input type="checkbox" [ngModel]="acknowledged()" (ngModelChange)="acknowledged.set($event)"> I understand and approve this operation.</label>
      <div class="action-row"><button type="button" class="button primary" (click)="apply()" [disabled]="!acknowledged()||busy()||transactions.isRunning()||transactions.readInProgress()||(s.action==='install'&&transactions.transactionBlocked())">{{s.action==='install'?'Confirm initial installation':'Apply service operation'}}</button><button type="button" class="button outline" (click)="selection.set(null)">Cancel</button></div>
    </div>
  }
  @if(logUnit()){
    <h3>Recent journal: {{logUnit()}}</h3>
    <p class="muted">Last 50 bounded log entries, selected units only; sensitive content may remain. Do not copy externally.</p>
    <div class="journal">@for(l of logs();track $index){<article class="journal-entry"><time>{{l.timestamp}}</time><pre>{{l.message}}</pre></article>} @empty {<p class="state-message">No journal entries reported for this unit.</p>}</div>
  }
</section>
<wf-package-transactions #transactions [token]="token()" [deploymentMode]="deploymentMode()" [writeAllowed]="!readOnly()" [externalBusy]="legacyInstallPending()||legacyInstallRunning()" (operationFinished)="refresh()" />
<wf-apt-catalogue [deploymentMode]="deploymentMode()" [transactionBlocked]="transactions.transactionBlocked()" (previewInstall)="transactions.previewInstall($event)" />`})
export class ServiceManagementComponent implements OnInit,OnDestroy {
  readonly token=input.required<string>();readonly deploymentMode=input("native");readonly loaded=signal(false);readonly loading=signal(false);readonly responseReadOnly=signal(false);readonly units=signal<ServiceUnit[]>([]);readonly packages=signal<ServicePackage[]>([]);readonly logs=signal<ServiceLog[]>([]);readonly logUnit=signal('');readonly filter=signal('');readonly error=signal('');readonly message=signal('');readonly busy=signal(false);readonly legacyInstallPending=signal(false);readonly acknowledged=signal(false);readonly selection=signal<{unit:string;action:string}|null>(null);
  private destroyed=false;private readonly destroyed$=new Subject<void>();private readonly reads=inject(ServiceReads);
  constructor(private readonly http:HttpClient){}
  ngOnInit():void{void this.refresh();}
  ngOnDestroy():void{this.destroyed=true;this.destroyed$.next();this.destroyed$.complete();}
  readOnly():boolean{return (!["native","docker-writable-lab"].includes(this.deploymentMode()))||this.responseReadOnly();}
  readonly runtimeFilter=signal('');readonly loadFilter=signal('');readonly bootFilter=signal('');
  readonly sort=signal<UnitSort>(defaultUnitSort);
  readonly sortingColumns:ReadonlyArray<{key:UnitSortKey;label:string}>=[{key:'unit',label:'Unit'},{key:'load',label:'Load state'},{key:'active',label:'Runtime'},{key:'boot',label:'Boot policy'}];
  readonly displayState=displayState;readonly runtimeGroup=runtimeGroup;
  readonly loadStates=computed(()=>stateOptions(this.units(),'load',this.loadFilter()));
  readonly bootStates=computed(()=>stateOptions(this.units(),'boot',this.bootFilter()));
  readonly filteredUnits=computed(()=>unitView(this.units(),this.filter(),this.runtimeFilter(),this.loadFilter(),this.bootFilter(),this.sort()));
  readonly modifiedFilters=computed(()=>!!(this.filter()||this.runtimeFilter()||this.loadFilter()||this.bootFilter()||this.sort().key!=='unit'||this.sort().direction!=='ascending'));
  sortBy(key:UnitSortKey):void{const current=this.sort();this.sort.set({key,direction:current.key===key&&current.direction==='ascending'?'descending':'ascending'});}
  resetFilters():void{this.filter.set('');this.runtimeFilter.set('');this.loadFilter.set('');this.bootFilter.set('');this.sort.set(defaultUnitSort);}
  private showError(e:unknown):void{if(!this.destroyed)this.error.set(e instanceof HttpErrorResponse&&typeof e.error?.error==='string'?e.error.error:'Service information or operation unavailable. Refresh before retrying.');}
  async refresh():Promise<void>{
    if(this.busy()||this.destroyed)return;
    this.busy.set(true);this.loading.set(true);this.loaded.set(false);this.error.set('');this.message.set('');
    this.units.set([]);this.packages.set([]);this.logs.set([]);this.logUnit.set('');this.selection.set(null);
    try{const data=await firstValueFrom(this.reads.read(()=>this.http.get<{units:ServiceUnit[];catalog:ServicePackage[];readOnly?:boolean}>('/api/host/services/inventory')).pipe(takeUntil(this.destroyed$)));
      if(!this.destroyed){this.units.set(data.units);this.packages.set(data.catalog);this.responseReadOnly.set(data.readOnly===true);this.legacyInstallPending.set(false);this.loaded.set(true);}
    }catch(e){this.showError(e);}finally{this.busy.set(false);this.loading.set(false);}
  }
  legacyInstall(p:ServicePackage):boolean{return ['ufw','openssh-server'].includes(p.package);}
  legacyInstallRunning():boolean{return this.packages().some(x=>x.job.some(state=>['active','activating','deactivating','reloading'].includes(state)));}
  canInstall(p:ServicePackage):boolean{return (p.metadataState==='ready'||(!this.legacyInstall(p)&&p.metadataState===undefined))&&p.installed==='(none)'&&p.candidate!=='(none)'&&p.candidate!=='unknown'&&p.candidate!==''&&!this.legacyInstallPending()&&!this.legacyInstallRunning();}
  choose(unit:string,action:string):void{if(this.readOnly()||!this.loaded()||(action==='install'&&!this.packages().some(p=>p.package===unit&&this.legacyInstall(p)&&p.metadataState==='ready'&&this.canInstall(p))))return;this.selection.set({unit,action});this.acknowledged.set(false);}
  async apply():Promise<void>{const s=this.selection();if(!s||!this.acknowledged()||this.reads.reading()||this.busy()||this.readOnly()||!this.loaded()||(s.action==='install'&&!this.packages().some(p=>p.package===s.unit&&this.legacyInstall(p)&&p.metadataState==='ready'&&this.canInstall(p))))return;this.busy.set(true);if(s.action==='install')this.legacyInstallPending.set(true);this.error.set('');this.message.set('');try{await firstValueFrom(this.http.post('/api/host/services/action',{...s,acknowledged:true},{headers:{'X-WallForge-CSRF':this.token()},withCredentials:true}));if(!this.destroyed){this.selection.set(null);this.message.set('Operation accepted. Verify resulting service or package state.');}}catch(e){this.showError(e);}finally{this.busy.set(false);}}
  async loadLogs(unit:string):Promise<void>{if(this.busy()||this.destroyed||this.readOnly()||!this.loaded())return;this.busy.set(true);this.error.set('');this.logs.set([]);this.logUnit.set('');try{const result=await firstValueFrom(this.reads.read(()=>this.http.get<{entries:ServiceLog[]}>('/api/host/services/logs',{params:{unit}})).pipe(takeUntil(this.destroyed$)));if(!this.destroyed){this.logs.set(result.entries);this.logUnit.set(unit);}}catch(e){this.showError(e);}finally{this.busy.set(false);}}
}
