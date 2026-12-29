import { Component, OnInit, OnDestroy, ViewEncapsulation, input, signal, computed, inject, ViewChild, ElementRef } from '@angular/core';
import { HttpClient, HttpErrorResponse } from '@angular/common/http';
import { FormsModule } from '@angular/forms';
import { firstValueFrom, Subject, takeUntil } from 'rxjs';
import { ServiceReads } from './service-reads';
import { JournalEntry, filterJournal, isJournalUnit, journalTimeZone, parseJournal } from './service-journal-view';
import { AptCatalogueComponent } from './apt-catalogue.component';
import { PackageTransactionsComponent } from './package-transactions.component';

import { ServiceUnit, UnitSortKey, UnitSort, defaultUnitSort, stateOptions, unitView, displayState, runtimeGroup } from './service-unit-view';
interface ServicePackage {package:string;unit:string;installed:string;candidate:string;job:string[];metadataState?:'ready'|'retryable'|'unavailable';}
@Component({selector:'wf-service-management',standalone:true,providers:[ServiceReads],imports:[FormsModule,AptCatalogueComponent,PackageTransactionsComponent],styleUrls:['../inventory-patterns.css','./inventory-presentation.css'],encapsulation:ViewEncapsulation.None,template:`
<section class="panel">
  <div class="section-toolbar">
    <h2 id="service-inventory-heading" tabindex="-1">Ubuntu services</h2>
    <div class="action-group"><a href="#package-updates" class="button ghost compact jump-link">Package updates</a><a href="#apt-package-catalogue" class="button ghost compact jump-link">APT package catalogue</a>
    <button type="button" class="button outline" (click)="refresh()" [disabled]="busy()">Refresh services</button></div>
  </div>
  @if(readOnly()){<p class="notice">Read-only environment. Inventory describes the local container only; service changes, package installation and journal access are unavailable.</p>}
  @else {<p class="muted">Inventory distinguishes current runtime state and boot policy. Only selected non-critical lifecycle operations are allowed. SSH stop/restart/disable and WallForge/system services are protected. UFW enable or disable is in Firewall Safe Apply.</p>}
  @if(transactions.isRunning()){<p class="notice warning" role="status">Package operation running. Service changes are temporarily unavailable; inventory and logs remain readable.</p>}
  @if(error()&&!actionError()){<p role="alert" class="alert">{{error()}}</p>}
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
          @if(canInstall(p)){@if(legacyInstall(p)){<button type="button" class="button outline compact" [disabled]="busy()||!!error()||transactions.transactionBlocked()" (click)="choose(p.package,'install')">{{p.package==='ufw'?'Install UFW':'Install OpenSSH Server'}}</button><span class="text-small muted">Fixed initial install only</span>}@else {<button type="button" class="button outline compact" [disabled]="busy()||transactions.transactionBlocked()" (click)="transactions.previewInstall(p.package)">Preview install</button>}}
          @if(isJournalUnit(p.unit)){<button type="button" class="button outline compact" [disabled]="busy()" [attr.aria-label]="'Logs: '+p.unit" (click)="openJournal(p.unit,$event)">Logs</button>}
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
          @for(a of u.actions;track a){<button type="button" class="button outline compact" [attr.data-action]="a" [disabled]="busy()||!!error()||transactions.isRunning()||transactions.readInProgress()" (click)="choose(u.unit,a)">{{a}}</button>}
          @empty {<span class="muted text-small">No allowed actions</span>}
        </div></td>}</tr>
      } @empty {<tr><td class="empty-state" [attr.colspan]="readOnly()?4:5">{{units().length===0?'No service units reported by the local manager.':'No services match the filter.'}}</td></tr>}
      </tbody></table>
    </div>
    </div>
  }
  <dialog #actionDialog class="service-action-dialog" aria-labelledby="service-action-title" (cancel)="cancelAction($event)" (close)="actionClosed()" (keydown)="actionKeydown($event)">
    <div class="service-action-header">
      <h2 id="service-action-title">Confirm {{selection()?.action}}: {{selection()?.unit}}</h2>
      <button #actionClose type="button" class="button outline" (click)="closeAction()" [disabled]="busy()" aria-label="Close service action" autofocus>Close</button>
    </div>
    @if(selection();as s){
      <div class="service-action-body" tabindex="0" role="region" aria-label="Service action details">
        @if(s.action==='install'){<p>This fixed, named initial installation is for an absent selected package only, not an upgrade or removal. It may add dependencies and start network listeners or services. If safe signed-source dependencies cannot be resolved without upgrades, use authorized local maintenance. Installation is asynchronous; refresh services to verify installed state. There is no guaranteed rollback.</p>}@else {<p>Changes may affect network exposure or running applications. They are audited but are not generally reversible.</p>}
        @if(actionError()){<p role="alert" class="alert">{{actionError()}} Refresh services before starting another operation.</p>}
        @if(busy()){<p role="status" class="state-message">Submitting this operation. Wait for the result.</p>}
      </div>
      <div class="service-action-footer">
        <label class="checkline"><input type="checkbox" [ngModel]="acknowledged()" (ngModelChange)="acknowledged.set($event)" [disabled]="busy()||!!actionError()"> I understand and approve this operation.</label>
        <div class="action-row"><button type="button" class="button primary" (click)="apply()" [disabled]="!acknowledged()||busy()||!!actionError()||transactions.isRunning()||transactions.readInProgress()||(s.action==='install'&&transactions.transactionBlocked())">{{s.action==='install'?'Confirm initial installation':'Apply service operation'}}</button><button type="button" class="button outline" (click)="closeAction()" [disabled]="busy()">Cancel</button></div>
      </div>
    }
  </dialog>
</section>
<dialog #journalDialog class="journal-dialog" aria-labelledby="service-journal-title" aria-describedby="service-journal-description" (cancel)="cancelJournal($event)" (close)="journalClosed()" (keydown)="journalKeydown($event)">
  <div class="journal-dialog-header">
    <div><h2 id="service-journal-title">Recent journal: <span class="mono">{{logUnit()}}</span></h2><p id="service-journal-description" class="muted text-small">Up to 50 recent entries from this selected service. Sensitive content may remain; review locally. Times shown in {{journalZone}}.</p></div>
    <button #journalClose type="button" class="button outline" (click)="closeJournal()" autofocus>Close</button>
  </div>
  <div class="journal-dialog-body" tabindex="0" role="region" aria-label="Journal entries">
    @if(logLoading()){<p role="status" class="state-message">Reading service journal…</p>}
    @else if(logError()){<p role="alert" class="alert">{{logError()}}</p><button type="button" class="button outline" (click)="refreshJournal()">Retry journal</button>}
    @else if(logs().length===0){<p class="state-message" role="status">No journal entries reported for this unit.</p><button type="button" class="button outline" (click)="refreshJournal()">Refresh journal</button>}
    @else {
      <div class="journal-dialog-tools">
        <div class="filter-field"><label for="journal-filter">Filter loaded messages</label><input id="journal-filter" type="search" [ngModel]="logFilter()" (ngModelChange)="logFilter.set($event)" maxlength="128" placeholder="Search these entries"></div>
        <button type="button" class="button outline" (click)="refreshJournal()">Refresh journal</button>
      </div>
      <p class="muted text-small" role="status">Showing {{filteredLogs().length}} of {{logs().length}} entries</p>
      <div class="journal">@for(l of filteredLogs();track $index){<article class="journal-entry"><time [attr.datetime]="l.dateTime">{{l.displayTime}}</time><pre>{{l.message}}</pre></article>} @empty {<p class="state-message">No loaded messages match this filter.</p>}</div>
    }
  </div>
</dialog>
<wf-package-transactions #transactions [token]="token()" [deploymentMode]="deploymentMode()" [writeAllowed]="!readOnly()" [externalBusy]="legacyInstallPending()||legacyInstallRunning()||actionUnverified()" (operationFinished)="refresh()" />
<wf-apt-catalogue [deploymentMode]="deploymentMode()" [transactionBlocked]="transactions.transactionBlocked()" (previewInstall)="transactions.previewInstall($event)" />`})
export class ServiceManagementComponent implements OnInit,OnDestroy {
  readonly token=input.required<string>();readonly deploymentMode=input("native");readonly loaded=signal(false);readonly loading=signal(false);readonly responseReadOnly=signal(false);readonly units=signal<ServiceUnit[]>([]);readonly packages=signal<ServicePackage[]>([]);readonly logs=signal<JournalEntry[]>([]);readonly logUnit=signal('');readonly logLoading=signal(false);readonly logError=signal('');readonly logFilter=signal('');readonly filteredLogs=computed(()=>filterJournal(this.logs(),this.logFilter()));readonly journalZone=journalTimeZone;readonly isJournalUnit=isJournalUnit;readonly filter=signal('');readonly error=signal('');readonly message=signal('');readonly busy=signal(false);readonly legacyInstallPending=signal(false);readonly acknowledged=signal(false);readonly selection=signal<{unit:string;action:string}|null>(null);
  readonly actionError=signal('');readonly actionUnverified=signal(false);private actionTrigger?:HTMLElement;
  @ViewChild('actionDialog') private actionDialog?:ElementRef<HTMLDialogElement>;
  @ViewChild('actionClose') private actionClose?:ElementRef<HTMLButtonElement>;
  private destroyed=false;private journalTrigger?:HTMLElement;private logGeneration=0;private readonly logCancelled$=new Subject<void>();
  @ViewChild('journalDialog') private journalDialog?:ElementRef<HTMLDialogElement>;
  @ViewChild('journalClose') private journalClose?:ElementRef<HTMLButtonElement>;
  private readonly destroyed$=new Subject<void>();private readonly reads=inject(ServiceReads);
  constructor(private readonly http:HttpClient){}
  ngOnInit():void{void this.refresh();}
  ngOnDestroy():void{this.destroyed=true;this.actionDialog?.nativeElement.close();this.closeJournal();this.logCancelled$.complete();this.destroyed$.next();this.destroyed$.complete();}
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
    this.closeAction();this.busy.set(true);this.loading.set(true);this.loaded.set(false);this.error.set('');this.message.set('');
    this.units.set([]);this.packages.set([]);this.selection.set(null);
    try{const data=await firstValueFrom(this.reads.read(()=>this.http.get<{units:ServiceUnit[];catalog:ServicePackage[];readOnly?:boolean}>('/api/host/services/inventory')).pipe(takeUntil(this.destroyed$)));
      if(!this.destroyed){this.units.set(data.units);this.packages.set(data.catalog);this.responseReadOnly.set(data.readOnly===true);if(this.readOnly())this.closeJournal();this.legacyInstallPending.set(false);this.actionUnverified.set(false);this.loaded.set(true);}
    }catch(e){this.showError(e);}finally{this.busy.set(false);this.loading.set(false);}
  }
  legacyInstall(p:ServicePackage):boolean{return ['ufw','openssh-server'].includes(p.package);}
  legacyInstallRunning():boolean{return this.packages().some(x=>x.job.some(state=>['active','activating','deactivating','reloading'].includes(state)));}
  canInstall(p:ServicePackage):boolean{return (p.metadataState==='ready'||(!this.legacyInstall(p)&&p.metadataState===undefined))&&p.installed==='(none)'&&p.candidate!=='(none)'&&p.candidate!=='unknown'&&p.candidate!==''&&!this.legacyInstallPending()&&!this.legacyInstallRunning();}
  choose(unit:string,action:string):void{
    const dialog=this.actionDialog?.nativeElement;
    if(!dialog||dialog.open||this.busy()||this.destroyed||this.readOnly()||!this.loaded()||!!this.error()||(action==='install'&&!this.packages().some(p=>p.package===unit&&this.legacyInstall(p)&&p.metadataState==='ready'&&this.canInstall(p))))return;
    if(action!=='install'&&!this.units().some(u=>u.unit===unit&&u.actions.includes(action)))return;
    this.actionTrigger=document.activeElement instanceof HTMLElement?document.activeElement:undefined;
    this.selection.set({unit,action});this.acknowledged.set(false);this.actionError.set('');
    dialog.showModal();this.actionClose?.nativeElement.focus();
  }
  actionKeydown(event:KeyboardEvent):void{this.trapFocus(event,this.actionDialog?.nativeElement);}
  cancelAction(event:Event):void{event.preventDefault();this.closeAction();}
  closeAction():void{if(this.busy())return;const dialog=this.actionDialog?.nativeElement;if(dialog?.open)dialog.close();this.actionClosed();}
  actionClosed():void{
    if(this.actionDialog?.nativeElement.open)return;
    const trigger=this.actionTrigger;this.actionTrigger=undefined;
    this.selection.set(null);this.acknowledged.set(false);this.actionError.set('');
    if(!this.destroyed&&trigger)requestAnimationFrame(()=>{if(this.destroyed||this.actionDialog?.nativeElement.open)return;if(trigger.isConnected&&!trigger.matches(':disabled'))trigger.focus({preventScroll:true});else document.getElementById('service-inventory-heading')?.focus({preventScroll:true});});
  }
  async apply():Promise<void>{
    const s=this.selection();if(!s||!this.acknowledged()||this.actionError()||this.reads.reading()||this.busy()||this.readOnly()||!this.loaded()||(s.action==='install'&&!this.packages().some(p=>p.package===s.unit&&this.legacyInstall(p)&&p.metadataState==='ready'&&this.canInstall(p))))return;
    this.busy.set(true);this.acknowledged.set(false);if(s.action==='install')this.legacyInstallPending.set(true);this.error.set('');this.message.set('');let accepted=false;
    try{await firstValueFrom(this.http.post('/api/host/services/action',{...s,acknowledged:true},{headers:{'X-WallForge-CSRF':this.token()},withCredentials:true}));if(!this.destroyed){accepted=true;this.message.set('Operation accepted. Verify resulting service or package state.');}}
    catch(e){if(!this.destroyed){this.showError(e);this.actionError.set(this.error());this.actionUnverified.set(true);}}
    finally{this.busy.set(false);if(accepted)this.closeAction();}
  }
  openJournal(unit:string,event:Event):void{
    if(this.busy()||this.destroyed||this.readOnly()||!this.loaded()||!isJournalUnit(unit))return;
    const dialog=this.journalDialog?.nativeElement;if(!dialog||dialog.open)return;
    this.journalTrigger=event.currentTarget instanceof HTMLElement?event.currentTarget:undefined;
    this.logUnit.set(unit);this.logFilter.set('');this.logs.set([]);this.logError.set('');this.logLoading.set(true);
    dialog.showModal();this.journalClose?.nativeElement.focus();void this.refreshJournal();
  }
  journalKeydown(event:KeyboardEvent):void{
    this.trapFocus(event,this.journalDialog?.nativeElement);
  }
  private trapFocus(event:KeyboardEvent,dialog:HTMLDialogElement|undefined):void{
    if(event.key!=='Tab'||!dialog?.open)return;
    const focusable=Array.from(dialog.querySelectorAll<HTMLElement>('button:not([disabled]),input:not([disabled]),summary,a[href],[tabindex="0"]')).filter(e=>e.getClientRects().length>0);
    if(!focusable.length)return;
    const active=document.activeElement,first=focusable[0],last=focusable[focusable.length-1];
    if(event.shiftKey&&active===first||!event.shiftKey&&active===last||!dialog.contains(active)){
      event.preventDefault();(event.shiftKey?last:first).focus();
    }
  }
  cancelJournal(event:Event):void{event.preventDefault();this.closeJournal();}
  closeJournal():void{const dialog=this.journalDialog?.nativeElement;if(dialog?.open)dialog.close();this.journalClosed();}
  journalClosed():void{
    if(this.journalDialog?.nativeElement.open)return;
    this.logGeneration++;this.logCancelled$.next();this.logs.set([]);this.logUnit.set('');this.logLoading.set(false);this.logError.set('');this.logFilter.set('');
    const trigger=this.journalTrigger;this.journalTrigger=undefined;
    if(!this.destroyed&&trigger){if(trigger.isConnected)trigger.focus({preventScroll:true});else document.getElementById('service-inventory-heading')?.focus();}
  }
  async refreshJournal():Promise<void>{
    const unit=this.logUnit();if(this.destroyed||this.readOnly()||!isJournalUnit(unit)||!this.journalDialog?.nativeElement.open)return;
    const generation=++this.logGeneration;this.logCancelled$.next();this.logLoading.set(true);this.logError.set('');this.logs.set([]);
    const current=()=>!this.destroyed&&this.logGeneration===generation&&this.journalDialog?.nativeElement.open===true&&!this.readOnly();
    try{
      const result=await firstValueFrom(this.reads.read(()=>this.http.get<unknown>('/api/host/services/logs',{params:{unit}})).pipe(takeUntil(this.logCancelled$),takeUntil(this.destroyed$)));
      if(!current())return;const entries=parseJournal(result);if(entries===null){this.logError.set('Invalid or incomplete journal response. Retry journal.');return;}this.logs.set(entries);
    }catch(e){if(current())this.logError.set(e instanceof HttpErrorResponse&&typeof e.error?.error==='string'?e.error.error:'Service journal unavailable. Retry journal.');}
    finally{if(current())this.logLoading.set(false);}
  }
}
