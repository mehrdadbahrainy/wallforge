import { Component, OnInit, OnDestroy, ElementRef, ViewChild, computed, input, output, signal, inject } from '@angular/core';
import { HttpClient, HttpErrorResponse, HttpParams } from '@angular/common/http';
import { FormsModule } from '@angular/forms';
import { firstValueFrom, Subject, takeUntil } from 'rxjs';
import { ServiceReads } from './service-reads';

export interface UpgradablePackage {name:string;installedVersion:string;candidateVersion:string;eligible:boolean;blockedReason:string|null;}
interface UpdatePage {items:UpgradablePackage[];observedAtUtc:string;readOnly:boolean;total:number;nextOffset:number|null;}
type Operation='install'|'upgrade';
type Selection='selected'|'all';
interface PlanRequest {operation:Operation;selection:Selection;packages:string[];}
interface PackageChange {name:string;action:Operation;installedVersion:string|null;candidateVersion:string;origin:string;requested:boolean;observedVersion?:string|null;verification?:'matched'|'unverified';}
interface PackagePlan {planId:string|null;expiresAtUtc:string|null;operation:Operation;requested:string[];changes:PackageChange[];blocked:{name:string;reason:string}[];downloadBytes:number|null;additionalDiskBytes:number|null;restartRisk:string;warning:string;canConfirm:boolean;}
interface PackageJob {jobId:string|null;state:'none'|'queued'|'running'|'succeeded'|'failed'|'interrupted';changes:PackageChange[];startedAtUtc:string|null;finishedAtUtc:string|null;error:string|null;}
const MAX_SELECTED=100;
const PATH='/api/host/packages';
const activeJob=(job:PackageJob|null)=>job?.state==='queued'||job?.state==='running';
function validChanges(changes:PackageChange[]):boolean{
  return Array.isArray(changes)&&changes.length<=200&&changes.every(c=>!!c&&typeof c.name==='string'&&(c.action==='install'||c.action==='upgrade')&&(c.installedVersion===null||typeof c.installedVersion==='string')&&typeof c.candidateVersion==='string'&&c.candidateVersion.length>0&&typeof c.origin==='string'&&typeof c.requested==='boolean'&&(c.observedVersion===undefined||c.observedVersion===null||typeof c.observedVersion==='string')&&(c.verification===undefined||c.verification==='matched'||c.verification==='unverified'));
}
export function validPackagePlan(value:PackagePlan,request:PlanRequest):boolean{
  if(!value||value.operation!==request.operation||typeof value.canConfirm!=='boolean'||!Array.isArray(value.requested)||value.requested.length>200||!value.requested.every(x=>typeof x==='string')||!validChanges(value.changes)||!Array.isArray(value.blocked)||value.blocked.length>200||!value.blocked.every(b=>!!b&&typeof b.name==='string'&&typeof b.reason==='string')||typeof value.restartRisk!=='string'||!value.restartRisk.trim()||typeof value.warning!=='string'||!(value.downloadBytes===null||Number.isFinite(value.downloadBytes)&&value.downloadBytes>=0)||!(value.additionalDiskBytes===null||Number.isFinite(value.additionalDiskBytes)))return false;
  if(!value.canConfirm)return value.planId===null;
  return typeof value.planId==='string'&&value.planId.length>0&&typeof value.expiresAtUtc==='string'&&Number.isFinite(Date.parse(value.expiresAtUtc))&&value.changes.length>0&&value.requested.length>0&&value.changes.every(c=>c.origin.trim().length>0)&&value.requested.every(n=>value.changes.some(c=>c.name===n&&c.requested))&&value.changes.filter(c=>c.requested).every(c=>value.requested.includes(c.name))&&(request.selection==='all'||(value.blocked.length===0&&value.requested.length===request.packages.length&&request.packages.every(n=>value.requested.includes(n))));
}
export function validPackageJob(value:PackageJob):boolean{
  return !!value&&['none','queued','running','succeeded','failed','interrupted'].includes(value.state)&&validChanges(value.changes)&&(value.state==='none'?value.jobId===null&&value.changes.length===0:typeof value.jobId==='string'&&value.jobId.length>0);
}
export function validUpdatePage(value:UpdatePage):boolean{
  return !!value&&typeof value.readOnly==='boolean'&&typeof value.observedAtUtc==='string'&&Number.isInteger(value.total)&&value.total>=0&&Array.isArray(value.items)&&value.items.length<=100&&value.items.length<=value.total&&value.items.every(x=>!!x&&typeof x.name==='string'&&typeof x.installedVersion==='string'&&typeof x.candidateVersion==='string'&&typeof x.eligible==='boolean'&&(x.blockedReason===null||typeof x.blockedReason==='string'))&&(value.nextOffset===null||Number.isInteger(value.nextOffset)&&value.nextOffset>=0&&value.nextOffset<=10000);
}
export function packageBytes(value:number|null):string{
  if(value===null||!Number.isFinite(value))return 'Unknown';
  return Math.abs(value)<1024?value+' B':(value/1048576).toFixed(2)+' MiB ('+value+' B)';
}

@Component({selector:'wf-package-transactions',standalone:true,imports:[FormsModule],styleUrls:['./package-transactions.component.css','./inventory-presentation.css'],template:`
<section class="panel package-transactions" aria-labelledby="package-updates">
  <div class="section-toolbar">
    <div><h2 #heading id="package-updates" tabindex="-1">Installed package updates</h2><p class="muted package-intro">Installed packages with a newer APT candidate. This is separate from systemd service state.</p></div>
    <div class="action-group"><a href="#service-inventory-heading" class="button ghost compact jump-link">Service inventory</a><a href="#apt-package-catalogue" class="button ghost compact jump-link">APT catalogue</a></div>
  </div>
  @if(!canWrite()){<p class="notice">Read-only environment. You can inspect available update information where supported; package changes are unavailable.</p>}
  @if(externalBusy()){<p role="status" class="notice">A selected service or package operation is active or its result has not been verified. Refresh services before starting another package operation.</p>}
  @if(jobError()){<p class="alert" role="alert">{{jobError()}} Package changes remain disabled until current job status is verified. Any shown job is the last observed state.</p>}
  @if(canWrite()){
    <div class="section-toolbar transaction-status">
      <div><h3>Package operation status</h3>
        @if(jobLoading()){<span role="status" class="text-small muted">Checking current operation…</span>}
        @else if(job()?.state==='none'){<span role="status" class="text-small muted">No reported operation.</span>}
        @else if(job();as j){<span role="status" class="state-pill" [attr.data-state]="j.state==='succeeded'?'active':j.state==='failed'||j.state==='interrupted'?'failed':isRunning()?'transitioning':'unknown'">{{j.state}}</span>}
      </div>
      <button class="button outline compact" type="button" (click)="refreshJob()" [disabled]="jobLoading()||confirming()">Refresh job status</button>
    </div>
    @if(job();as j){@if(j.jobId){
      <div class="job-state"><p class="text-small mono">Job {{j.jobId}}</p>
        @if(j.startedAtUtc){<p class="text-small">Started {{j.startedAtUtc}} @if(j.finishedAtUtc){ · Finished {{j.finishedAtUtc}}}</p>}
        @if(j.error){<p class="alert" role="alert">{{j.error}}</p>}
        @if(isRunning()){<p class="notice" role="status">Operation {{j.state}} on the server. No percentage or safe cancellation is available. You can leave this view; return to check status. Do not interrupt the host.</p>}
        @else if(j.state==='succeeded'){<p class="state-message success">Package job reports success. Refresh installed packages/services and verify application state.</p>}
        @else if(j.state==='failed'||j.state==='interrupted'){<p class="notice warning">Job did not complete successfully. Do not repeat blindly. Inspect package state and local APT/dpkg; rollback is not guaranteed.</p>}
        @if(j.changes.length){<details [open]="j.state==='failed'||j.state==='interrupted'"><summary>{{j.changes.length}} planned package changes and observed results</summary><ul class="plain-list">@for(c of j.changes;track $index){<li><span class="mono">{{c.name}} · {{c.action}} → {{c.candidateVersion}}</span> @if(c.verification){<span class="text-small"> · Observed: {{c.observedVersion??'Unknown'}} · {{c.verification==='matched'?'Verified match':'Unverified'}}</span>}@else if(!isRunning()){<span class="text-small muted"> · No observed verification</span>}</li>}</ul></details>}
      </div>
    }}
  }
  <dialog #planDialog class="service-action-dialog package-plan-dialog" aria-labelledby="package-plan-heading" (cancel)="cancelPreview($event)" (close)="previewClosed()" (keydown)="previewKeydown($event)">
    <div class="service-action-header">
      <div><h2 id="package-plan-heading">Review {{lastRequest()?.operation==='install'?'installation':'update'}} plan</h2>
        @if(lastRequest();as request){<p class="muted text-small">{{request.selection==='all'?'All eligible installed updates':request.packages.length===1?request.packages[0]:request.packages.length+' selected packages'}}</p>}
      </div>
      <button #planClose type="button" class="button outline" (click)="discardPlan()" [disabled]="confirming()" aria-label="Close package review" autofocus>Close</button>
    </div>
    <div class="service-action-body" tabindex="0" role="region" aria-label="Package plan details">
      @if(planLoading()){<p class="state-message" role="status">Generating a read-only APT plan. No package changes are being made.</p>}
      @if(planError()){<p class="alert" role="alert">{{planError()}}</p>}
      @if(confirming()){<p class="state-message" role="status">Submitting this exact plan. Wait for server confirmation.</p>}
      @if(plan();as p){
        <span class="state-pill" [attr.data-state]="p.canConfirm&&!expired()?'unknown':'failed'">{{expired()?'Expired':p.canConfirm?'Preview only':'Blocked'}}</span>
      <p>{{p.warning}}</p>
      <p class="plan-risk">{{p.restartRisk}}</p>
      <p class="muted">APT may run package scripts, change dependencies, start or restart services. Do not assume packages can be rolled back.</p>
      <dl class="plan-facts">
        <div><dt>Requested</dt><dd>{{p.requested.length}} packages</dd></div>
        <div><dt>Total changes</dt><dd>{{p.changes.length}}</dd></div>
        <div><dt>Download estimate</dt><dd>{{bytes(p.downloadBytes)}}</dd></div>
        <div><dt>Additional disk estimate</dt><dd>{{bytes(p.additionalDiskBytes)}}</dd></div>
      </dl>
      @if(p.requested.length){<details><summary>Requested packages ({{p.requested.length}})</summary><ul class="plain-list">@for(name of p.requested;track $index){<li class="mono">{{name}}</li>}</ul></details>}
      @if(p.blocked.length){<div class="notice warning"><strong>Blocked packages / conditions</strong><ul class="plain-list">@for(b of p.blocked;track $index){<li><strong class="mono">{{b.name}}</strong> · {{b.reason}}</li>}</ul><p>{{p.canConfirm?'These exclusions will not be changed by this plan. Only the exact requested eligible subset and listed dependencies can be confirmed.':'This plan cannot be confirmed. Review the blocked conditions and create a fresh preview.'}}</p></div>}
      @if(!p.canConfirm&&!p.changes.length&&!p.blocked.length){<p class="state-message" role="status">No eligible package changes were found for this request.</p>}
      @if(p.changes.length){<div class="table-wrap sticky-table" tabindex="0" role="region" aria-label="APT transaction plan">
        <table class="plan-table"><thead><tr><th scope="col">Package</th><th scope="col">Change</th><th scope="col">Current</th><th scope="col">Candidate</th><th scope="col">Origin</th><th scope="col">Reason</th></tr></thead><tbody>
          @for(c of p.changes;track $index){<tr><td class="mono">{{c.name}}</td><td>{{c.action}}</td><td>{{c.installedVersion??'Not installed'}}</td><td>{{c.candidateVersion}}</td><td>{{c.origin||'Unknown'}}</td><td>{{c.requested?'Requested':'Dependency'}}</td></tr>}
        </tbody></table>
      </div>}
      <p class="text-small muted">Removals, unsafe changes, held/pinned or unverifiable candidates must be blocked by server policy. No options or arbitrary commands are accepted.</p>
      @if(p.expiresAtUtc){<p class="text-small">Plan expires {{p.expiresAtUtc}} (UTC). Confirmation revalidates the plan.</p>}
      @if(expired()){<p class="alert" role="alert">This plan has expired. Create a fresh preview.</p>}
      }
    </div>
    <div class="service-action-footer">
      @if(canConfirmPlan()||confirming()){
        <label class="checkline"><input type="checkbox" [ngModel]="ack()" (ngModelChange)="ack.set($event)" [disabled]="confirming()"> I reviewed all requested and dependency changes, origins, disk/download estimates and risks. I explicitly approve this exact package plan.</label>
        <div class="action-row"><button type="button" class="button primary" (click)="confirm()" [disabled]="!ack()||confirming()||!canConfirmPlan()">Confirm package changes</button><button type="button" class="button outline" (click)="discardPlan()" [disabled]="confirming()">Discard preview</button></div>
      }@else {<div class="action-row">@if(!planLoading()&&lastRequest()){<button type="button" class="button outline" (click)="repreview()" [disabled]="!canStart()||!lastRequest()">Create fresh preview</button>}<button type="button" class="button ghost" (click)="discardPlan()" [disabled]="confirming()">Close preview</button></div>}
    </div>
  </dialog>

  <form class="package-update-search" (ngSubmit)="search()">
    <div class="filter-field"><label for="packageUpdateQuery">Search installed updates</label><input id="packageUpdateQuery" name="packageUpdateQuery" type="search" maxlength="64" placeholder="Package name" [(ngModel)]="query" [disabled]="listLoading()||planLocked()"></div>
    <button class="button outline" type="submit" [disabled]="listLoading()||planLocked()">{{requested()?'Search updates':'Check available updates'}}</button>
    <button class="button ghost compact" type="button" (click)="refreshResults()" [disabled]="listLoading()||planLocked()||!requested()">Refresh local results</button>
  </form>
  <p class="text-small muted">Reads the server's existing local APT information; checking does not refresh repositories or download packages.</p>
  @if(listLoading()){<p class="state-message" role="status">Reading installed package updates…</p>}
  @else if(listError()){<p class="alert" role="alert">{{listError()}}</p><p class="muted text-small">Update eligibility is unverified. Refresh local results before selecting or confirming updates.</p>}
  @else if(page();as result){
    <div class="section-toolbar update-summary">
      <span class="filter-summary" role="status">{{result.items.length}} on this page · {{result.total}} updates matching search · Observed {{result.observedAtUtc}}</span>
      @if(canUpdate()){<span class="filter-summary" role="status">{{selected().size}} selected across pages (maximum {{maxSelected}})</span>}
    </div>
    @if(canUpdate()){
      <div class="action-row update-actions">
        <button type="button" class="button outline compact" (click)="selectPage()" [disabled]="!canStartNew()||!hasPageSelection()">Select eligible on this page</button>
        <button type="button" class="button ghost compact" (click)="clearSelection()" [disabled]="listLoading()||planLocked()||selected().size===0">Clear selection</button>
        <button type="button" class="button outline" (click)="previewSelected()" [disabled]="!canStartNew()||selected().size===0">Preview selected updates ({{selected().size}})</button>
        <button type="button" class="button primary" (click)="previewAll()" [disabled]="!canStartNew()">Preview all eligible updates</button>
      </div>
      @if(planLocked()){<p class="text-small muted">Discard the current preview to change the selection.</p>}
      <p class="text-small muted">All means eligible updates across the installed inventory, not only this page or search. The server checks eligibility again and reports blocked conditions. Preview does not install.</p>
    }
    @if(result.items.length){<div class="table-wrap sticky-table" tabindex="0" role="region" aria-label="Installed package updates table">
      <table class="updates-table"><thead><tr>@if(canUpdate()){<th scope="col">Select</th>}<th scope="col">Installed package</th><th scope="col">Current version</th><th scope="col">APT candidate</th><th scope="col">Update eligibility</th>@if(canUpdate()){<th scope="col">Action</th>}</tr></thead><tbody>
        @for(row of result.items;track row.name){<tr>
          @if(canUpdate()){<td><input type="checkbox" [attr.aria-label]="'Select '+row.name" [ngModel]="selected().has(row.name)" (ngModelChange)="toggle(row,$event)" [disabled]="!row.eligible||!canStartNew()||(!selected().has(row.name)&&selected().size>=maxSelected)"></td>}
          <td class="mono">{{row.name}}</td><td>{{row.installedVersion}}</td><td>{{row.candidateVersion}}</td><td><span class="state-pill" [attr.data-state]="row.eligible?'active':'inactive'">{{row.eligible?'Eligible':'Blocked'}}</span>@if(row.blockedReason){<div class="text-small muted">{{row.blockedReason}}</div>}</td>
          @if(canUpdate()){<td>@if(row.eligible){<button class="button outline compact" type="button" [attr.aria-label]="'Preview update '+row.name" (click)="previewOne(row)" [disabled]="!canStartNew()">Preview update</button>}@else {<span class="muted text-small">Not available</span>}</td>}
        </tr>}
      </tbody></table>
    </div>}@else {<p class="state-message">No installed package updates match this search in the available local metadata.</p>}
    <div class="action-row update-pagination">
      <button type="button" class="button outline compact" (click)="previous()" [disabled]="listLoading()||planLocked()||!hasPrevious()">Previous updates</button>
      <button type="button" class="button outline compact" (click)="next()" [disabled]="listLoading()||planLocked()||result.nextOffset===null">Next updates</button>
    </div>
  }@else {<p class="state-message">Check available updates to see installed package versions, candidates and blocked reasons.</p>}
</section>`})
export class PackageTransactionsComponent implements OnInit,OnDestroy{
  readonly token=input.required<string>();
  readonly deploymentMode=input('native');
  readonly writeAllowed=input(false);readonly externalBusy=input(false);
  readonly operationFinished=output<void>();
  @ViewChild('heading',{read:ElementRef})private heading?:ElementRef<HTMLElement>;
  @ViewChild('planDialog')private planDialog?:ElementRef<HTMLDialogElement>;
  @ViewChild('planClose')private planClose?:ElementRef<HTMLButtonElement>;
  private planTrigger?:HTMLElement;private previewGeneration=0;private readonly previewCancelled$=new Subject<void>();
  readonly canWrite=computed(()=>this.writeAllowed()&&['native','docker-writable-lab'].includes(this.deploymentMode()));
  readonly page=signal<UpdatePage|null>(null);readonly listLoading=signal(false);readonly listError=signal('');readonly requested=signal(false);
  readonly selected=signal<ReadonlySet<string>>(new Set());readonly maxSelected=MAX_SELECTED;
  readonly canUpdate=computed(()=>this.canWrite()&&!this.listError()&&!this.listLoading()&&this.page()!==null&&this.page()?.readOnly===false);
  readonly plan=signal<PackagePlan|null>(null);readonly planLoading=signal(false);readonly planError=signal('');readonly expired=signal(false);readonly ack=signal(false);readonly confirming=signal(false);
  readonly lastRequest=signal<PlanRequest|null>(null);
  readonly job=signal<PackageJob|null>(null);readonly jobLoading=signal(false);readonly jobError=signal('');readonly jobChecked=signal(false);
  readonly isRunning=computed(()=>activeJob(this.job()));
  readonly readInProgress=()=>this.reads.reading();
  readonly canStart=computed(()=>this.canWrite()&&!this.readInProgress()&&!this.externalBusy()&&this.page()?.readOnly!==true&&this.jobChecked()&&!this.jobError()&&!this.isRunning()&&!this.jobLoading()&&!this.planLoading()&&!this.confirming()&&!this.listLoading());
  readonly planLocked=computed(()=>this.plan()?.canConfirm===true&&!this.expired());
  readonly canStartNew=computed(()=>this.canStart()&&!this.planLocked());
  readonly canConfirmPlan=computed(()=>this.canStart()&&this.plan()?.canConfirm===true&&!!this.plan()?.planId&&!this.expired());
  readonly transactionBlocked=computed(()=>!this.canWrite()||this.readInProgress()||this.externalBusy()||this.page()?.readOnly===true||!this.jobChecked()||!!this.jobError()||this.isRunning()||this.jobLoading()||this.planLoading()||this.confirming()||this.planLocked());
  readonly bytes=packageBytes;
  query='';private activeQuery='';private offsets:number[]=[0];private destroyed=false;private readonly destroyed$=new Subject<void>();private readonly reads=inject(ServiceReads);
  private expiryTimer?:ReturnType<typeof setTimeout>;private jobTimer?:ReturnType<typeof setTimeout>;
  constructor(private readonly http:HttpClient){}
  ngOnInit():void{if(this.canWrite())void this.refreshJob();}
  ngOnDestroy():void{this.destroyed=true;this.previewCancelled$.next();this.previewCancelled$.complete();this.planDialog?.nativeElement.close();this.destroyed$.next();this.destroyed$.complete();this.clearExpiry();this.stopPolling();}
  private errorText(e:unknown,fallback:string):string{return e instanceof HttpErrorResponse&&typeof e.error?.error==='string'?e.error.error:fallback;}
  private header(){return {headers:{'X-WallForge-CSRF':this.token()},withCredentials:true};}
  private openPreview():boolean{
    const dialog=this.planDialog?.nativeElement;if(!dialog)return false;
    if(!dialog.open){this.planTrigger=document.activeElement instanceof HTMLElement?document.activeElement:undefined;dialog.showModal();this.planClose?.nativeElement.focus();}
    return true;
  }
  previewKeydown(event:KeyboardEvent):void{
    const dialog=this.planDialog?.nativeElement;if(event.key!=='Tab'||!dialog?.open)return;
    const items=Array.from(dialog.querySelectorAll<HTMLElement>('button:not([disabled]),input:not([disabled]),summary,a[href],[tabindex="0"]')).filter(e=>e.getClientRects().length>0);
    if(!items.length)return;const first=items[0],last=items[items.length-1],active=document.activeElement;
    if(event.shiftKey&&active===first||!event.shiftKey&&active===last||!dialog.contains(active)){event.preventDefault();(event.shiftKey?last:first).focus();}
  }
  cancelPreview(event:Event):void{event.preventDefault();this.discardPlan();}
  previewClosed():void{
    if(this.planDialog?.nativeElement.open||this.confirming())return;
    this.previewGeneration++;this.previewCancelled$.next();this.clearExpiry();this.planLoading.set(false);this.plan.set(null);this.planError.set('');this.expired.set(false);this.ack.set(false);this.lastRequest.set(null);
    const trigger=this.planTrigger;this.planTrigger=undefined;
    if(!this.destroyed&&trigger)requestAnimationFrame(()=>{if(this.destroyed||this.planDialog?.nativeElement.open)return;if(trigger.isConnected&&!trigger.matches(':disabled'))trigger.focus({preventScroll:true});else this.heading?.nativeElement.focus({preventScroll:true});});
  }

  search():void{if(this.listLoading()||this.planLocked())return;this.activeQuery=this.query;this.offsets=[0];this.clearSelection();void this.loadPage(0);}
  refreshResults():void{if(this.listLoading()||this.planLocked()||!this.requested())return;void this.loadPage(this.offsets.at(-1)??0);}
  hasPrevious():boolean{return this.offsets.length>1;}
  next():void{const offset=this.page()?.nextOffset;if(this.listLoading()||this.planLocked()||offset===null||offset===undefined||this.offsets.at(-1)===offset)return;this.offsets.push(offset);void this.loadPage(offset);}
  previous():void{if(this.listLoading()||this.planLocked()||!this.hasPrevious())return;this.offsets.pop();void this.loadPage(this.offsets.at(-1)??0);}
  private async loadPage(offset:number):Promise<void>{
    this.listLoading.set(true);this.listError.set('');this.requested.set(true);
    const params=new HttpParams().set('q',this.activeQuery).set('limit','20').set('offset',String(offset));
    try{const result=await firstValueFrom(this.reads.read(()=>this.http.get<UpdatePage>(PATH+'/upgradable',{params})).pipe(takeUntil(this.destroyed$)));if(this.destroyed)return;if(!validUpdatePage(result)){this.listError.set('Invalid or incomplete installed update response. Refresh to retry.');return;}this.page.set(result);
      if(result.readOnly)this.clearSelection();else {const blocked=new Set(result.items.filter(x=>!x.eligible).map(x=>x.name));this.selected.update(old=>new Set([...old].filter(x=>!blocked.has(x))));}
    }catch(e){if(!this.destroyed){this.listError.set(this.errorText(e,'Installed update information unavailable. Refresh to retry.'));}}
    finally{if(!this.destroyed)this.listLoading.set(false);}
  }
  toggle(row:UpgradablePackage,value:boolean):void{if(!this.canUpdate()||!this.canStartNew()||!row.eligible)return;this.selected.update(old=>{const next=new Set(old);if(value&&old.size<MAX_SELECTED)next.add(row.name);else if(!value)next.delete(row.name);return next;});}
  hasPageSelection():boolean{return this.selected().size<MAX_SELECTED&&!!this.page()?.items.some(r=>r.eligible&&!this.selected().has(r.name));}
  selectPage():void{if(!this.canUpdate()||!this.canStartNew())return;this.selected.update(old=>{const next=new Set(old);for(const row of this.page()?.items??[]){if(next.size>=MAX_SELECTED)break;if(row.eligible)next.add(row.name);}return next;});}
  clearSelection():void{if(!this.planLocked())this.selected.set(new Set());}
  previewOne(row:UpgradablePackage):void{if(this.canUpdate()&&row.eligible)void this.preview({operation:'upgrade',selection:'selected',packages:[row.name]});}
  previewSelected():void{if(this.canUpdate()&&this.selected().size)void this.preview({operation:'upgrade',selection:'selected',packages:[...this.selected()].sort()});}
  previewAll():void{if(this.canUpdate())void this.preview({operation:'upgrade',selection:'all',packages:[]});}
  previewInstall(name:string):void{void this.preview({operation:'install',selection:'selected',packages:[name]});}
  repreview():void{const request=this.lastRequest();if(request)void this.preview(request);}
  private clearExpiry():void{if(this.expiryTimer!==undefined){clearTimeout(this.expiryTimer);this.expiryTimer=undefined;}}
  discardPlan():void{if(this.confirming())return;const dialog=this.planDialog?.nativeElement;if(dialog?.open)dialog.close();this.previewClosed();}
  private async preview(request:PlanRequest):Promise<void>{
    if(this.destroyed||!this.canStartNew()||(request.operation==='upgrade'&&!this.canUpdate()))return;
    if(request.selection==='selected'&&(!request.packages.length||request.packages.length>MAX_SELECTED))return;
    this.clearExpiry();this.lastRequest.set({...request,packages:[...request.packages]});this.plan.set(null);this.planError.set('');this.expired.set(false);this.ack.set(false);this.planLoading.set(true);if(!this.openPreview()){this.planLoading.set(false);return;}
    const generation=++this.previewGeneration;
    const current=()=>!this.destroyed&&this.previewGeneration===generation&&this.planDialog?.nativeElement.open===true;
    try{const value=await firstValueFrom(this.http.post<PackagePlan>(PATH+'/plan',request,this.header()).pipe(takeUntil(this.previewCancelled$),takeUntil(this.destroyed$)));if(!current())return;if(!validPackagePlan(value,request)){this.planError.set('Invalid or incomplete package plan response. No confirmation allowed; create a fresh preview.');return;}this.plan.set(value);
      if(value.canConfirm){const deadline=value.expiresAtUtc?Date.parse(value.expiresAtUtc):NaN;const remaining=deadline-Date.now();if(!value.planId||!Number.isFinite(remaining)||remaining<=0){this.expired.set(true);}else this.expiryTimer=setTimeout(()=>{if(!this.destroyed){this.expired.set(true);this.ack.set(false);}},Math.min(remaining,2147483647));}
    }catch(e){if(current())this.planError.set(this.errorText(e,'Unable to create package plan. No package changes made.'));}
    finally{if(current())this.planLoading.set(false);}
  }
  async confirm():Promise<void>{
    const p=this.plan(),deadline=p?.expiresAtUtc?Date.parse(p.expiresAtUtc):NaN;
    if(!this.canConfirmPlan()||!this.ack()||!p?.planId||this.destroyed)return;
    if(!Number.isFinite(deadline)||Date.now()>=deadline){this.expired.set(true);this.ack.set(false);return;}
    this.confirming.set(true);this.clearExpiry();this.ack.set(false);this.planError.set('');let accepted=false;
    try{const result=await firstValueFrom(this.http.post<{jobId:string;state:'queued'|'running'}>(PATH+'/confirm',{planId:p.planId},this.header()));if(this.destroyed)return;if(typeof result.jobId!=='string'||!result.jobId||!['queued','running'].includes(result.state)){this.plan.set(null);this.jobChecked.set(false);this.planError.set('Confirmation response incomplete. Check server job status before retrying.');return;}
      this.plan.set(null);this.lastRequest.set(null);this.selected.set(new Set());this.job.set({jobId:result.jobId,state:result.state,changes:p.changes,startedAtUtc:null,finishedAtUtc:null,error:null});this.jobChecked.set(true);accepted=true;
    }catch(e){if(!this.destroyed){this.plan.set(null);this.expired.set(true);this.jobChecked.set(false);this.planError.set(this.errorText(e,'Confirmation outcome is uncertain. Check job status before creating a new preview.'))}}
    finally{if(!this.destroyed){this.confirming.set(false);if(accepted){this.planTrigger=undefined;this.discardPlan();this.heading?.nativeElement.focus();}void this.refreshJob();}}
  }
  private stopPolling():void{if(this.jobTimer!==undefined){clearTimeout(this.jobTimer);this.jobTimer=undefined;}}
  async refreshJob():Promise<void>{
    if(this.destroyed||!this.canWrite()||this.jobLoading()||this.confirming())return;
    this.stopPolling();this.jobLoading.set(true);this.jobError.set('');
    const wasRunning=this.isRunning();
    try{const result=await firstValueFrom(this.reads.read(()=>this.http.get<PackageJob>(PATH+'/job')).pipe(takeUntil(this.destroyed$)));if(this.destroyed)return;if(!validPackageJob(result)){this.jobChecked.set(false);this.jobError.set('Invalid job status response. Refresh job status before changing packages.');return;}this.job.set(result);this.jobChecked.set(true);
      if(activeJob(result))this.jobTimer=setTimeout(()=>void this.refreshJob(),2000);
      else if(wasRunning){this.operationFinished.emit();if(this.requested()){this.offsets=[0];void this.loadPage(0);}}
    }catch(e){if(!this.destroyed){this.jobChecked.set(false);this.jobError.set(this.errorText(e,'Current package operation status unavailable. Refresh job status.'));}}
    finally{if(!this.destroyed)this.jobLoading.set(false);}
  }
}
