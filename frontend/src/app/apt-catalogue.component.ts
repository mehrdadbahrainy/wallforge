import { Component, OnDestroy, input, output, signal } from '@angular/core';
import { HttpClient, HttpErrorResponse, HttpParams } from '@angular/common/http';
import { FormsModule } from '@angular/forms';
import { Subscription } from 'rxjs';

export interface CatalogueItem {
  name:string; description:string|null; installedState:'installed'|'not-installed'|'unknown';installedVersion:string|null;
  candidateState:'available'|'none'|'unknown';candidateVersion:string|null;installationSupported:boolean;
  serviceEvidence:'installed-package-file-list'|'no-unit-in-installed-file-list'|'unknown';units:string[];unitsTruncated:boolean;
}
interface CataloguePage {
  query:string;limit:number;items:CatalogueItem[];nextCursor:string|null;cacheVersion:string;indexCount:number;
  oldestIndexUtc:string;newestIndexUtc:string;observedAtUtc:string;readOnly:boolean;
}

@Component({selector:'wf-apt-catalogue',standalone:true,imports:[FormsModule],styleUrls:['./apt-catalogue.component.css','./inventory-presentation.css'],template:`
<section class="panel apt-catalogue">
  <div class="section-toolbar">
    <div><h2 id="apt-package-catalogue" tabindex="-1">APT package catalogue</h2><p class="muted catalogue-description">Discover packages from this server’s existing local APT metadata. A package is not necessarily a systemd service.</p></div>
    <div class="action-group"><span class="state-pill">Read-only catalogue</span><a href="#package-updates" class="button ghost compact jump-link">Package updates</a><a href="#service-inventory-heading" class="button ghost compact jump-link">Back to service inventory</a></div>
  </div>
  <form class="catalogue-search" (ngSubmit)="search()">
    <div class="catalogue-filter">
      <label for="aptCatalogueQuery">Search package name</label>
      <input id="aptCatalogueQuery" name="aptCatalogueQuery" type="search" placeholder="e.g. nginx" maxlength="64" [(ngModel)]="query" [disabled]="loading()">
    </div>
    <button class="button primary compact" type="submit" [disabled]="loading()">{{requested()?'Search':'Browse packages'}}</button>
    <button class="button outline compact" type="button" [disabled]="loading()||!requested()" (click)="search()">Refresh local results</button>
  </form>
  <p class="text-small muted">Listing never refreshes repositories, downloads or installs packages. In an authorized write mode, request a separate server-validated installation preview; no package is approved merely because it appears here.</p>
  @if(loading()){<p role="status" class="state-message">Reading local APT catalogue…</p>}
  @else if(error()){<p role="alert" class="alert">{{error()}}</p>}
  @else if(page();as result){
    <div class="catalogue-meta text-small" role="status">
      <span>{{result.items.length}} packages on this page{{result.query?' · '+result.query:''}}</span>
      <span>{{result.indexCount}} local package indexes · Observed {{result.observedAtUtc}}</span>
      <span>Index file mtimes {{result.oldestIndexUtc}} – {{result.newestIndexUtc}}. Not a last-successful-refresh or stock guarantee.</span>
    </div>
    @if(result.items.length){
      <div class="table-wrap sticky-table" tabindex="0" role="region" aria-label="APT package catalogue table">
        <table class="catalogue-table">
          <thead><tr><th scope="col">Package / description</th><th scope="col">Installed</th><th scope="col">APT candidate</th><th scope="col">Local service evidence</th><th scope="col">Installation options</th></tr></thead>
          <tbody>
            @for(item of result.items;track item.name){
              <tr>
                <td><strong class="mono">{{item.name}}</strong><div class="text-small muted package-description">{{item.description||'No description reported'}}</div></td>
                <td><span class="state-pill" [attr.data-state]="item.installedState==='installed'?'active':item.installedState==='not-installed'?'inactive':'unknown'">{{installedLabel(item)}}</span>@if(item.installedVersion){<div class="mono text-small">{{item.installedVersion}}</div>}</td>
                <td><span class="state-pill" [attr.data-state]="item.candidateState==='available'?'active':'unknown'">{{candidateLabel(item)}}</span>@if(item.candidateVersion){<div class="mono text-small">{{item.candidateVersion}}</div>}</td>
                <td>@if(item.serviceEvidence==='installed-package-file-list'){
                  <span class="text-small">Installed package file list</span>
                  <ul class="unit-evidence">@for(unit of item.units;track unit){<li class="mono text-small">{{unit}}</li>}</ul>
                  @if(item.unitsTruncated){<span class="text-small muted">More unit files not shown.</span>}
                }@else if(item.serviceEvidence==='no-unit-in-installed-file-list'){<span class="text-small muted">No unit file listed in installed package.</span>}
                @else {<span class="text-small muted">Unknown · no verified local service-file evidence.</span>}</td>
                <td><span class="text-small">{{installationLabel(item)}}</span>
                  @if(canPreview(item)){<div class="action-group"><button type="button" class="button outline compact" [attr.aria-label]="'Preview install '+item.name" [disabled]="transactionBlocked()" (click)="requestPreview(item)">Preview install</button></div>}
                  @else if(writeMode()&&item.installedState==='installed'){<div><a href="#package-updates" class="text-small jump-link">Manage updates</a></div>}
                </td>
              </tr>
            }
          </tbody>
        </table>
      </div>
      <p class="text-small muted">An installed package file list is ownership evidence only; it is not proof of a running service. Candidate relationships are not inferred from package names or absent Contents metadata.</p>
    }@else {<p class="state-message">No packages match this search/page in the available local metadata.</p>}
    <div class="catalogue-pagination">
      <button class="button outline compact" type="button" (click)="previous()" [disabled]="loading()||!hasPrevious()">Previous</button>
      <button class="button outline compact" type="button" (click)="next()" [disabled]="loading()||!result.nextCursor">Next</button>
    </div>
  }@else {<p class="state-message">Browse the local repository cache or enter a package name to start. Results are limited to one page.</p>}
</section>`})
export class AptCatalogueComponent implements OnDestroy {
  readonly deploymentMode=input("native");
  readonly transactionBlocked=input(true);
  readonly previewInstall=output<string>();
  readonly loading=signal(false);readonly error=signal('');readonly requested=signal(false);
  readonly page=signal<CataloguePage|null>(null);
  query='';
  private cursors:(string|null)[]=[null];
  private activeQuery='';
  private cacheVersion:string|null=null;
  private request?:Subscription;
  constructor(private readonly http:HttpClient){}
  ngOnDestroy():void{this.request?.unsubscribe();}
  search():void{
    if(this.loading())return;
    this.activeQuery=this.query;this.cursors=[null];this.cacheVersion=null;
    this.load(null);
  }
  hasPrevious():boolean{return this.cursors.length>1;}
  next():void{
    const next=this.page()?.nextCursor;
    if(this.loading()||!next)return;
    this.cursors.push(next);if(this.cursors.length>100)this.cursors.shift();
    this.load(next);
  }
  previous():void{
    if(this.loading()||!this.hasPrevious())return;
    this.cursors.pop();this.load(this.cursors.at(-1)??null);
  }
  private load(after:string|null):void{
    this.loading.set(true);this.error.set('');this.requested.set(true);this.page.set(null);
    let params=new HttpParams().set('q',this.activeQuery).set('limit','20');
    if(after)params=params.set('after',after);
    if(this.cacheVersion)params=params.set('cacheVersion',this.cacheVersion);
    this.request=this.http.get<CataloguePage>('/api/host/services/packages',{params}).subscribe({
      next:data=>{this.cacheVersion=data.cacheVersion;this.page.set(data);this.loading.set(false);},
      error:e=>{this.loading.set(false);this.page.set(null);this.error.set(e instanceof HttpErrorResponse&&typeof e.error?.error==='string'?e.error.error:'Local package catalogue unavailable. Search again to retry.');}
    });
  }
  installedLabel(item:CatalogueItem):string{return item.installedState==='installed'?'Installed':item.installedState==='not-installed'?'Not installed':'Unknown';}
  candidateLabel(item:CatalogueItem):string{return item.candidateState==='available'?'APT candidate':item.candidateState==='none'?'No candidate':'Unknown';}
  writeMode():boolean{return ['native','docker-writable-lab'].includes(this.deploymentMode());}
  canPreview(item:CatalogueItem):boolean{return this.writeMode()&&item.installedState==='not-installed'&&item.candidateState==='available'&&!!item.candidateVersion;}
  requestPreview(item:CatalogueItem):void{if(this.canPreview(item)&&!this.transactionBlocked())this.previewInstall.emit(item.name);}
  installationLabel(item:CatalogueItem):string{
    if(!this.writeMode())return 'Read-only in this environment';
    if(item.installedState==='unknown')return 'Installed state unknown · cannot request install';
    if(item.installedState==='installed')return 'Already installed';
    if(item.candidateState!=='available'||!item.candidateVersion)return 'No verified candidate for installation';
    return item.installationSupported?'Selected package · server preview required':'Request server preview · eligibility not established';
  }
}
