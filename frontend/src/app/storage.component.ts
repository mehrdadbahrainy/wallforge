import { Component, OnDestroy, OnInit, signal } from '@angular/core';
import { HttpClient, HttpErrorResponse } from '@angular/common/http';
import { Subscription, finalize, timeout } from 'rxjs';

interface Mount { path: string; root: string; isSystemRoot: boolean; }
interface Usage { totalBytes: number; usedBytes: number; freeBytes: number; availableBytes: number; reservedBytes: number; totalInodes: number|null; freeInodes: number|null; }
interface Filesystem { deviceId: string; fileSystem: string; source: string|null; mounts: Mount[]; kind: string; measurementState: string; measuredAtPath: string|null; usage: Usage|null; }
interface Device { name: string; deviceId: string; kind: string; sizeBytes: number|null; parent: string|null; slaves: string[]; mountState: string; }
interface StorageSnapshot { scope: string; mountState: string; deviceState: string; filesystems: Filesystem[]; devices: Device[]; virtualMounts: number; observedAtUtc: string; }

function validSnapshot(s:StorageSnapshot):boolean {
  const num=(n:unknown)=>typeof n==='number'&&Number.isSafeInteger(n)&&n>=0;
  const text=(x:unknown)=>typeof x==='string'&&x.length<=4096;
  if(!s||!['native','container','unknown'].includes(s.scope)||!['observed','unavailable','changed-retry'].includes(s.mountState)||!['observed','unavailable'].includes(s.deviceState)||!Array.isArray(s.filesystems)||!Array.isArray(s.devices)||s.filesystems.length>2048||s.devices.length>512||!num(s.virtualMounts)||!text(s.observedAtUtc))return false;
  if(s.scope!=='native'&&(s.filesystems.length||s.devices.length||s.mountState!=='unavailable'||s.deviceState!=='unavailable'))return false;
  if(s.mountState!=='observed'&&s.filesystems.length||s.deviceState!=='observed'&&s.devices.length)return false;
  return s.filesystems.every(f=>{
    if(!f||!text(f.deviceId)||!text(f.fileSystem)||!(f.source===null||text(f.source))||!Array.isArray(f.mounts)||!f.mounts.length||f.mounts.length>2048||!f.mounts.every(m=>!!m&&text(m.path)&&text(m.root)&&typeof m.isSystemRoot==='boolean')||!['measured','not-probed','not-visible','unavailable','budget-exhausted'].includes(f.measurementState))return false;
    const u=f.usage;
    if(f.measurementState!=='measured') return u===null&&f.measuredAtPath===null;
    return !!u&&text(f.measuredAtPath)&&f.mounts.some(m=>m.path===f.measuredAtPath)&&[u.totalBytes,u.usedBytes,u.freeBytes,u.availableBytes,u.reservedBytes].every(num)&&u.totalBytes>0&&u.usedBytes+u.freeBytes===u.totalBytes&&u.availableBytes+u.reservedBytes===u.freeBytes&&((u.totalInodes===null&&u.freeInodes===null)||(num(u.totalInodes)&&num(u.freeInodes)&&u.freeInodes! <= u.totalInodes!));
  })&&s.devices.every(d=>!!d&&text(d.name)&&text(d.deviceId)&&text(d.kind)&&(d.sizeBytes===null||num(d.sizeBytes))&&(d.parent===null||text(d.parent))&&Array.isArray(d.slaves)&&d.slaves.length<=512&&d.slaves.every(text)&&['direct','related','not-observed','unknown'].includes(d.mountState));
}
@Component({selector:'wf-storage',standalone:true,styleUrl:'./storage.component.css',template:`
<section class="panel storage-panel" aria-labelledby="storage-heading">
  <div class="storage-header"><div><h2 id="storage-heading">Mounted storage</h2><p class="muted">Read-only inventory of filesystems and attached block devices. No storage operation is available.</p></div>
  <button type="button" class="button outline" [disabled]="loading()" (click)="refresh()">Refresh storage</button></div>
  @if(error()) {<p class="alert" role="alert">{{error()}}</p>}
  @if(loading()) {<p role="status" class="state-message">Reading storage inventory…</p>}
  @if(snapshot(); as s) {
    @if(s.scope!=='native') {<p class="notice">Native host storage inventory is unavailable in this environment. No Docker host devices, backing storage, or container quota are inferred.</p>}
    @else {
      <p class="muted">Sample: {{timestamp(s.observedAtUtc)}}. Host mount inventory is read from the system manager namespace; capacity is measured only where the service can verify the same local mount. No aggregate sums are inferred. Anonymous device mappings may overlap or have unknown backing associations.</p>
      @if(s.mountState!=='observed'){<p class="notice">{{s.mountState==='changed-retry'?'Mount topology changed during this read. Refresh storage to retry.':'Host mount inventory is unavailable or exceeded its safety bounds.'}}</p>}
      @else {
        <p class="muted">{{s.filesystems.length}} displayed filesystem entries. {{s.virtualMounts}} virtual or pseudo mount entries excluded from storage charts (memory-backed and kernel mounts are not physical storage).</p>
        <div class="storage-grid">
        @for(fs of s.filesystems;track $index){
          <article class="tile storage-card"><div class="storage-title"><h3>{{fs.mounts[0]?.path}}</h3>@if(root(fs)){<span class="chip">OS / root</span>}</div>
            <p class="muted">{{fs.fileSystem}} · kernel device {{fs.deviceId}}@if(fs.source){ · {{fs.source}}}</p>
            @if(fs.usage; as u){
              <div class="storage-bar" role="img" [attr.aria-label]="chartLabel(u)">
                <span class="storage-used" [style.width.%]="percent(u.usedBytes,u.totalBytes)"></span>
                <span class="storage-reserved" [style.width.%]="percent(u.reservedBytes,u.totalBytes)"></span>
                <span class="storage-available" [style.width.%]="percent(u.availableBytes,u.totalBytes)"></span>
              </div>
              <dl class="storage-values"><div><dt>Total</dt><dd>{{bytes(u.totalBytes)}}</dd></div><div><dt>Used</dt><dd>{{bytes(u.usedBytes)}} ({{percentLabel(u.usedBytes,u.totalBytes)}}%)</dd></div>
              <div><dt>Free (incl. reserved)</dt><dd>{{bytes(u.freeBytes)}}</dd></div><div><dt>Available to service</dt><dd>{{bytes(u.availableBytes)}}</dd></div><div><dt>Reserved / unavailable</dt><dd>{{bytes(u.reservedBytes)}}</dd></div></dl>
              @if(u.totalInodes!==null && u.freeInodes!==null){<p class="muted">Inodes free: {{u.freeInodes}} of {{u.totalInodes}}</p>}@else{<p class="muted">Inode usage unavailable.</p>}
              <p class="muted">Measured at {{fs.measuredAtPath}}. No per-alias quota inferred.</p>
            }@else{<p class="notice">{{measurementMessage(fs.measurementState)}}</p>}
            @if(fs.mounts.length>1){<details><summary>{{fs.mounts.length}} mount paths / aliases (not added together)</summary><ul class="storage-aliases">@for(m of fs.mounts;track $index){<li>{{m.path}} (filesystem root {{m.root}})</li>}</ul></details>}
            @else{<p class="muted">Filesystem root: {{fs.mounts[0]?.root}}</p>}
          </article>
        }@empty{<p class="state-message">No qualifying mounted storage entries reported.</p>}
        </div>
      }
      <h2>Attached block devices</h2>
      <p class="muted">Raw device sizes and observed parent/slave relationships, not filesystem capacities. A disk, its partition, and a logical volume may refer to overlapping bytes.</p>
      @if(s.deviceState!=='observed'){<p class="notice">Block device inventory is unavailable or exceeded its safety bounds.</p>}
      @else {
        <div class="table-wrap" role="region" tabindex="0" aria-label="Attached block device inventory"><table><thead><tr><th scope="col">Device</th><th scope="col">Kind</th><th scope="col">Raw capacity</th><th scope="col">Topology</th><th scope="col">Mount observation</th></tr></thead><tbody>
          @for(d of s.devices;track d.name){<tr><td class="mono">{{d.name}} ({{d.deviceId}})</td><td>{{d.kind}}</td><td>{{bytes(d.sizeBytes)}}</td><td>{{d.parent ? 'Parent: '+d.parent : ''}} @if(d.slaves.length){ · Underlying: {{d.slaves.join(', ')}}} @if(!d.parent&&!d.slaves.length){—}</td><td>{{mountLabel(d.mountState)}}</td></tr>}
          @empty{<tr><td colspan="5" class="empty-state">No block devices reported.</td></tr>}
        </tbody></table></div>
      }
      <p class="muted">“No mount observed” means no direct or related mount was seen in this host namespace; it does not mean the device is empty, unused, or safe to format. Network and unsupported filesystems are listed without capacity probes.</p>
    }
  }
</section>`})
export class StorageComponent implements OnInit,OnDestroy {
  readonly snapshot=signal<StorageSnapshot|null>(null);
  readonly loading=signal(false);
  readonly error=signal('');
  private request?:Subscription;
  constructor(private readonly http:HttpClient){}
  ngOnInit(){this.refresh();}
  ngOnDestroy(){this.request?.unsubscribe();this.snapshot.set(null);}
  refresh(){
    if(this.loading())return;
    this.snapshot.set(null);this.error.set('');this.loading.set(true);
    this.request=this.http.get<StorageSnapshot>('/api/host/storage').pipe(timeout(7000),finalize(()=>this.loading.set(false))).subscribe({
      next:data=>{if(validSnapshot(data))this.snapshot.set(data);else this.error.set('Storage response unavailable or invalid. Refresh to retry.');},error:(e:unknown)=>this.error.set(e instanceof HttpErrorResponse&&e.status===401
        ?'Session expired. Sign in again to view storage.':e instanceof HttpErrorResponse&&e.status===429
        ?'Another storage read is in progress. Try refresh again.':'Storage information unavailable. Refresh to retry.')});
  }
  root(fs:Filesystem){return fs.mounts.some(m=>m.isSystemRoot);}
  bytes(n:number|null|undefined){if(n==null||!Number.isSafeInteger(n)||n<0)return 'Unavailable';if(n===0)return '0 B';const units=['B','KiB','MiB','GiB','TiB','PiB'];let value=n,i=0;while(value>=1024&&i<units.length-1){value/=1024;i++;}return `${value.toLocaleString(undefined,{maximumFractionDigits:2})} ${units[i]}`;}
  percent(n:number,total:number){return total>0?Math.max(0,Math.min(100,n/total*100)):0;}
  percentLabel(n:number,total:number){return this.percent(n,total).toFixed(1);}
  chartLabel(u:Usage){return `Used ${this.bytes(u.usedBytes)}, reserved ${this.bytes(u.reservedBytes)}, available ${this.bytes(u.availableBytes)}; total ${this.bytes(u.totalBytes)}`;}
  timestamp(value:string){const date=new Date(value);return Number.isFinite(date.getTime())?date.toLocaleString():'Unavailable';}
  mountLabel(state:string){return state==='direct'?'Directly mounted':state==='related'?'Related to mounted storage':state==='not-observed'?'No mount observed':'Unknown';}
  measurementMessage(state:string){return state==='not-visible'?'Capacity unavailable: host mount is not visible unambiguously to the protected API service.':state==='not-probed'?'Capacity unavailable: virtual, network or unsupported filesystem is not probed.':state==='budget-exhausted'?'Capacity unavailable: bounded sampling budget exhausted.':'Capacity unavailable: the read failed or timed out.';}
}
