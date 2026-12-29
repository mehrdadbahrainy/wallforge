import { Component, OnInit, OnDestroy, signal } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { firstValueFrom, Subject, takeUntil } from 'rxjs';
import { ServiceReads, isAgentReadContention } from './service-reads';

interface DurableAudit {whenUtc:string;event:string;actor:string;changeId:string;}
@Component({styleUrl:'./inventory-presentation.css',selector:'wf-safe-apply-history',standalone:true,template:`
<section class="panel">
  <div class="section-toolbar">
    <h2>Persistent firewall audit</h2>
    <button type="button" class="button outline" (click)="refresh()" [disabled]="busy()">Refresh firewall audit</button>
  </div>
  <p class="muted">Root-owned bounded host records survive API and agent restart. Journal and local recovery logs may contain more detail.</p>
  @if(busy()){<p role="status" class="state-message">Reading firewall audit…</p>}
  @else if(error()){<p role="status" class="alert">{{error()}}</p>}
  @else {
    <div class="table-wrap sticky-table" tabindex="0" role="region" aria-label="Persistent firewall audit table">
      <table><thead><tr><th scope="col">UTC</th><th scope="col">Event</th><th scope="col">Actor</th><th scope="col">Changeset</th></tr></thead><tbody>
      @for(item of events();track $index){<tr><td class="mono">{{item.whenUtc}}</td><td>{{item.event}}</td><td>{{item.actor}}</td><td class="audit-id">{{item.changeId}}</td></tr>}
      @empty {<tr><td class="empty-state" colspan="4">No persistent firewall audit events reported.</td></tr>}
      </tbody></table>
    </div>
  }
</section>`})
export class SafeApplyHistoryComponent implements OnInit,OnDestroy {
  readonly events=signal<DurableAudit[]>([]);readonly error=signal('');readonly busy=signal(false);
  private destroyed=false;private readonly reads=new ServiceReads();private readonly stop=new Subject<void>();
  constructor(private readonly http:HttpClient){}
  ngOnInit():void{void this.refresh();}
  ngOnDestroy():void{this.destroyed=true;this.stop.next();this.stop.complete();}
  async refresh():Promise<void>{if(this.busy()||this.destroyed)return;this.busy.set(true);
    try{const response=await firstValueFrom(this.reads.read(()=>this.http.get<{events:DurableAudit[]}>('/api/host/firewall/changes/history')).pipe(takeUntil(this.stop)));if(!this.destroyed){this.events.set(response.events??[]);this.error.set('');}}
    catch(e){if(!this.destroyed){this.events.set([]);this.error.set(isAgentReadContention(e)?'Firewall audit is temporarily busy. Refresh firewall audit to retry.':'Persistent firewall audit unavailable in this environment.');}}
    finally{this.busy.set(false);}}
}
