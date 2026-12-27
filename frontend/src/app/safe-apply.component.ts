import { Component, OnInit, OnDestroy, input, output, signal } from '@angular/core';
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
export class SafeApplyComponent implements OnInit, OnDestroy {
  readonly rules = input.required<string[]>();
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
  operation: 'create'|'update'|'delete' = 'create';
  index: number|null = null;
  rule: FirewallRule = emptyRule();
  private timer?: ReturnType<typeof setInterval>;
  private destroyed = false;
  private lastRefresh = 0;
  constructor(private readonly http:HttpClient) {}
  ngOnInit(): void {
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
      const result=await this.post<Preview>('preview',{operation:this.operation,index:this.operation==='create'?null:this.index,rule:this.operation==='delete'?null:this.rule});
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
