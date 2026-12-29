import {Component,effect,input,OnDestroy,signal,untracked} from '@angular/core';
import {HttpClient} from '@angular/common/http';
import {Subscription} from 'rxjs';
import {SessionLifecycle,Session} from './session-lifecycle';
import {StatusDetails,parseStatusDetails,statusIssues} from './ufw-status-details';

@Component({selector:'wf-ufw-status-details',standalone:true,styleUrls:['./inventory-presentation.css','./ufw-status-details.component.css'],templateUrl:'./ufw-status-details.component.html'})
export class UfwStatusDetailsComponent implements OnDestroy {
 readonly agentBusy=input(false);readonly peerBusy=input<()=>boolean>(()=>false);readonly context=input<unknown>();readonly hostStatus=input('unknown');readonly locked=input(false);
 readonly result=signal<StatusDetails|null>(null);readonly loading=signal(false);readonly error=signal('');readonly requested=signal(false);
 readonly cooling=signal(false);readonly stale=signal(false);readonly checkedAt=signal('');readonly labels=statusIssues;
 private request?:Subscription;private cooldownTimer?:ReturnType<typeof setTimeout>;private staleTimer?:ReturnType<typeof setTimeout>;private destroyed=false;
 private readonly cancellation:Subscription;
 constructor(private readonly http:HttpClient,private readonly lifecycle:SessionLifecycle){
  this.cancellation=lifecycle.cancelled.subscribe(()=>this.clear());
  effect(()=>{this.context();this.hostStatus();this.locked();untracked(()=>{if(this.result()||this.loading())this.stale.set(true);});});
 }
 private clear():void{this.request?.unsubscribe();this.result.set(null);this.loading.set(false);this.checkedAt.set('');this.stale.set(false);clearTimeout(this.staleTimer);}
 ngOnDestroy():void{this.destroyed=true;this.clear();this.cancellation.unsubscribe();clearTimeout(this.cooldownTimer);}
 private current(session:Session):boolean{const s=this.lifecycle.session();return !this.destroyed&&this.lifecycle.verified()&&s?.instance===session.instance&&s.role==='admin'&&s.mode===session.mode;}
 private cooldown():void{this.cooling.set(true);clearTimeout(this.cooldownTimer);this.cooldownTimer=setTimeout(()=>this.cooling.set(false),3100);}
 load():void{
  const session=this.lifecycle.session();
  if(this.agentBusy()||this.peerBusy()()||this.loading()||this.cooling()||!session||!this.current(session)||session.mode!=='native'&&session.mode!=='docker-writable-lab')return;
  this.clear();this.requested.set(true);this.error.set('');this.loading.set(true);
  this.request=this.http.get('/api/host/firewall/status-details',{responseType:'text'}).subscribe({
   next:raw=>{if(!this.current(session))return;const value=parseStatusDetails(raw);this.loading.set(false);this.cooldown();this.result.set(value);
    if(!value){this.error.set('Unverified or oversized status details response. Refresh after the cooldown.');return;}
    this.checkedAt.set(new Date().toISOString());this.staleTimer=setTimeout(()=>this.stale.set(true),30000);
   },
   error:()=>{if(!this.current(session))return;this.loading.set(false);this.cooldown();this.error.set('Status details unavailable or busy. Wait before refreshing.');}
  });
 }
}
