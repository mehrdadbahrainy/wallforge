import {Component,computed,input,OnDestroy,signal} from '@angular/core';
import {HttpClient,HttpErrorResponse} from '@angular/common/http';
import {FormsModule} from '@angular/forms';
import {Subscription} from 'rxjs';
import {ProfileCatalogue,ProfileRow,parseProfileResponse,profileReasonLabels} from './ufw-profile-catalogue';
import {SessionLifecycle} from './session-lifecycle';
import {selectorText} from './firewall-rules-view';

const isAgentBusy=(e:unknown):boolean=>{
 if(!(e instanceof HttpErrorResponse)||e.status!==409||typeof e.error!=='string'||e.error.length>2048)return false;
 try{return JSON.parse(e.error)?.error==='Another firewall request is in progress.';}catch{return false;}
};

@Component({selector:'wf-ufw-application-profiles',standalone:true,imports:[FormsModule],styleUrls:['./inventory-presentation.css','./ufw-application-profiles.component.css'],templateUrl:'./ufw-application-profiles.component.html'})
export class UfwApplicationProfilesComponent implements OnDestroy {
 readonly agentBusy=input(false);readonly peerBusy=input<()=>boolean>(()=>false);
 readonly result=signal<ProfileCatalogue|null>(null);
 readonly loading=signal(false);readonly error=signal('');readonly requested=signal(false);
 readonly query=signal('');readonly state=signal('');readonly page=signal(0);
 readonly filtered=computed(()=>{const q=this.query().trim().toLowerCase();return (this.result()?.items??[]).filter(r=>(!q||[r.name,r.title,r.description,r.sourceFile,r.declaredPorts,...r.reasons.map(x=>profileReasonLabels[x])].join(' ').toLowerCase().includes(q))&&(!this.state()||(this.state()==='verified'?r.available:!r.available)));});
 readonly pages=computed(()=>Math.max(1,Math.ceil(this.filtered().length/20)));
 readonly current=computed(()=>Math.min(this.page(),this.pages()-1));
 readonly visible=computed(()=>this.filtered().slice(this.current()*20,(this.current()+1)*20));
 readonly label=(code:string)=>profileReasonLabels[code];readonly selectorText=selectorText;
 readonly rowKey=(r:ProfileRow)=>r.name+'\0'+r.sourceFile;
 private request?:Subscription;private destroyed=false;
 constructor(private readonly http:HttpClient,private readonly lifecycle:SessionLifecycle){}
 ngOnDestroy():void{this.destroyed=true;this.request?.unsubscribe();this.result.set(null);this.query.set('');this.state.set('');}
 load():void{
  const session=this.lifecycle.session();
  if(this.agentBusy()||this.peerBusy()()||this.loading()||this.destroyed||!this.lifecycle.verified()||session?.role!=='admin'||session.mode!=='native'&&session.mode!=='docker-writable-lab')return;
  const mode=session.mode;
  this.loading.set(true);this.error.set('');this.result.set(null);this.requested.set(true);this.page.set(0);
  // Fixed endpoint and no query/body/automatic refresh; no raw values cached or shown.
  this.request=this.http.get('/api/host/firewall/application-profiles',{responseType:'text'}).subscribe({
    next:raw=>{if(this.destroyed||this.lifecycle.session()?.instance!==session.instance)return;const value=parseProfileResponse(raw,mode);this.result.set(value);this.loading.set(false);if(!value)this.error.set('Unverified or oversized application profile response. Browse again to retry.');},
    error:(e:unknown)=>{if(this.destroyed||this.lifecycle.session()?.instance!==session.instance)return;this.loading.set(false);this.result.set(null);this.error.set(isAgentBusy(e)?'Another firewall request is in progress. Browse again when it finishes.':'Local application profile catalogue unavailable. Browse again to retry.');}
  });
 }
}
