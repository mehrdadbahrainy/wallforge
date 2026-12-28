import {Component,input,output,signal,computed,OnDestroy} from '@angular/core';
import {HttpClient} from '@angular/common/http';
import {Subscription} from 'rxjs';
import {SessionLifecycle} from './session-lifecycle';
import {parseProfileResponse} from './ufw-profile-catalogue';
import {FirewallRule,ProfileBinding,ProfileCapability,ProfileProof,hasProfile} from './firewall-rules-view';

// Lazy modal presentation. Read only the existing trusted A1 catalogue; no
// named query, arbitrary text, profile file edit or request body.
@Component({selector:'wf-profile-rule-picker',standalone:true,template:`
<section class="notice" aria-label="Native application profile selector">
 <p><strong>Native application profile (optional)</strong> · host incoming, any interface, one explicit TCP/UDP destination port. No profile definition is changed.</p>
 @if(!capability()?.available){<p role="status">Application profile rule capability unavailable; qualified catalogue and live preimage required. Refresh rules to retry.</p>}
 @else{
 <div class="action-row"><button type="button" class="button outline compact" [disabled]="busy()||loading()" (click)="load()">{{requested()?'Refresh eligible profiles':'Read eligible profiles'}}</button></div>
 @if(loading()){<p role="status">Reading trusted installed application profiles…</p>}
 @if(error()){<p role="alert" class="alert">{{error()}}</p>}
 @if(proof();as p){
  <p class="muted text-small">Verified catalogue: {{p.catalogSha256}} · {{p.bindings.length}} eligible single-port definitions.</p>
  @if(allowSelect()){
   <label>Installed profile<select aria-label="Installed profile" [disabled]="busy()" [value]="current()?.applicationProfile??''" (change)="choose($any($event.target).value)"><option value="" [disabled]="!!selected()">Choose a verified installed profile</option>@for(b of p.bindings;track b.applicationProfile){<option [value]="b.applicationProfile">{{b.applicationProfile}} · {{b.protocol.toUpperCase()}} {{b.portStart}}</option>}</select></label>
   @if(!selected()&&current()){<button type="button" class="button outline compact" [disabled]="busy()" (click)="chosen.emit(null)">Use numeric rule instead</button>}
  }
  @if(current();as r){<p>Selected native profile: {{r.applicationProfile}} · {{r.protocol.toUpperCase()}} {{r.portStart}}. Definition <span class="mono">{{r.profileDefinitionSha256}}</span> · source <span class="mono">{{r.profileSourceSha256}}</span>.</p>}
  @if(selected()&&!verifiedOriginal()){<p role="alert">Selected rule definition or numeric selector is no longer verified. No changes are allowed.</p>}
  @if(!p.bindings.length){<p role="status">No eligible single explicit numeric destination profiles. Broad, range, multi-component, implicit, protected and unavailable definitions are excluded.</p>}
 }
 <p class="muted text-small">Choose only a verified single-component definition. Selecting a profile for a new draft resets incompatible fields and requires explicit source and destination networks. Explicit IP family and source/destination networks are required. No source ports, routing, logging, comments, LIMIT, profile update or default change.</p>
 }
</section>
`,styles:['.notice .mono{overflow-wrap:anywhere}.notice p{margin:8px 0}.notice label{display:block}']})
export class UfwProfileRulePickerComponent implements OnDestroy {
 readonly capability=input<ProfileCapability|undefined>();readonly rule=input.required<FirewallRule>();readonly selected=input<FirewallRule|null>(null);readonly allowSelect=input(false);readonly busy=input(false);
 readonly loaded=output<ProfileProof|null>();readonly chosen=output<ProfileBinding|null>();
 readonly proof=signal<ProfileProof|null>(null);readonly loading=signal(false);readonly requested=signal(false);readonly error=signal('');
 readonly current=computed(()=>hasProfile(this.rule())?this.rule():null);
 readonly verifiedOriginal=computed(()=>{const r=this.selected();return !!r&&this.proof()?.bindings.some(b=>r.applicationProfile===b.applicationProfile&&r.profileDefinitionSha256===b.profileDefinitionSha256&&r.profileSourceSha256===b.profileSourceSha256&&r.protocol===b.protocol&&r.portStart===b.portStart&&r.portEnd===b.portEnd);});
 private subscription?:Subscription;private cancellation:Subscription;private destroyed=false;
 constructor(private readonly http:HttpClient,private readonly lifecycle:SessionLifecycle){
  this.cancellation=lifecycle.cancelled.subscribe(()=>{this.subscription?.unsubscribe();this.proof.set(null);this.loading.set(false);this.loaded.emit(null);});
 }
 ngOnDestroy():void{this.destroyed=true;this.subscription?.unsubscribe();this.cancellation.unsubscribe();this.proof.set(null);}
 load():void{
  const session=this.lifecycle.session(),cap=this.capability();
  if(this.busy()||this.loading()||this.destroyed||!this.lifecycle.verified()||session?.role!=='admin'||session.mode!=='native'&&session.mode!=='docker-writable-lab'||!cap?.available||!cap.catalogSha256)return;
  const mode=session.mode;this.loading.set(true);this.requested.set(true);this.error.set('');this.proof.set(null);this.loaded.emit(null);
  this.subscription=this.http.get('/api/host/firewall/application-profiles',{responseType:'text'}).subscribe({
   next:raw=>{if(this.destroyed||!this.lifecycle.verified()||this.lifecycle.session()?.instance!==session.instance)return;this.loading.set(false);
    const c=parseProfileResponse(raw,mode);
    if(!c?.available||c.catalogSha256!==cap.catalogSha256||this.capability()?.catalogSha256!==cap.catalogSha256||!this.capability()?.available){this.error.set('Application catalogue or firewall capability changed. Refresh rules before retrying.');return;}
    const bindings:ProfileBinding[]=c.items.flatMap(r=>{const x=r.numericExpansion?.[0],p=x?.ports[0];return r.available&&r.numericExpansion?.length===1&&x&&p&&!x.implicitProtocol&&x.ports.length===1&&p[0]===p[1]&&!c.protectedPorts.includes(p[0])?[{applicationProfile:r.name,profileDefinitionSha256:r.definitionSha256,profileSourceSha256:r.sourceSha256,protocol:x.protocol,portStart:p[0],portEnd:p[1]}]:[];});
    const proof={catalogSha256:c.catalogSha256!,protectedPorts:c.protectedPorts,bindings};this.proof.set(proof);this.loaded.emit(proof);
   },
   error:()=>{if(this.destroyed||this.lifecycle.session()?.instance!==session.instance)return;this.loading.set(false);this.error.set('Trusted application catalogue unavailable. Refresh rules before retrying.');}
  });
 }
 choose(name:string):void{const p=this.proof();if(this.busy()||!this.allowSelect()||!p||this.capability()?.catalogSha256!==p.catalogSha256)return;
  const binding=p.bindings.find(b=>b.applicationProfile===name);if(binding)this.chosen.emit(binding);}
}
