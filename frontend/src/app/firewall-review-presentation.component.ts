import {Component,input,output,effect,afterNextRender,Injector} from '@angular/core';
import {LifecycleReview,FirewallRule,isLifecycle,hasAnnotations,hasProfile} from './firewall-rules-view';
import {ruleDescription,annotationDescription,bindingsText} from './firewall-rule-presentation';

// Read-only exact review presentation. All confirm/rollback authorization,
// deadline, lifecycle validation and request handlers remain eager in parent.
@Component({selector:'wf-firewall-review-presentation',standalone:true,styles:[':host{display:contents}p{overflow-wrap:anywhere}'],template:`
@if(target();as r){<p class="muted">Target: {{ruleDescription(r)}}. The host verifies snapshot and row identity.</p>}
@if(review();as p){
 @if(isLifecycle(p.operation)){
  <p role="status"><strong>{{label()}} · order #{{p.logicalPosition}}</strong> · {{p.desiredTransition?.before}} → {{p.desiredTransition?.after}} @if(p.selectedRule;as r){@if(valid()){· {{ruleDescription(r)}}}}</p>
  @if(p.operation==='delete'){<p>Rule provisionally removed. Verify connectivity before confirming deletion or roll back.</p>}
  @if(p.operation==='rule-discard'){<p>Discard removes only the saved disabled rule; active UFW rules are unchanged.</p>}
  @if(!valid()){<p role="alert">Unverified lifecycle. Confirmation disabled; check status or roll back.</p>}
 }@else if(p.operation==='create'||p.operation==='update'||!valid()){
  @if(valid()&&p.resultRule){<p role="status"><strong>{{label()}}</strong> · {{ruleDescription(p.resultRule)}}</p>}
  @else{<p role="alert">Unverified pending rule. Check status or roll back.</p>}
 }
 @if(valid()&&hasProfile(p.selectedRule)&&p.operation==='update'){<p>Before: {{ruleDescription(p.selectedRule!)}}.</p>}
 @if(valid()&&hasAnnotations(p.selectedRule)&&p.operation==='update'){<p>Before: {{ruleDescription(p.selectedRule!)}}. After: {{annotationDescription(p.resultRule!)}}.</p>}
 <p class="text-small">Protected ports at apply: {{p.protectedPorts?.join(', ')||'Unavailable in journal; review snapshots.'}}{{valid()?bindingsText(p):''}}</p>
}
`})
export class FirewallReviewPresentationComponent {
 readonly target=input<FirewallRule|null>(null);readonly review=input<LifecycleReview|null>(null);readonly valid=input(false);readonly label=input('');
 readonly shown=output<LifecycleReview>();readonly ruleDescription=ruleDescription;readonly hasAnnotations=hasAnnotations;readonly annotationDescription=annotationDescription;readonly hasProfile=hasProfile;readonly isLifecycle=isLifecycle;readonly bindingsText=bindingsText;
 constructor(injector:Injector){effect(()=>{const p=this.review();if(p)afterNextRender(()=>this.shown.emit(p),{injector});});}
}
