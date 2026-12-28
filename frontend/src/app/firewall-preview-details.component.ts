import {Component,input,output,afterNextRender} from '@angular/core';
import {LifecycleReview,FirewallRule,isLifecycle,hasAnnotations,hasProfile} from './firewall-rules-view';
import {ruleDescription,annotationDescription,bindingsText} from './firewall-rule-presentation';
interface Review extends LifecycleReview {changeId:string;before:string|null;after:FirewallRule|null;protectedPorts:number[];warning:string;}
@Component({selector:'wf-firewall-preview-details',standalone:true,template:`@let plan=review();
        @if(isLifecycle(plan.operation)){<p><strong>Order #{{plan.logicalPosition}} · {{plan.desiredTransition?.before}} → {{plan.desiredTransition?.after}}</strong> @if(plan.selectedRule;as r){· {{ruleDescription(r)}}}</p>@if(plan.operation==='delete'){<p>Deleting this exact rule removes its active enforcement. Order and default policy can change access. Rollback restores it until confirmed.</p>}@if(plan.operation==='rule-discard'){<p>Discard removes only the saved disabled rule; active UFW rules are unchanged.</p>}}
        @if(hasAnnotations(plan.selectedRule)||hasAnnotations(plan.after)){<p>Annotations: @if(plan.selectedRule){Before {{annotationDescription(plan.selectedRule)}}.} @if(plan.after){After {{annotationDescription(plan.after)}}.} Comment is metadata only; per-rule logging may increase kernel log volume (3/minute, burst 10).</p>}
        @if(hasProfile(plan.selectedRule)&&plan.operation==='update'){<p>Before profile: {{ruleDescription(plan.selectedRule!)}}</p>}
        @if(plan.before){<p>Before (host): {{plan.before}}</p>}
        @if(plan.after;as r){<p>After: {{ruleDescription(r)}}</p>}
        <p>Protected ports: {{plan.protectedPorts.join(', ')}}. {{plan.warning}}{{bindingsText(plan)}}</p>
`})
export class FirewallPreviewDetailsComponent{
 readonly review=input.required<Review>({alias:'plan'});readonly shown=output<string>();readonly isLifecycle=isLifecycle;readonly ruleDescription=ruleDescription;readonly hasAnnotations=hasAnnotations;readonly hasProfile=hasProfile;readonly annotationDescription=annotationDescription;readonly bindingsText=bindingsText;
 constructor(){afterNextRender(()=>this.shown.emit(this.review().changeId));}
}
