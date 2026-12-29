import {Component,input} from '@angular/core';
// Identity/expiry display only. Sign-out, session renewal, warning, lock and
// authentication remain in the eager root component.
@Component({selector:'wf-account-presentation',standalone:true,styles:[':host{display:contents}.account-expiry{color:var(--subtle);font-size:.72rem;white-space:nowrap;font-variant-numeric:tabular-nums}.account-expiry.session-warning{color:var(--text);font-weight:650}'],template:`
 <span class="account-avatar" aria-hidden="true">{{name().slice(0,1).toUpperCase()}}</span>
 <div class="account-details"><strong class="account-name" [title]="name()">{{name()}}</strong><span class="account-role">{{role()==='admin'?'Administrator':'Viewer'}}</span><span class="account-expiry" [class.session-warning]="warning()" [title]="expires()">{{status()}}</span></div>
`})
export class AccountPresentationComponent{
 readonly name=input.required<string>();readonly role=input.required<string>();readonly warning=input(false);readonly expires=input.required<string>();readonly status=input.required<string>();
}
