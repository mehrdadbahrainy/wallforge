import {Component,input,output} from '@angular/core';
import {FirewallRulesTableComponent} from './firewall-rules-table.component';
import {UfwStatusDetailsComponent} from './ufw-status-details.component';
import {UfwApplicationProfilesComponent} from './ufw-application-profiles.component';
import {RuleSnapshot,RuleRow,RowOperation} from './firewall-rules-view';
// Presentation siblings only; SafeApply owns busy, pending and all mutation guards.
@Component({selector:'wf-firewall-workspace',standalone:true,imports:[FirewallRulesTableComponent,UfwApplicationProfilesComponent,UfwStatusDetailsComponent],styles:[':host{display:contents}'],template:`
@if(showRules()){<wf-firewall-rules-table [data]="data()" [raw]="raw()" [status]="status()" [loading]="loading()" [error]="error()" [readOnly]="readOnly()" [locked]="locked()" [editorActive]="editorActive()" (refresh)="refresh.emit()" (add)="add.emit($event)" (action)="action.emit($event)"/>}
@if(!readOnly()){<wf-ufw-application-profiles #profiles [agentBusy]="agentBusy()" [peerBusy]="details.loading"/><wf-ufw-status-details #details [peerBusy]="profiles.loading" [context]="data()" [hostStatus]="status()" [locked]="locked()" [agentBusy]="agentBusy()"/>}
`})
export class FirewallWorkspaceComponent{
 readonly showRules=input(false);readonly agentBusy=input(true);readonly data=input<RuleSnapshot|null>(null);readonly raw=input<string[]>([]);readonly status=input('unknown');readonly loading=input(false);readonly error=input('');readonly readOnly=input(true);readonly locked=input(false);readonly editorActive=input(false);
 readonly refresh=output<void>();readonly add=output<Event>();readonly action=output<{row:RuleRow;operation:RowOperation;trigger:HTMLElement}>();
}
