import {Component,input,output} from '@angular/core';
import {FormsModule} from '@angular/forms';
import {FirewallRuleEditorComponent} from './firewall-rule-editor.component';
import {UfwProfileRulePickerComponent} from './ufw-profile-rule-picker.component';
import {FirewallRule,RuleCapabilities,ProfileProof,ProfileBinding,hasProfile} from './firewall-rules-view';
// Modal editor presentation may load on demand. Preview/apply/confirm/rollback
// handlers and validation stay eager in SafeApplyComponent.
@Component({selector:'wf-firewall-editor-presentation',standalone:true,imports:[FormsModule,FirewallRuleEditorComponent,UfwProfileRulePickerComponent],template:`
@if((operation()==='create'&&capabilities()?.applicationProfileSelectors)||hasProfile(selected())){
 <wf-profile-rule-picker [capability]="capabilities()?.applicationProfileSelectors" [rule]="rule()" [selected]="selected()" [allowSelect]="operation()==='create'||operation()==='update'" [busy]="busy()" (loaded)="profileLoaded.emit($event)" (chosen)="profileChosen.emit($event)"/>
}
<form (ngSubmit)="preview.emit()">
 @if(operation()==='create'||operation()==='update'){
  <wf-firewall-rule-editor [rule]="rule()" [capabilities]="capabilities()" [busy]="busy()" [editing]="operation()==='update'" (changed)="changed.emit($event)"/>
 }
 <div class="action-row"><button type="submit" class="button outline" [disabled]="busy()||!ready()">Preview change</button></div>
</form>
`})
export class FirewallEditorPresentationComponent{
 readonly rule=input.required<FirewallRule>();readonly capabilities=input<RuleCapabilities|undefined>();readonly selected=input<FirewallRule|null>(null);readonly operation=input.required<string>();readonly busy=input(false);readonly ready=input(false);
 readonly changed=output<FirewallRule>();readonly profileLoaded=output<ProfileProof|null>();readonly profileChosen=output<ProfileBinding|null>();readonly preview=output<void>();readonly hasProfile=hasProfile;
}
