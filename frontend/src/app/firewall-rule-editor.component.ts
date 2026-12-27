import { Component, computed, input, output } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { FirewallRule, RuleCapabilities, NativeProtocol, portless, protocolOptions, protocolLabel } from './firewall-rules-view';

@Component({selector:'wf-firewall-rule-editor',standalone:true,imports:[FormsModule],styles:['fieldset{border:0;padding:0;min-width:0;margin:0}'],template:`
<fieldset class="safe-apply-fields" [disabled]="busy()">
  <label>IP version<select aria-label="IP version" name="family" [ngModel]="rule().family" (ngModelChange)="family($event)"><option [ngValue]="4">IPv4</option><option [ngValue]="6">IPv6</option></select></label>
  <label>Action<select aria-label="Action" name="action" [ngModel]="rule().action" (ngModelChange)="change({action:$event})"><option value="allow">Allow</option><option value="deny">Deny</option><option value="reject">Reject</option></select></label>
  <label>Protocol<select aria-label="Protocol" name="protocol" [ngModel]="rule().protocol" (ngModelChange)="protocol($event)">@for(p of options();track p.protocol){<option [value]="p.protocol">{{protocolLabel(p.protocol)}}</option>}</select></label>
  <label>Source IP/CIDR<input name="source" [ngModel]="rule().source" (ngModelChange)="change({source:$event})" required maxlength="64"></label>
  <label>Destination IP/CIDR<input name="destination" [ngModel]="rule().destination" (ngModelChange)="change({destination:$event})" required maxlength="64"></label>
  @if(!portless(rule().protocol)){
    @if(rule().protocol==='any'){<label>Destination port<input name="portStart" type="number" min="1" max="65535" [ngModel]="rule().portStart" (ngModelChange)="change({portStart:$event,portEnd:$event})" required></label>}
    @else{<label>First port<input name="portStart" type="number" min="1" max="65535" [ngModel]="rule().portStart" (ngModelChange)="change({portStart:$event})" required></label>
          <label>Last port<input name="portEnd" type="number" min="1" max="65535" [ngModel]="rule().portEnd" (ngModelChange)="change({portEnd:$event})" required></label>}
  }
</fieldset>
@if(rule().protocol==='any'){<p class="muted text-small">Any matches TCP and UDP on this single destination port. For ranges select TCP or UDP explicitly.</p>}
@else if(portless(rule().protocol)){<p class="muted text-small">This IP protocol has no port selector. Review source, destination and action before applying.</p>}
@if(!capabilities()?.expandedAvailable){<p class="muted text-small">Only TCP and UDP selectors are available; installed UFW version: {{capabilities()?.observedUfwVersion??'unverified'}}. Expanded support requires qualified UFW {{capabilities()?.qualifiedUfwVersion??'0.36.2-6'}} and matching capability discovery.</p>}
@else{<p class="muted text-small">Qualified UFW {{capabilities()?.observedUfwVersion}} · inbound selectors only. SCTP and ICMP are not available in this phase.</p>}
`})
export class FirewallRuleEditorComponent {
 readonly rule=input.required<FirewallRule>();readonly capabilities=input<RuleCapabilities|undefined>();readonly busy=input(false);
 readonly changed=output<FirewallRule>();
 readonly portless=portless;readonly protocolLabel=protocolLabel;
 readonly options=computed(()=>protocolOptions(this.capabilities(),this.rule().family));
 change(patch:Partial<FirewallRule>):void{this.changed.emit({...this.rule(),...patch});}
 family(family:4|6):void{
   const any=family===4?'0.0.0.0/0':'::/0',r=this.rule();
   if(!protocolOptions(this.capabilities(),family).some(p=>p.protocol===r.protocol)){
     this.change({family,source:any,destination:any,protocol:'tcp',portStart:null,portEnd:null});
   }else this.change({family,source:any,destination:any});
 }
 protocol(protocol:NativeProtocol):void{
   if(!this.options().some(p=>p.protocol===protocol))return;
   const r=this.rule(),start=protocol==='any'&&r.portStart!==r.portEnd?null:r.portStart,end=protocol==='any'?start:r.portEnd;
   this.change(portless(protocol)?{protocol,portStart:null,portEnd:null}:{protocol,portStart:start,portEnd:end});
 }
}
