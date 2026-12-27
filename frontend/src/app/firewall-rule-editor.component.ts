import { Component, computed, input, output, signal, OnInit } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { FirewallRule, RuleCapabilities, NativeProtocol, portless, protocolOptions, protocolLabel, hasPortSets, selectorText, HostDirection, ruleDirection, ruleInterface } from './firewall-rules-view';
import { parsePortSelector } from './firewall-port-input';

@Component({selector:'wf-firewall-rule-editor',standalone:true,imports:[FormsModule],styles:['fieldset{border:0;padding:0;min-width:0;margin:0}'],template:`
<fieldset class="safe-apply-fields" [disabled]="busy()">
  @if(directionAvailable()){
    <label>Direction<select aria-label="Direction" name="direction" [ngModel]="ruleDirection(rule())" (ngModelChange)="direction($event)"><option value="in">Incoming to this host</option><option value="out">Outgoing from this host</option></select></label>
    @if(capabilities()?.directionSelectors?.interfaceAvailable){<label>Network interface<select aria-label="Network interface" name="networkInterface" [ngModel]="ruleInterface(rule())" (ngModelChange)="networkInterface($event)"><option [ngValue]="null">Any interface</option>@for(i of capabilities()?.directionSelectors?.interfaces??[];track i.index){<option [ngValue]="i.name">{{i.name}} (#{{i.index}})</option>}</select></label>}
  }
  <label>IP version<select aria-label="IP version" name="family" [ngModel]="rule().family" (ngModelChange)="family($event)"><option [ngValue]="4">IPv4</option><option [ngValue]="6">IPv6</option></select></label>
  <label>Action<select aria-label="Action" name="action" [ngModel]="rule().action" (ngModelChange)="change({action:$event})"><option value="allow">Allow</option><option value="deny">Deny</option><option value="reject">Reject</option></select></label>
  <label>Protocol<select aria-label="Protocol" name="protocol" [ngModel]="rule().protocol" (ngModelChange)="protocol($event)">@for(p of options();track p.protocol){<option [value]="p.protocol">{{protocolLabel(p.protocol)}}</option>}</select></label>
  <label>Source IP/CIDR<input name="source" [ngModel]="rule().source" (ngModelChange)="change({source:$event})" required maxlength="64"></label>
  <label>Destination IP/CIDR<input name="destination" [ngModel]="rule().destination" (ngModelChange)="change({destination:$event})" required maxlength="64"></label>
  @if(!portless(rule().protocol)){
    @if(rule().protocol==='any'){<label>Destination port<input name="portStart" type="number" min="1" max="65535" [ngModel]="rule().portStart" (ngModelChange)="change({portStart:$event,portEnd:$event})" required></label>}
    @else if(advanced()){
      <label>{{outbound()?'Source ports (required)':'Source ports (optional)'}}<input name="sourcePortsText" [attr.aria-label]="outbound()?'Source ports (required)':'Source ports (optional)'" [required]="outbound()" [ngModel]="sourceText()" (ngModelChange)="sourceText.set($event);updateSelectors()" maxlength="180" aria-describedby="source-port-guidance" [attr.aria-invalid]="sourceSelection().error?'true':null"><small id="source-port-guidance">{{sourceSelection().error||sourceSelection().units+' / 15 units · '+(outbound()?'required':'blank means any source port')}}</small></label>
      <label>Destination ports<input name="destinationPortsText" aria-label="Destination ports" [ngModel]="destinationText()" (ngModelChange)="destinationText.set($event);updateSelectors()" maxlength="180" required aria-describedby="destination-port-guidance" [attr.aria-invalid]="destinationSelection().error?'true':null"><small id="destination-port-guidance">{{destinationSelection().error||destinationSelection().units+' / 15 units · required'}}</small></label>
    }
    @else{<label>First port<input name="portStart" type="number" min="1" max="65535" [ngModel]="rule().portStart" (ngModelChange)="change({portStart:$event})" required></label>
          <label>Last port<input name="portEnd" type="number" min="1" max="65535" [ngModel]="rule().portEnd" (ngModelChange)="change({portEnd:$event})" required></label>}
  }
</fieldset>
@if(advancedAvailable()&&!outbound()){
  <div class="action-row"><button type="button" class="button outline compact" [disabled]="busy()" (click)="toggleAdvanced()">{{advanced()?'Use simple ports (clear selections)':'Use source and destination port lists'}}</button></div>
}
@if(advanced()){<p class="muted text-small">Enter numeric ports or inclusive ranges, for example 1000,2000:2005,3000. A range uses two units; maximum 15 units per selector. Destination ports are required. No named services or overlapping intervals.</p>}
@if(rule().protocol==='any'){<p class="muted text-small">Any matches TCP and UDP on this single destination port. For ranges select TCP or UDP explicitly.</p>}
@else if(portless(rule().protocol)){<p class="muted text-small">This IP protocol has no port selector. Review source, destination and action before applying.</p>}
@if(!capabilities()?.expandedAvailable){<p class="muted text-small">Only TCP and UDP selectors are available; installed UFW version: {{capabilities()?.observedUfwVersion??'unverified'}}. Expanded support requires qualified UFW {{capabilities()?.qualifiedUfwVersion??'0.36.2-6'}} and matching capability discovery.</p>}
@else{<p class="muted text-small">Qualified UFW {{capabilities()?.observedUfwVersion}} · {{directionAvailable()?'host incoming/outgoing rules only':'inbound selectors only'}}. Routed traffic, SCTP and ICMP are not available here.</p>}
@if(directionAvailable()&&!capabilities()?.directionSelectors?.interfaceAvailable){<p class="muted text-small">Specific interfaces could not be verified. Only any interface is available; refresh inventory to retry.</p>}
@if(outbound()){<p role="status" class="notice warning">Outgoing rules can interrupt host connections or management replies. Choose explicit TCP or UDP and bounded source and destination ports; the host protects SSH and management on both sides. No default policy or routing change.</p>}

`})
export class FirewallRuleEditorComponent implements OnInit {
 readonly rule=input.required<FirewallRule>();readonly capabilities=input<RuleCapabilities|undefined>();readonly busy=input(false);
 readonly changed=output<FirewallRule>();
 readonly portless=portless;readonly protocolLabel=protocolLabel;readonly ruleDirection=ruleDirection;readonly ruleInterface=ruleInterface;
 readonly directionAvailable=computed(()=>this.capabilities()?.directionSelectors?.available===true);
 readonly outbound=computed(()=>ruleDirection(this.rule())==='out');
 readonly advanced=signal(false);readonly sourceText=signal('');readonly destinationText=signal('');
 readonly sourceSelection=computed(()=>parsePortSelector(this.sourceText(),!this.outbound()));
 readonly destinationSelection=computed(()=>parsePortSelector(this.destinationText(),false));
 readonly advancedAvailable=computed(()=>this.capabilities()?.portSelectors?.available===true&&['tcp','udp'].includes(this.rule().protocol));
 ngOnInit():void{
   if(hasPortSets(this.rule())||this.outbound()){this.advanced.set(true);this.sourceText.set(this.rule().sourcePorts?.length?selectorText(this.rule().sourcePorts!):'');this.destinationText.set(this.rule().destinationPorts?.length?selectorText(this.rule().destinationPorts!):'');}
 }
 private legacy():FirewallRule{const {sourcePorts,destinationPorts,...rule}=this.rule();return rule;}
 toggleAdvanced():void{
   if(!this.advancedAvailable()||this.busy()||this.outbound())return;
   if(this.advanced()){this.advanced.set(false);this.sourceText.set('');this.destinationText.set('');this.changed.emit({...this.legacy(),portStart:null,portEnd:null});return;}
   const r=this.rule();this.sourceText.set('');this.destinationText.set(r.portStart!==null&&r.portEnd!==null?selectorText([[r.portStart,r.portEnd]]):'');this.advanced.set(true);this.updateSelectors();
 }
 updateSelectors():void{
   if(!this.advanced()||!this.advancedAvailable())return;
   const source=this.sourceSelection().ports,destination=this.destinationSelection().ports;
   const rule=this.legacy();
   if(source&&destination?.length){
     if(!this.outbound()&&!source.length&&destination.length===1){const [portStart,portEnd]=destination[0];this.changed.emit({...rule,portStart,portEnd});}
     else this.changed.emit({...rule,portStart:null,portEnd:null,sourcePorts:source,destinationPorts:destination});
   }else this.changed.emit({...rule,portStart:null,portEnd:null,sourcePorts:[],destinationPorts:[]});
 }
 readonly options=computed(()=>protocolOptions(this.capabilities(),this.rule().family).filter(p=>!this.outbound()||p.protocol==='tcp'||p.protocol==='udp'));
 private scoped(r:FirewallRule,direction:HostDirection,iface:string|null):FirewallRule{
   const {direction:oldDirection,interface:oldInterface,...base}=r;return direction==='in'&&iface===null?base:{...base,direction,interface:iface};
 }
 direction(value:HostDirection):void{
   if(this.busy()||!this.directionAvailable()||!['in','out'].includes(value)||value===ruleDirection(this.rule()))return;
   const r=this.rule(),iface=ruleInterface(r);
   if(value==='in'){this.changed.emit(this.scoped(r,value,iface));return;}
   const tcpUdp=r.protocol==='tcp'||r.protocol==='udp';
   this.advanced.set(true);this.sourceText.set('');this.destinationText.set('');
   this.changed.emit(this.scoped({...r,protocol:tcpUdp?r.protocol:'tcp',portStart:null,portEnd:null,sourcePorts:[],destinationPorts:[]},value,iface));
 }
 networkInterface(value:string|null):void{
   const d=this.capabilities()?.directionSelectors;
   if(this.busy()||!this.directionAvailable()||!d?.interfaceAvailable||value!==null&&!d.interfaces.some(i=>i.name===value))return;
   this.changed.emit(this.scoped(this.rule(),ruleDirection(this.rule()),value));
 }

 change(patch:Partial<FirewallRule>):void{this.changed.emit({...this.rule(),...patch});}
 family(family:4|6):void{
   const any=family===4?'0.0.0.0/0':'::/0',r=this.rule();
   if(!protocolOptions(this.capabilities(),family).some(p=>p.protocol===r.protocol)){
     this.change({family,source:any,destination:any,protocol:'tcp',portStart:null,portEnd:null});
   }else this.change({family,source:any,destination:any});
 }
 protocol(protocol:NativeProtocol):void{
   if(!this.options().some(p=>p.protocol===protocol))return;
   if(this.advanced()&&(protocol==='tcp'||protocol==='udp')){this.change({protocol});return;}
   const advanced=this.advanced(),r=this.legacy();
   this.advanced.set(false);this.sourceText.set('');this.destinationText.set('');
   const start=advanced||protocol==='any'&&r.portStart!==r.portEnd?null:r.portStart,end=protocol==='any'||advanced?start:r.portEnd;
   this.changed.emit({...r,...(portless(protocol)?{protocol,portStart:null,portEnd:null}:{protocol,portStart:start,portEnd:end})});
 }
}
