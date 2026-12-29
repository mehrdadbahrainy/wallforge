import { Component, computed, input, output, signal, OnInit, effect } from '@angular/core';
import { FormsModule } from '@angular/forms';
import {FirewallRule,RuleCapabilities,NativeProtocol,portless,protocolOptions,hasPortSets,selectorText,HostDirection,RuleDirection,ruleDirection,ruleInterface,routeFamily,validRouteLink,LogMode,hasAnnotations,annotationScope,validComment,hasProfile} from './firewall-rules-view';
import {protocolLabel} from './firewall-rule-presentation';
import { parsePortSelector } from './firewall-port-input';

@Component({styleUrl:'./inventory-presentation.css',selector:'wf-firewall-rule-editor',standalone:true,imports:[FormsModule],styles:['fieldset{border:0;padding:0;min-width:0;margin:0}'],template:`
<fieldset class="safe-apply-fields" [disabled]="busy()">
  @if(directionAvailable()&&!profile()){
    <label>Direction<select aria-label="Direction" name="direction" [ngModel]="ruleDirection(rule())" (ngModelChange)="direction($event)"><option value="in">Incoming to this host</option><option value="out">Outgoing from this host</option>@if(routeAvailable()||routed()){<option value="route" [disabled]="!routeAvailable()||annotated()">Routed through this host (FORWARD)</option>}</select></label>
    @if(routed()){
    <label>Ingress interface<select aria-label="Ingress interface" name="inputInterface" [ngModel]="rule().inputInterface??''" (ngModelChange)="routeInterface('inputInterface',$event)" required><option value="">Choose ingress</option>@for(i of eligible();track i.index){<option [value]="i.name" [disabled]="rule().outputInterface===i.name">{{i.name}} (#{{i.index}})</option>}</select></label>
    <label>Egress interface<select aria-label="Egress interface" name="outputInterface" [ngModel]="rule().outputInterface??''" (ngModelChange)="routeInterface('outputInterface',$event)" required><option value="">Choose egress</option>@for(i of eligible();track i.index){<option [value]="i.name" [disabled]="rule().inputInterface===i.name">{{i.name}} (#{{i.index}})</option>}</select></label>
    }@else if(capabilities()?.directionSelectors?.interfaceAvailable){<label>Network interface<select aria-label="Network interface" name="networkInterface" [ngModel]="ruleInterface(rule())" (ngModelChange)="networkInterface($event)"><option [ngValue]="null">Any interface</option>@for(i of capabilities()?.directionSelectors?.interfaces??[];track i.index){<option [ngValue]="i.name">{{i.name}} (#{{i.index}})</option>}</select></label>}
  }
  <label>IP version<select aria-label="IP version" name="family" [disabled]="editing()" [ngModel]="rule().family" (ngModelChange)="family($event)"><option [ngValue]="4" [disabled]="routed()&&!familyReady(4)">IPv4</option><option [ngValue]="6" [disabled]="routed()&&!familyReady(6)">IPv6</option></select></label>
  <label>Action<select aria-label="Action" name="action" [ngModel]="rule().action" (ngModelChange)="change({action:$event})"><option value="allow">Allow</option><option value="deny">Deny</option><option value="reject">Reject</option></select></label>
  @if(profile()){<p class="muted">Protocol / destination port: {{rule().protocol.toUpperCase()}} {{rule().portStart}} (bound to selected profile)</p>}@else{<label>Protocol<select aria-label="Protocol" name="protocol" [ngModel]="rule().protocol" (ngModelChange)="protocol($event)">@for(p of options();track p.protocol){<option [value]="p.protocol">{{protocolLabel(p.protocol)}}</option>}</select></label>}
  <label>Source IP/CIDR<input name="source" [ngModel]="rule().source" (ngModelChange)="change({source:$event})" required maxlength="64"></label>
  <label>Destination IP/CIDR<input name="destination" [ngModel]="rule().destination" (ngModelChange)="change({destination:$event})" required maxlength="64"></label>
  @if(!profile()&&!portless(rule().protocol)){
    @if(rule().protocol==='any'){<label>Destination port<input name="portStart" type="number" min="1" max="65535" [ngModel]="rule().portStart" (ngModelChange)="change({portStart:$event,portEnd:$event})" required></label>}
    @else if(advanced()){
      <label>{{outbound()?'Source ports (required)':'Source ports (optional)'}}<input name="sourcePortsText" [attr.aria-label]="outbound()?'Source ports (required)':'Source ports (optional)'" [required]="outbound()" [ngModel]="sourceText()" (ngModelChange)="sourceText.set($event);updateSelectors()" maxlength="180" aria-describedby="source-port-guidance" [attr.aria-invalid]="sourceSelection().error?'true':null"><small id="source-port-guidance">{{sourceSelection().error||sourceSelection().units+' / 15 units · '+(outbound()?'required':'blank means any source port')}}</small></label>
      <label>Destination ports<input name="destinationPortsText" aria-label="Destination ports" [ngModel]="destinationText()" (ngModelChange)="destinationText.set($event);updateSelectors()" maxlength="180" required aria-describedby="destination-port-guidance" [attr.aria-invalid]="destinationSelection().error?'true':null"><small id="destination-port-guidance">{{destinationSelection().error||destinationSelection().units+' / 15 units · required'}}</small></label>
    }
    @else{<label>First port<input name="portStart" type="number" min="1" max="65535" [ngModel]="rule().portStart" (ngModelChange)="change({portStart:$event})" required></label>
          <label>Last port<input name="portEnd" type="number" min="1" max="65535" [ngModel]="rule().portEnd" (ngModelChange)="change({portEnd:$event})" required></label>}
  }
  @if(annotationScope(rule())&&capabilities()?.annotationSelectors?.available){
    <label>Per-rule logging<select aria-label="Per-rule logging" name="logMode" [ngModel]="rule().logMode??'none'" (ngModelChange)="annotation($event,rule().comment??null)"><option value="none">None</option><option value="log">Log (NEW only)</option><option value="log-all">Log-all (all matching)</option></select></label>
    <label>Comment (optional)<input name="comment" aria-label="Comment (optional)" [ngModel]="rule().comment??''" (ngModelChange)="annotation(rule().logMode??'none',$event||null)" maxlength="96" [attr.aria-invalid]="validComment(rule().comment??null)?null:'true'"><small>Plain NFC letters/numbers and spaces . , _ - : ( ); max 96 UTF-8 bytes. No reserved UFW keywords.</small></label>
    <p class="muted text-small">Comment is UFW metadata only. Log modes can increase kernel log volume and record packet metadata; stock limit 3/minute, burst 10. Only traffic reaching this rule is logged. Clear both fields explicitly before changing to routed or other protocols.</p>
  }@else if(!profile()&&capabilities()?.annotationSelectors){<p class="muted text-small">Per-rule annotations unavailable: qualified host TCP/UDP and live reload proof required. Routed annotations and LIMIT are not supported.</p>}
</fieldset>
@if(!profile()&&advancedAvailable()&&!outbound()){
  <div class="action-row"><button type="button" class="button outline compact" [disabled]="busy()" (click)="toggleAdvanced()">{{advanced()?'Use simple ports (clear selections)':'Use source and destination port lists'}}</button></div>
}
@if(!profile()&&advanced()){<p class="muted text-small">Enter numeric ports or inclusive ranges, for example 1000,2000:2005,3000. A range uses two units; maximum 15 units per selector. Destination ports are required. No named services or overlapping intervals.</p>}
@if(rule().protocol==='any'){<p class="muted text-small">Any matches TCP and UDP on this single destination port. For ranges select TCP or UDP explicitly.</p>}
@else if(portless(rule().protocol)){<p class="muted text-small">This IP protocol has no port selector. Review source, destination and action before applying.</p>}
@if(!capabilities()?.expandedAvailable){<p class="muted text-small">Only TCP and UDP selectors are available; installed UFW version: {{capabilities()?.observedUfwVersion??'unverified'}}. Expanded support requires a qualified UFW version and matching capability discovery.</p>}
@else{<p class="muted text-small">Qualified UFW {{capabilities()?.observedUfwVersion}} · {{directionAvailable()?'host incoming/outgoing rules':'inbound selectors only'}}. SCTP and ICMP are not available here. @if(capabilities()?.observedUfwVersion==='0.36.1-4ubuntu0.1'){VRRP is unavailable on this UFW version.}</p>}
@if(!profile()&&directionAvailable()&&!capabilities()?.directionSelectors?.interfaceAvailable){<p class="muted text-small">Specific interfaces could not be verified. Only any interface is available; refresh inventory to retry.</p>}
@if(routed()){<p role="status" class="notice warning">FORWARD traffic passes between existing distinct links. Choose explicit non-overlapping IP/CIDR networks and both bounded TCP/UDP port selectors. SSH and management ports on both sides are protected by the host. Existing forwarding and qualified UFW stock policy are read-only; no route, forwarding, interface or policy change.</p>}@else if(!profile()&&!routeAvailable()){<p class="muted text-small">Routed traffic unavailable for this IP family: two forwarding-enabled interfaces and qualified live UFW reload policy are required. No forwarding is enabled here.</p>}
@if(editing()){<p class="muted text-small">Changing IP family requires a separate delete and create.</p>}
@if(outbound()&&!routed()){<p role="status" class="notice warning">Outgoing rules can interrupt host connections or management replies. Choose explicit TCP or UDP and bounded source and destination ports; the host protects SSH and management on both sides. No default policy or routing change.</p>}

`})
export class FirewallRuleEditorComponent implements OnInit {
 readonly rule=input.required<FirewallRule>();readonly capabilities=input<RuleCapabilities|undefined>();readonly busy=input(false);readonly editing=input(false);
 readonly changed=output<FirewallRule>();
 readonly profile=computed(()=>hasProfile(this.rule()));readonly annotationScope=annotationScope;readonly validComment=validComment;readonly annotated=computed(()=>hasAnnotations(this.rule()));
 annotation(logMode:LogMode,comment:string|null):void{if(this.busy()||!this.capabilities()?.annotationSelectors?.available||!annotationScope(this.rule()))return;this.change({logMode,comment});}
 readonly portless=portless;readonly protocolLabel=protocolLabel;readonly ruleDirection=ruleDirection;readonly ruleInterface=ruleInterface;
 readonly directionAvailable=computed(()=>this.capabilities()?.directionSelectors?.available===true);
 readonly routed=computed(()=>ruleDirection(this.rule())==='route');
 readonly outbound=computed(()=>ruleDirection(this.rule())==='out'||this.routed());
 readonly eligible=computed(()=>routeFamily(this.capabilities(),this.rule().family)?.eligibleInterfaces??[]);
 readonly routeAvailable=computed(()=>this.eligible().length>=2);
 familyReady(f:4|6):boolean{return !!routeFamily(this.capabilities(),f);}
 readonly advanced=signal(false);readonly sourceText=signal('');readonly destinationText=signal('');
 readonly sourceSelection=computed(()=>parsePortSelector(this.sourceText(),!this.outbound()));
 readonly destinationSelection=computed(()=>parsePortSelector(this.destinationText(),false));
 readonly advancedAvailable=computed(()=>!this.profile()&&this.capabilities()?.portSelectors?.available===true&&['tcp','udp'].includes(this.rule().protocol));
 constructor(){effect(()=>{if(this.profile()){this.advanced.set(false);this.sourceText.set('');this.destinationText.set('');}});}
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
 readonly options=computed(()=>protocolOptions(this.capabilities(),this.rule().family).filter(p=>!this.outbound()&&!this.annotated()||p.protocol==='tcp'||p.protocol==='udp'));
 private scoped(r:FirewallRule,direction:HostDirection,iface:string|null):FirewallRule{
   const {direction:oldDirection,interface:oldInterface,inputInterface,outputInterface,...base}=r;return direction==='in'&&iface===null?base:{...base,direction,interface:iface};
 }
 direction(value:RuleDirection):void{
   if(this.busy()||this.profile()||!this.directionAvailable()||!['in','out','route'].includes(value)||value===ruleDirection(this.rule())||value==='route'&&(!this.routeAvailable()||this.annotated()))return;
   const r=this.rule(),iface=ruleInterface(r);
   if(value==='in'){this.changed.emit(this.scoped(r,value,iface));return;}
   if(value==='route'){
     this.advanced.set(true);this.sourceText.set('');this.destinationText.set('');
     this.changed.emit({...r,direction:'route',interface:null,inputInterface:'',outputInterface:'',source:'',destination:'',protocol:r.protocol==='udp'?'udp':'tcp',portStart:null,portEnd:null,sourcePorts:[],destinationPorts:[]});return;
   }
   const tcpUdp=r.protocol==='tcp'||r.protocol==='udp';
   this.advanced.set(true);this.sourceText.set('');this.destinationText.set('');
   this.changed.emit(this.scoped({...r,protocol:tcpUdp?r.protocol:'tcp',portStart:null,portEnd:null,sourcePorts:[],destinationPorts:[]},value,iface));
 }
 routeInterface(key:'inputInterface'|'outputInterface',value:string):void{
   if(this.busy()||!this.routed()||value&&(!validRouteLink(value)||!this.eligible().some(i=>i.name===value)||value===this.rule()[key==='inputInterface'?'outputInterface':'inputInterface']))return;
   this.change({[key]:value});
 }
 networkInterface(value:string|null):void{
   const d=this.capabilities()?.directionSelectors;
   if(this.busy()||this.profile()||this.routed()||!this.directionAvailable()||!d?.interfaceAvailable||value!==null&&!d.interfaces.some(i=>i.name===value))return;
   this.changed.emit(this.scoped(this.rule(),ruleDirection(this.rule()) as HostDirection,value));
 }

 change(patch:Partial<FirewallRule>):void{this.changed.emit({...this.rule(),...patch});}
 family(family:4|6):void{
   if(this.editing())return;
   if(this.profile()){this.change({family,source:'',destination:''});return;}
   const any=family===4?'0.0.0.0/0':'::/0',r=this.rule();
   if(this.routed()){if(this.familyReady(family)){this.change({family,source:'',destination:'',inputInterface:'',outputInterface:''});}return;}
   if(!protocolOptions(this.capabilities(),family).some(p=>p.protocol===r.protocol)){
     this.change({family,source:any,destination:any,protocol:'tcp',portStart:null,portEnd:null});
   }else this.change({family,source:any,destination:any});
 }
 protocol(protocol:NativeProtocol):void{
   if(this.profile()||!this.options().some(p=>p.protocol===protocol))return;
   if(this.advanced()&&(protocol==='tcp'||protocol==='udp')){this.change({protocol});return;}
   const advanced=this.advanced(),r=this.legacy();
   this.advanced.set(false);this.sourceText.set('');this.destinationText.set('');
   const start=advanced||protocol==='any'&&r.portStart!==r.portEnd?null:r.portStart,end=protocol==='any'||advanced?start:r.portEnd;
   this.changed.emit({...r,...(portless(protocol)?{protocol,portStart:null,portEnd:null}:{protocol,portStart:start,portEnd:end})});
 }
}
