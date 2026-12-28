import { Component, computed, input, output, signal } from '@angular/core';
import {UfwStatusDetailsComponent} from './ufw-status-details.component';
import {UfwApplicationProfilesComponent} from './ufw-application-profiles.component';
import { FormsModule } from '@angular/forms';
import {ruleNumber,portless,rowActionAllowed,RuleRow,RuleSnapshot,RowOperation,profileInventoryBlocked} from './firewall-rules-view';
import {filterRules,protocolLabel,rowDirection,rowInterface,rowLinks} from './firewall-rule-presentation';
@Component({selector:'wf-firewall-rules-table',standalone:true,imports:[FormsModule,UfwApplicationProfilesComponent,UfwStatusDetailsComponent],templateUrl:'./firewall-rules-table.component.html',styleUrls:['./firewall-rules-table.component.css','./inventory-presentation.css']})
export class FirewallRulesTableComponent {
  readonly data=input<RuleSnapshot|null>(null);readonly raw=input<string[]>([]);readonly status=input('unknown');readonly loading=input(false);readonly error=input('');readonly readOnly=input(true);readonly locked=input(false);readonly editorActive=input(false);
  readonly refresh=output<void>();readonly add=output<Event>();readonly action=output<{row:RuleRow;operation:RowOperation;trigger:HTMLElement}>();
  readonly query=signal('');readonly family=signal('');readonly actionFilter=signal('');readonly state=signal('');readonly direction=signal('');readonly iface=signal('');readonly page=signal(0);readonly pageSize=25;readonly ruleNumber=ruleNumber;readonly protocolLabel=protocolLabel;readonly portless=portless;readonly rowDirection=rowDirection;readonly rowInterface=rowInterface;
  readonly all=computed(()=>this.data()?.rules??[]);readonly filtered=computed(()=>filterRules(this.all(),this.query(),this.family(),this.actionFilter(),this.state(),this.direction(),this.iface()));
  readonly interfaces=computed(()=>[...new Set(this.all().flatMap(rowLinks))].sort());
  readonly pages=computed(()=>Math.max(1,Math.ceil(this.filtered().length/this.pageSize)));readonly current=computed(()=>Math.min(this.page(),this.pages()-1));
  readonly visible=computed(()=>this.filtered().slice(this.current()*this.pageSize,(this.current()+1)*this.pageSize));
  readonly canAdd=computed(()=>!this.readOnly()&&!this.locked()&&this.status()==='active'&&!!this.data()&&!this.loading()&&!this.error()&&!profileInventoryBlocked(this.data()));
  changeFilter():void{this.page.set(0);}
  reset():void{this.query.set('');this.family.set('');this.actionFilter.set('');this.state.set('');this.direction.set('');this.iface.set('');this.page.set(0);}
  allowed(r:RuleRow,op:RowOperation):boolean{return this.canAdd()&&rowActionAllowed(r,op,this.data()?.toggleSupported===true);}
  choose(r:RuleRow,op:RowOperation,event:Event):void{if(this.allowed(r,op)&&event.currentTarget instanceof HTMLElement)this.action.emit({row:r,operation:op,trigger:event.currentTarget});}
}
