import {Component,computed,input,ViewEncapsulation} from '@angular/core';
import {snapshotChanges} from './firewall-rules-view';
// Noncritical read-only diagnostics: the parent retains eager pending controls and validation.
@Component({selector:'wf-firewall-snapshot-details',standalone:true,encapsulation:ViewEncapsulation.None,styleUrls:['./firewall-snapshot-details.component.css','./inventory-presentation.css'],template:`<details class="pending-snapshot"><summary>Review changes and exact before/after snapshots</summary><p class="text-small muted">Textual changes exclude displayed numbering only; rule order can matter. Full exact snapshots follow.</p><div class="pending-diff"><div><h4>Removed text</h4>@for(line of changes().removed;track $index){<div class="rule">{{line}}</div>}@empty{<p class="muted">None</p>}</div><div><h4>Added text</h4>@for(line of changes().added;track $index){<div class="rule">{{line}}</div>}@empty{<p class="muted">None</p>}</div></div><div class="pending-diff"><div><h4>Before (exact)</h4>@for(line of before();track $index){<div class="rule">{{line}}</div>}</div><div><h4>After (exact)</h4>@for(line of after();track $index){<div class="rule">{{line}}</div>}</div></div></details>`})
export class FirewallSnapshotDetailsComponent{
 readonly before=input.required<string[]>();readonly after=input.required<string[]>();
 readonly changes=computed(()=>snapshotChanges(this.before(),this.after()));
}
