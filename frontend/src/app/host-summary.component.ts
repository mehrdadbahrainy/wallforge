import { Component, input, ViewEncapsulation } from '@angular/core';
import { HostOverviewComponent } from './host-overview.component';

@Component({
  selector:'wf-host-summary',
  standalone:true,encapsulation:ViewEncapsulation.None,
  imports:[HostOverviewComponent],
  templateUrl:'./host-summary.component.html',styleUrl:'./host-summary.component.css'
})
export class HostSummaryComponent {
  readonly firewallStatus = input.required<string>();
  readonly ruleCount = input.required<number|string>();
  readonly userCount = input.required<number|string>();
  readonly role = input.required<string>();
  readonly mode = input.required<string>();
}
