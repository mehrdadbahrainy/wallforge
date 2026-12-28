import { Component, input } from '@angular/core';
import { HostOverviewComponent } from './host-overview.component';

@Component({
  selector:'wf-host-summary',
  standalone:true,
  imports:[HostOverviewComponent],
  templateUrl:'./host-summary.component.html'
})
export class HostSummaryComponent {
  readonly firewallStatus = input.required<string>();
  readonly ruleCount = input.required<number|string>();
  readonly userCount = input.required<number|string>();
  readonly role = input.required<string>();
  readonly mode = input.required<string>();
}
