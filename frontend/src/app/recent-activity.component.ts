import { Component, input } from '@angular/core';

interface RecentEvent { when:string; event:string; actor:string; }

@Component({styleUrl:'./inventory-presentation.css',selector:'wf-recent-activity',standalone:true,template:`
<section class="panel"><h2>Recent events <span class="chip">Memory only</span></h2>
            <p class="muted">These entries reset when the API restarts. For full events, review the server's journal.</p>
            <div class="table-wrap sticky-table" tabindex="0" role="region" aria-label="Recent events table"><table><thead><tr><th scope="col">Time (UTC)</th><th scope="col">Action</th><th scope="col">Actor</th></tr></thead>
            <tbody>@for (event of events(); track $index) {
              <tr><td class="mono">{{ event.when }}</td><td>{{ event.event }}</td><td>{{ event.actor }}</td></tr>
            } @empty {<tr><td class="empty-state" colspan="3">No recent events reported.</td></tr>}</tbody></table></div>
          </section>
`})
export class RecentActivityComponent {
  readonly events=input<RecentEvent[]>([]);
}
