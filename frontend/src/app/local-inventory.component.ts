import { Component, input } from '@angular/core';

interface LocalUser { userName:string; uid:number; gid:number; home:string; shell:string; systemAccount:boolean; }
interface LocalGroup { name:string; gid:number; members:string[]; }
interface LocalInventory { users:LocalUser[]; groups:LocalGroup[]; }

@Component({styleUrl:'./inventory-presentation.css',selector:'wf-local-inventory',standalone:true,template:`
<section class="panel"><h2>Local Linux accounts</h2><p class="section-caption">{{ inventory()?.users?.length ?? '—' }} reported accounts, including system accounts.</p><div class="table-wrap inventory-table" tabindex="0" role="region" aria-label="Local accounts table"><table>
            <thead><tr><th scope="col">User</th><th scope="col">UID</th><th scope="col">GID</th><th scope="col">Home</th><th scope="col">Shell</th><th scope="col">Type</th></tr></thead>
            <tbody>@for (user of inventory()?.users ?? []; track user.uid) {
              <tr><td><strong>{{ user.userName }}</strong></td><td>{{ user.uid }}</td><td>{{ user.gid }}</td><td class="mono">{{ user.home }}</td><td class="mono">{{ user.shell }}</td><td>{{ user.systemAccount ? 'System' : 'Human' }}</td></tr>
            } @empty {<tr><td class="empty-state" colspan="6">{{inventory() ? 'No local accounts reported.' : 'Account information unavailable.'}}</td></tr>}</tbody></table></div></section>
          <section class="panel"><h2>Local groups</h2><p class="section-caption">{{ inventory()?.groups?.length ?? '—' }} reported groups and explicit members.</p><div class="table-wrap inventory-table" tabindex="0" role="region" aria-label="Local groups table"><table>
            <thead><tr><th scope="col">Group</th><th scope="col">GID</th><th scope="col">Explicit members</th></tr></thead>
            <tbody>@for (group of inventory()?.groups ?? []; track group.gid) {
              <tr><td><strong>{{ group.name }}</strong></td><td>{{ group.gid }}</td><td>{{ group.members.join(', ') || '—' }}</td></tr>
            } @empty {<tr><td class="empty-state" colspan="3">{{inventory() ? 'No groups reported.' : 'Group information unavailable.'}}</td></tr>}</tbody></table></div></section>
`})
export class LocalInventoryComponent {
  readonly inventory=input<LocalInventory|null>(null);
}
