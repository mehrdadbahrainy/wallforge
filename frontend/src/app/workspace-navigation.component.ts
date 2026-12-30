import {Component,input,output,ViewEncapsulation} from '@angular/core';
type View='overview'|'firewall'|'users'|'services'|'activity'|'storage';
// Presentation only: selection remains in AppComponent; backend and eager session/recovery gates are unchanged.
@Component({selector:'nav[wfWorkspaceNavigation]',standalone:true,encapsulation:ViewEncapsulation.None,styleUrl:'./workspace-navigation.component.css',templateUrl:'./workspace-navigation.component.html'})
export class WorkspaceNavigationComponent {
 readonly currentView=input.required<View>();
 readonly role=input<string>();
 readonly navigate=output<View>();
}
