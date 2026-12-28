import {Component,input,ViewEncapsulation} from '@angular/core';
@Component({selector:'div[wfPageHeading]',standalone:true,encapsulation:ViewEncapsulation.None,templateUrl:'./page-heading.component.html',styleUrl:'./page-heading.component.css'})
export class PageHeadingComponent {
 readonly currentView=input.required<string>();
 readonly mode=input<string>();
}
