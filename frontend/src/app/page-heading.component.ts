import {Component,input} from '@angular/core';
@Component({selector:'div[wfPageHeading]',standalone:true,templateUrl:'./page-heading.component.html',styleUrl:'./page-heading.component.css'})
export class PageHeadingComponent {
 readonly currentView=input.required<string>();
 readonly mode=input<string>();
}
