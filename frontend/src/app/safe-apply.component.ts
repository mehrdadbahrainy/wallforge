import { AfterViewChecked, Component, ElementRef, OnInit, OnDestroy, OnChanges, SimpleChanges, ViewChild, computed, input, output, signal } from '@angular/core';
import { HttpClient, HttpErrorResponse } from '@angular/common/http';
import { FormsModule } from '@angular/forms';
import { firstValueFrom } from 'rxjs';
import {FirewallReviewPresentationComponent} from './firewall-review-presentation.component';
import {FirewallEditorPresentationComponent} from './firewall-editor-presentation.component';
import {FirewallPreviewDetailsComponent} from './firewall-preview-details.component';
import { FirewallRulesTableComponent } from './firewall-rules-table.component';
import { FirewallSnapshotDetailsComponent } from './firewall-snapshot-details.component';
import { FirewallRule, RuleSnapshot, RuleRow, RowOperation, rowActionAllowed, ruleNumber, isLifecycle, validLifecycle, sameRule, LifecycleReview, editableRule, samePortSelectors, sameScope, bindingKey, sameRouteNetworks, sameAnnotations, hasAnnotations, ProfileBinding, ProfileProof, hasProfile, sameProfile, profileReview, profileProofMatches, profileInventoryBlocked, exactProtected, sensitiveRule } from './firewall-rules-view';
export type { FirewallRule } from './firewall-rules-view';
type Operation='create'|'update'|'delete'|'enable'|'disable'|'rule-enable'|'rule-disable'|'rule-discard';
interface Preview extends LifecycleReview { changeId: string; operation: string; before: string | null; after: FirewallRule | null;
  expiresIn: number; rollbackSeconds: number; protectedPorts: number[]; warning: string; }
interface Pending extends LifecycleReview { pending: boolean; changeId?: string; actor?: string; deadlineUtc?: number; before?: string[]; after?: string[]; protectedPorts?: number[]; }
const emptyRule = (): FirewallRule => ({ family:4, action:'allow', protocol:'tcp', source:'0.0.0.0/0', destination:'0.0.0.0/0', portStart:443, portEnd:443 });
// A mismatched apply response cannot become confirmable by rereading a stripped journal.
// Keep recovery-only status across view destruction until the host reports no pending change.
let recoveryOnly=false,sensitiveExpected=false;
const recoveryKey='wf-recovery-only';
function storeMarker(value:boolean):boolean{try{const v=value?'1':'0';sessionStorage.setItem(recoveryKey,v);return sessionStorage.getItem(recoveryKey)===v;}catch{return false;}}
function recoveryFlag(value:boolean,deny=value):void{sensitiveExpected=value;recoveryOnly=!storeMarker(value)&&value||deny;}
try{sensitiveExpected=sessionStorage.getItem(recoveryKey)==='1';recoveryOnly=!storeMarker(sensitiveExpected)||sensitiveExpected;}catch{recoveryOnly=true;}
const sensitiveReview=(p:LifecycleReview)=>sensitiveRule(p.selectedRule)||sensitiveRule(p.resultRule);
function exactJournal(a:LifecycleReview,result:FirewallRule|null|undefined,b:LifecycleReview):boolean{
 return validLifecycle(b)&&bindingKey(a)===bindingKey(b)&&(!(profileReview(a)||hasProfile(result)||profileReview(b))||exactProtected(a.protectedPorts,b.protectedPorts))&&a.operation===b.operation&&a.logicalPosition===b.logicalPosition&&(a.selectedRule?sameRule(a.selectedRule,b.selectedRule):b.selectedRule===null)&&(result?sameRule(result,b.resultRule):b.resultRule===null);
}
const rowOps:Operation[]=['update','delete','rule-enable','rule-disable','rule-discard'];
@Component({selector:'wf-safe-apply',standalone:true,imports:[FormsModule,FirewallRulesTableComponent,FirewallSnapshotDetailsComponent,FirewallPreviewDetailsComponent,FirewallEditorPresentationComponent,FirewallReviewPresentationComponent],templateUrl:'./safe-apply.component.html',styleUrl:'./safe-apply.component.css'})
export class SafeApplyComponent implements OnInit, OnDestroy, OnChanges, AfterViewChecked {
  readonly rules = input.required<string[]>();readonly firewallState=input('active');readonly firewallAvailable=input(true);readonly firewallError=input<string|null>(null);
  readonly token=input.required<string>();readonly actor=input.required<string>();readonly deploymentMode=input('native');readonly readOnly=input(false);readonly changed=output<void>();
  readonly reviewShown=signal('');readonly preview=signal<Preview|null>(null);readonly pending=signal<Pending|null>(null);readonly busy=signal(false);readonly error=signal('');readonly now=signal(Date.now());
  readonly modalVisible=signal(false);readonly resolution=signal('');readonly acknowledged=signal(false);readonly verified=signal(false);readonly available=signal(false);readonly rows=signal<RuleSnapshot|null>(null);readonly rowsLoading=signal(false);readonly rowsError=signal('');
  readonly editorOpen=signal(false);readonly selected=signal<RuleRow|null>(null);readonly selectedSnapshot=signal<string|null>(null);readonly previewDeadline=signal(0);
  readonly profileProof=signal<ProfileProof|null>(null);readonly hasProfile=hasProfile;readonly hasAnnotations=hasAnnotations;readonly ruleNumber=ruleNumber;readonly validLifecycle=(p:LifecycleReview)=>validLifecycle(p)&&(!profileReview(p)||this.deploymentMode()!=='docker-writable-lab'||p.protectedPorts?.includes(5444)===true);readonly pendingPresented=signal<LifecycleReview|null>(null);
  readonly globalBlocked=computed(()=>this.firewallState()==='active'&&(!this.rows()||!!this.rowsError())?'Verified rule inventory required before changing UFW.':this.rows()?.rules.some(r=>hasProfile(r.rule)||!r.rule&&!!this.rows()?.ruleCapabilities?.applicationProfileSelectors)?'Native/opaque profiles require local console for UFW state changes.':this.rows()?.rules.some(r=>hasAnnotations(r.rule)||!r.rule&&/(?: \((?:log|log-all)(?:, out)?\)| # )/.test(r.raw??''))?'Annotated rules require local console for firewall-wide state changes.':this.rows()?.rules.some(r=>r.direction==='route'||/\b(?:ALLOW|REJECT|DENY) FWD\b/.test(r.raw??''))?'Routed rules require local console for firewall-wide state changes.':this.rows()?.rules.some(r=>!r.enabled)?'Restore or discard disabled rules before changing firewall-wide state.':'');
  readonly locked=computed(()=>this.busy()||this.rowsLoading()||(!this.readOnly()&&(!this.available()||!!this.pending()?.pending))||this.editorOpen());
  operation:Operation='create';rule:FirewallRule=emptyRule();private timer?:ReturnType<typeof setInterval>;private destroyed=false;private lastRefresh=0;private initialized=false;private ruleRevision=0;
  private focusNext:'editor'|'preview'|'pending'|'table'|'reopen'|null=null;private actionTrigger?:HTMLElement;
  @ViewChild('editorHeading') private editorHeading?:ElementRef<HTMLElement>;
  @ViewChild('previewHeading') private previewHeading?:ElementRef<HTMLElement>;
  @ViewChild('pendingHeading') private pendingHeading?:ElementRef<HTMLElement>;
  @ViewChild('actionDialog') private actionDialog?:ElementRef<HTMLDialogElement>;
  @ViewChild('pendingReopen') private pendingReopen?:ElementRef<HTMLElement>;
  @ViewChild('safeHeading') private safeHeading?:ElementRef<HTMLElement>;
  constructor(private readonly http:HttpClient){}
  ngOnChanges(changes:SimpleChanges):void{
    if(this.editorOpen()&&this.firewallState()!=='active'&&this.operation!=='enable')this.closeEditor();
    const raw=changes['rules'],status=changes['firewallState'];
    if(this.initialized&&(status&&!status.firstChange||raw&&!raw.firstChange&&JSON.stringify(raw.currentValue)!==JSON.stringify(raw.previousValue))&&!this.pending()?.pending){
      this.ruleRevision++;this.closeEditor(false);this.rows.set(null);if(!this.busy()&&!this.rowsLoading())void this.refreshRules();
    }
  }
  ngOnInit():void{
    recoveryOnly||=sensitiveExpected;this.initialized=true;
    if(this.readOnly()){void this.refreshRules();return;}
    void this.refreshPending();
    this.timer=setInterval(()=>{this.now.set(Date.now());if(this.pending()?.pending&&this.remaining()===0&&this.now()-this.lastRefresh>5000)void this.refreshPending();},1000);
  }
  ngOnDestroy():void{this.destroyed=true;if(this.timer)clearInterval(this.timer);}
  ngAfterViewChecked():void{
    const dialog=this.actionDialog?.nativeElement;if(dialog){if(this.modalVisible()&&!dialog.open)dialog.showModal();else if(!this.modalVisible()&&dialog.open)dialog.close();}
    if(!this.focusNext)return;let target:HTMLElement|undefined;
    if(this.focusNext==='editor')target=this.editorHeading?.nativeElement;
    else if(this.focusNext==='preview')target=this.previewHeading?.nativeElement;
    else if(this.focusNext==='pending')target=this.pendingHeading?.nativeElement;
    else if(this.focusNext==='reopen')target=this.pendingReopen?.nativeElement;
    else target=this.actionTrigger?.isConnected&&!this.actionTrigger.hasAttribute('disabled')?this.actionTrigger:this.safeHeading?.nativeElement;
    if(!target)return;this.focusNext=null;target.focus({preventScroll:true});target.scrollIntoView({block:'start',behavior:'instant'});
  }
  remaining():number{return Math.max(0,Math.ceil((this.pending()?.deadlineUtc??0)-this.now()/1000));}
  previewRemaining():number{return Math.max(0,Math.ceil((this.previewDeadline()-this.now())/1000));}
  invalidate():void{this.reviewShown.set('');this.preview.set(null);this.previewDeadline.set(0);this.acknowledged.set(false);}
  updateRule(rule:FirewallRule):void{this.rule=rule;this.invalidate();}
  ruleReady():boolean{
    const cap=this.rows()?.ruleCapabilities,selected=this.selected()?.rule;
    return (!hasProfile(selected)||profileProofMatches(selected!,this.profileProof(),cap))&&(!hasProfile(this.rule)||profileProofMatches(this.rule,this.profileProof(),cap))&&(!['create','update'].includes(this.operation)||editableRule(this.rule,cap));
  }
  profileLoaded(proof:ProfileProof|null):void{this.profileProof.set(proof);this.invalidate();}
  profileChosen(binding:ProfileBinding|null):void{
    if(!this.editorOpen()||!this.canEdit()||this.operation!=='create'&&!(this.operation==='update'&&hasProfile(this.selected()?.rule)))return;
    if(!binding){if(this.operation==='create')this.updateRule(emptyRule());return;}
    if(!profileProofMatches(binding,this.profileProof(),this.rows()?.ruleCapabilities))return;
    const r=this.rule;this.updateRule({family:r.family,action:r.action,source:hasProfile(r)?r.source:'',destination:hasProfile(r)?r.destination:'',...binding});
  }
  canEdit():boolean{return !this.readOnly()&&this.firewallAvailable()&&this.available()&&!this.busy()&&!this.pending()?.pending&&!this.rowsLoading();}
  openAdd(event?:Event):void{if(!this.canEdit()||this.firewallState()!=='active'||!this.rows()||this.rowsError()||profileInventoryBlocked(this.rows()))return;this.openEditor('create',event?.currentTarget instanceof HTMLElement?event.currentTarget:undefined);}
  openGlobal(event:Event):void{if(!this.canEdit()||this.globalBlocked()||!['active','inactive'].includes(this.firewallState()))return;this.openEditor(this.firewallState()==='active'?'disable':'enable',event.currentTarget instanceof HTMLElement?event.currentTarget:undefined);}
  openRow(event:{row:RuleRow;operation:RowOperation;trigger:HTMLElement}):void{
    const data=this.rows(),r=event.row;if(!this.canEdit()||!data||this.rowsError()||this.firewallState()!=='active'||!data.rules.includes(r)||profileInventoryBlocked(data)||!rowActionAllowed(r,event.operation,data.toggleSupported))return;
    this.openEditor(event.operation,event.trigger);this.selected.set(r);this.selectedSnapshot.set(data.snapshot);this.rule={...r.rule!};
  }
  private openEditor(operation:Operation,trigger?:HTMLElement):void{this.resolution.set('');this.operation=operation;this.rule=emptyRule();this.profileProof.set(null);this.selected.set(null);this.selectedSnapshot.set(null);this.invalidate();this.error.set('');this.editorOpen.set(true);this.modalVisible.set(true);this.actionTrigger=trigger;this.focusNext='editor';}
  openPending():void{if(this.pending()?.pending){this.modalVisible.set(true);this.focusNext='pending';}}
  hidePending():void{if(!this.busy()&&this.pending()?.pending){this.verified.set(false);this.modalVisible.set(false);this.focusNext='reopen';}}
  cancelDialog(e:Event):void{e.preventDefault();if(!this.busy()){if(this.pending()?.pending)this.hidePending();else this.closeEditor();}}
  closeEditor(restore=true):void{const editing=this.editorOpen();this.editorOpen.set(false);if(editing&&!this.pending()?.pending)this.modalVisible.set(false);this.selected.set(null);this.selectedSnapshot.set(null);this.profileProof.set(null);this.invalidate();if(restore)this.focusNext='table';}
  operationLabel(operation:string=this.operation):string{return ({create:'Add rule',update:'Edit rule',delete:'Delete rule',enable:'Enable UFW',disable:'Disable UFW','rule-enable':'Enable rule','rule-disable':'Disable rule','rule-discard':'Discard disabled rule'})[operation]??operation;}
  async refreshRules():Promise<void>{
    if(this.rowsLoading()||this.busy()||this.destroyed||this.pending()?.pending)return;
    if(!this.firewallAvailable()){this.rows.set(null);this.rowsError.set(this.firewallError()??'UFW inspection unavailable.');return;}
    if(this.editorOpen())this.closeEditor(false);
    const revision=this.ruleRevision;this.rowsLoading.set(true);this.rows.set(null);this.rowsError.set('');
    try{const [result,{validRuleSnapshot}]=await Promise.all([firstValueFrom(this.http.get<unknown>('/api/host/firewall/rules')),import('./firewall-rule-inventory')]);if(this.destroyed||revision!==this.ruleRevision)return;
      if(!validRuleSnapshot(result))throw new Error('Unverified structured firewall response');this.rows.set(result);
    }catch(e){if(!this.destroyed)this.rowsError.set(e instanceof HttpErrorResponse&&typeof e.error?.error==='string'?e.error.error:'Authoritative structured rule information is unavailable. No row changes are allowed; refresh to retry.');}
    finally{this.rowsLoading.set(false);if(!this.destroyed&&revision!==this.ruleRevision)void this.refreshRules();}
  }
  async refreshPending():Promise<void>{
    if(this.readOnly()||this.busy()||this.rowsLoading()||this.destroyed)return;
    this.lastRefresh=Date.now();this.busy.set(true);
    try{const p=await firstValueFrom(this.http.get<Pending>('/api/host/firewall/changes/pending'));if(this.destroyed)return;
      const previous=this.pending();if(p.pending&&sensitiveExpected&&previous&&(!p.changeId||previous.changeId!==p.changeId||!exactJournal(previous,previous.resultRule,p)))recoveryFlag(true);this.pending.set(p);if(p.pending===false)recoveryFlag(false);else if(p.pending&&sensitiveReview(p))recoveryFlag(true,recoveryOnly||!this.validLifecycle(p));this.available.set(!recoveryOnly);this.error.set('');
      if(previous?.changeId!==p.changeId)this.verified.set(false);
      if(p.pending){this.rows.set(null);this.closeEditor(false);if(!previous?.pending)this.openPending();}
      if(previous?.pending&&!p.pending){this.modalVisible.set(false);this.focusNext='table';this.resolution.set('The host reports no pending firewall change. Review the refreshed rules and audit history to establish the outcome.');this.changed.emit();}
    }catch(e){if(!this.destroyed){this.available.set(false);this.showError(e);}}
    finally{this.busy.set(false);}
    if(!this.destroyed&&!this.pending()?.pending&&!this.editorOpen())await this.refreshRules();
  }
  private ruleRequest():FirewallRule{const {logMode,comment,...r}=this.rule;return hasAnnotations(this.rule)||hasAnnotations(this.selected()?.rule)?{...r,logMode:logMode??'none',comment:comment??null}:r;}
  async requestPreview():Promise<void>{
    if(!this.editorOpen()||!this.canEdit()||!this.ruleReady())return;
    const row=this.selected(),isRow=rowOps.includes(this.operation),data=this.rows();
    if(isRow&&(!row||!data||data.snapshot!==this.selectedSnapshot()||!data.rules.includes(row)||!rowActionAllowed(row,this.operation as RowOperation,data.toggleSupported)))return;
    if((this.operation==='create'||isRow)&&profileInventoryBlocked(data)||this.operation==='create'&&(!data||this.rowsError())||['enable','disable'].includes(this.operation)&&this.globalBlocked())return;
    this.invalidate();this.error.set('');this.busy.set(true);
    const body={operation:this.operation,index:isRow?row!.position:null,rule:['create','update'].includes(this.operation)?this.ruleRequest():null,...(isRow?{snapshot:this.selectedSnapshot(),identity:row!.identity}:{})};
    try{const [result,{previewBindingsMatch}]=await Promise.all([this.post<Preview>('preview',body),import('./firewall-rule-inventory')]);if(!this.destroyed){if((hasProfile(body.rule)||hasProfile(row?.rule))&&(!exactProtected(this.profileProof()?.protectedPorts,result.protectedPorts)||!this.validLifecycle({...result,resultRule:result.after}))){this.error.set('Profile preview unverified. No changes applied.');return;}if(!previewBindingsMatch({...result,resultRule:result.after},data?.ruleCapabilities,row?.rule)){this.error.set('Interface binding changed or could not be verified. Refresh rules before retrying.');this.closeEditor(false);this.rows.set(null);return;}if(result.operation!==this.operation||body.rule&&(!editableRule(result.after,data?.ruleCapabilities)||body.rule.family!==result.after.family||body.rule.action!==result.after.action||body.rule.protocol!==result.after.protocol||!samePortSelectors(body.rule,result.after)||!sameScope(body.rule,result.after)||!sameAnnotations(body.rule,result.after)||!sameProfile(body.rule,result.after)||(body.rule.direction==='route'||row?.rule?.direction==='route'||sensitiveRule(body.rule)||sensitiveRule(row?.rule))&&(!sameRouteNetworks(body.rule,result.after)||(!row&&result.selectedRule!==null||row&&(!sameRule(row.rule,result.selectedRule)||result.logicalPosition!==ruleNumber(row))))||!validLifecycle({...result,resultRule:result.after}))||isLifecycle(this.operation)&&(!validLifecycle({...result,resultRule:result.after})||!sameRule(result.selectedRule,row?.rule)||result.logicalPosition!==ruleNumber(row!))){this.error.set(isLifecycle(this.operation)?'Host lifecycle preview could not be verified. No changes were applied.':'Host rule preview could not be verified. No changes were applied.');return;}this.preview.set(result);this.focusNext='preview';this.previewDeadline.set(Date.now()+result.expiresIn*1000);this.now.set(Date.now());}}
    catch(e){this.showError(e);if((isRow||this.operation==='create')&&e instanceof HttpErrorResponse&&e.status===409){this.closeEditor(false);this.rows.set(null);}}
    finally{this.busy.set(false);}
    if(!this.destroyed&&!this.rows()&&(isRow||this.operation==='create'))await this.refreshRules();
  }
  async apply():Promise<void>{const p=this.preview();if(!p||this.reviewShown()!==p.changeId||!this.acknowledged()||!this.canEdit()||this.previewRemaining()===0)return;if(sensitiveRule(p.after)||sensitiveRule(p.selectedRule)){if(!storeMarker(true)){this.invalidate();this.error.set('Recovery marker unavailable. No change applied; retry preview.');return;}sensitiveExpected=true;}this.verified.set(false);await this.perform('apply',p.changeId);}
  async confirm():Promise<void>{const p=this.pending();if(this.readOnly()||!this.available()||p?.actor!==this.actor()||!p.changeId||!this.validLifecycle(p)||this.pendingPresented()!==p||!this.verified()||this.remaining()===0||this.busy())return;await this.perform('confirm',p.changeId);}
  async rollback():Promise<void>{const id=this.pending()?.changeId;if(this.readOnly()||!id||this.busy())return;await this.perform('rollback',id);}
  private async perform(operation:string,changeId:string):Promise<void>{
    this.busy.set(true);this.error.set('');let failed=false;
    try{const p=await this.post<Pending>(operation,{changeId});if(!this.destroyed){const plan=this.preview();if(operation==='apply'&&plan&&(plan.after?.direction||plan.selectedRule?.direction||sensitiveRule(plan.after)||sensitiveRule(plan.selectedRule))&&((hasProfile(plan.after)||hasProfile(plan.selectedRule))&&(p.pending!==true||p.changeId!==changeId)||!this.validLifecycle(p)||bindingKey(p)!==bindingKey(plan)||(plan.after&&!sameRule(plan.after,p.resultRule))||((plan.after?.direction==='route'||plan.selectedRule?.direction==='route'||sensitiveRule(plan.after)||sensitiveRule(plan.selectedRule))&&!exactJournal(plan,plan.after,p)))){recoveryFlag(true);this.available.set(false);this.error.set('Pending scope could not be verified. Check pending change or roll back.');}if(operation!=='apply'&&p.pending===false){recoveryFlag(false);this.available.set(true);}this.pending.set(p);this.closeEditor(false);this.modalVisible.set(p.pending);this.verified.set(false);this.rows.set(null);this.focusNext=p.pending?'pending':'table';this.changed.emit();}}
    catch(e){failed=true;if(operation==='apply'&&sensitiveExpected)recoveryFlag(true);this.closeEditor(false);this.showError(e);}finally{this.busy.set(false);}
    if(failed&&!this.destroyed){const warning=this.error();await this.refreshPending();if(!this.destroyed)this.error.set(warning);}
    else if(!this.destroyed&&!this.pending()?.pending)await this.refreshRules();
  }
  private post<T>(operation:string,body:unknown):Promise<T>{return firstValueFrom(this.http.post<T>('/api/host/firewall/changes/'+operation,body,{headers:{'X-WallForge-CSRF':this.token()},withCredentials:true}));}
  private showError(e:unknown):void{if(this.destroyed)return;this.error.set(e instanceof HttpErrorResponse&&typeof e.error?.error==='string'?e.error.error:'Safe Apply service unavailable. Unconfirmed changes roll back independently.');}
}
