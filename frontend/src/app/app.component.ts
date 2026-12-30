import { AfterViewChecked, Component, ElementRef, OnInit, OnDestroy, ViewChild, signal } from '@angular/core';
import { HttpClient, HttpErrorResponse } from '@angular/common/http';
import { FormsModule } from '@angular/forms';
import { firstValueFrom, timeout, Subscription } from 'rxjs';
import { SessionLifecycle, Session } from './session-lifecycle';
import { SafeApplyComponent } from './safe-apply.component';
import { SafeApplyHistoryComponent } from './safe-apply-history.component';
import { ServiceManagementComponent } from './service-management.component';
import { LocalInventoryComponent } from './local-inventory.component';
import { PageHeadingComponent } from './page-heading.component';
import { WorkspaceNavigationComponent } from './workspace-navigation.component';
import {AccountPresentationComponent} from './account-presentation.component';
import {HeaderEnvironmentComponent} from './header-environment.component';
import { HostSummaryComponent } from './host-summary.component';
import { StorageComponent } from './storage.component';
import { RecentActivityComponent } from './recent-activity.component';

interface Firewall { available: boolean; status: string; rules: string[]; error: string | null; }
interface SystemUser { userName: string; uid: number; gid: number; home: string; shell: string; systemAccount: boolean; }
interface SystemGroup { name: string; gid: number; members: string[]; }
interface UserSnapshot { users: SystemUser[]; groups: SystemGroup[]; }
interface Audit { when: string; event: string; actor: string; }
type View = 'overview' | 'firewall' | 'users' | 'activity' | 'services' | 'storage';

@Component({
  selector: 'wf-root',
  standalone: true,
  imports: [FormsModule, SafeApplyComponent, SafeApplyHistoryComponent, ServiceManagementComponent, LocalInventoryComponent, RecentActivityComponent, HostSummaryComponent, WorkspaceNavigationComponent, PageHeadingComponent, HeaderEnvironmentComponent, AccountPresentationComponent, StorageComponent],
  templateUrl: './app.component.html'
})
export class AppComponent implements OnInit, AfterViewChecked, OnDestroy {
  get session() { return this.lifecycle.session; }
  readonly currentView = signal<View>('overview');
  readonly firewall = signal<Firewall | null>(null);
  readonly inventory = signal<UserSnapshot | null>(null);
  readonly events = signal<Audit[]>([]);
  readonly loading = signal(true);
  readonly busy = signal(false);
  readonly error = signal('');
  readonly loginName = signal('');
  readonly loginPassword = signal('');
  protected csrf = '';
  @ViewChild('mainContent') private mainContent?: ElementRef<HTMLElement>;
  @ViewChild('sessionWarning', {static:true}) private sessionWarning?: ElementRef<HTMLDialogElement>;
  private resetMainScroll = false;

  private readonly subscription: Subscription;
  constructor(private readonly http: HttpClient, protected readonly lifecycle: SessionLifecycle) {
    this.subscription = lifecycle.changes.subscribe(event => {
      if (event === 'warning' || event === 'warning-cleared') {
        const dialog = this.sessionWarning?.nativeElement;
        if (event === 'warning' && dialog && !dialog.open) dialog.showModal();
        else if (event === 'warning-cleared') this.dismissWarning();
        return;
      }
      if (event === 'restored') { void this.restoreAccess(); return; }
      this.clearHostState();
      this.csrf = '';
      if (event === 'ended') {
        this.loginPassword.set('');
        this.error.set(lifecycle.message());
      }
    });
  }
  ngOnDestroy(): void { this.subscription.unsubscribe(); this.lifecycle.stop(); }
  private readSession(): Promise<Session> {
    return firstValueFrom(this.http.get<Session>('/api/auth/me', { withCredentials: true }).pipe(timeout({first:5000})));
  }

  private async renewSession(): Promise<Session> {
    const revision = this.lifecycle.revision, instance = this.session()?.instance;
    if (!this.csrf) await this.ensureCsrf();
    if (!this.csrf || revision !== this.lifecycle.revision) throw new Error();
    return firstValueFrom(this.http.post<Session>('/api/auth/renew', {instance},
      {headers: {'X-WallForge-CSRF': this.csrf}, withCredentials:true}).pipe(timeout({first:5000})));
  }
  async ngOnInit(): Promise<void> {
    this.lifecycle.start(() => this.readSession(), () => this.renewSession());
    await this.checkSession();
    if (!this.session()) await this.ensureCsrf();
    this.loading.set(false);
  }
  private async ensureCsrf(): Promise<void> {
    const revision = this.lifecycle.revision;
    this.csrf = '';
    try {
      const response = await firstValueFrom(this.http.get<{token: string; instance: string | null}>('/api/auth/csrf', { withCredentials: true }).pipe(timeout({first:5000})));
      if (revision !== this.lifecycle.revision) return;
      const token = response?.token;
      if (typeof token !== 'string' || !token.trim() || (this.session() && response.instance !== this.session()?.instance)) throw new Error();
      this.csrf = token;
    } catch {
      if (revision === this.lifecycle.revision) this.error.set('Cannot connect to WallForge API over a trusted HTTPS connection.');
    }
  }
  private async restoreAccess(): Promise<void> {
    const revision = this.lifecycle.revision;
    await this.ensureCsrf();
    if (revision !== this.lifecycle.revision) return;
    if (!this.csrf) { this.lifecycle.suspend(); return; }
    await this.refresh();
  }
  private async checkSession(): Promise<void> {
    try {
      const requestedAt = performance.now();
      const user = await this.readSession();
      if (!this.lifecycle.accept(user, requestedAt)) throw new Error('Invalid session metadata');
      await this.restoreAccess();
    } catch {
      this.lifecycle.end();
    }
  }
  async login(): Promise<void> {
    if (this.busy()) return;
    this.busy.set(true);
    this.error.set('');
    try {
      // Recover after expiration/revocation or a transient startup token failure.
      if (!this.csrf) await this.ensureCsrf();
      if (!this.csrf) return;
      const requestedAt = performance.now();
      const user = await firstValueFrom(this.http.post<Session>('/api/auth/login',
        { userName: this.loginName(), password: this.loginPassword() },
        { headers: { 'X-WallForge-CSRF': this.csrf }, withCredentials: true }));
      if (!this.lifecycle.accept(user, requestedAt)) throw new Error('Invalid session metadata');
      this.lifecycle.announceChange();
      this.loginPassword.set('');
      // Never retain an anonymous or different-lease token after PAM login.
      await this.restoreAccess();
    } catch (e) {
      this.loginPassword.set('');
      this.error.set(e instanceof HttpErrorResponse && e.status === 429
        ? 'Too many login attempts. Try again later.'
        : 'Login was not accepted. Check your Ubuntu account and WallForge group.');
    } finally { this.busy.set(false); }
  }
  async logout(): Promise<void> {
    const instance = this.session()?.instance;
    const changed = () => !!this.session() && this.session()?.instance !== instance;
    let confirmed = false;
    try {
      if (!this.csrf) await this.ensureCsrf();
      if (this.session()?.instance !== instance) return;
      if (!this.csrf) throw new Error();
      await firstValueFrom(this.http.post('/api/auth/logout', {instance},
        { headers: { 'X-WallForge-CSRF': this.csrf }, withCredentials: true }));
      confirmed = true;
    } catch (e) {
      // Never clear a newer identity because an older logout completed.
      if (changed()) return;
      // A failed request can leave the server session valid. Do not claim sign-out.
      if (!(e instanceof HttpErrorResponse) || e.status !== 401) {
        this.csrf = '';
        this.lifecycle.suspend();
        this.error.set('Sign out could not be confirmed. Please try again.');
        return;
      }
    }
    if (changed()) return;
    this.lifecycle.end('');
    if (confirmed) this.lifecycle.announceChange();
    await this.ensureCsrf();
  }
  async refresh(): Promise<void> {
    if (!this.session() || !this.lifecycle.verified() || this.lifecycle.expireIfDue()) return;
    const revision = this.lifecycle.revision;
    this.busy.set(true);
    try {
      const [firewall, inventory] = await Promise.all([
        firstValueFrom(this.http.get<Firewall>('/api/host/firewall')),
        firstValueFrom(this.http.get<UserSnapshot>('/api/host/users'))
      ]);
      if (revision !== this.lifecycle.revision || !this.session()) return;
      this.firewall.set(firewall);
      this.inventory.set(inventory);
      if (this.session()?.role === 'admin') {
        const events = await firstValueFrom(this.http.get<Audit[]>('/api/audit'));
        if (revision !== this.lifecycle.revision) return;
        this.events.set(events);
      } else this.events.set([]);
      this.error.set('');
    } catch (e) {
      if (revision !== this.lifecycle.revision) return;
      if (e instanceof HttpErrorResponse && e.status === 401) {
        this.lifecycle.end();
      } else this.error.set('Some host information could not be loaded.');
    } finally { if (revision === this.lifecycle.revision) this.busy.set(false); }
  }
  private clearHostState(): void {
    this.inventory.set(null); this.firewall.set(null);
    this.events.set([]); this.currentView.set('overview'); this.busy.set(false);
  }
  go(view: View): void {
    this.resetMainScroll = true;
    this.currentView.set(view);
  }
  dismissWarning(): void { this.sessionWarning?.nativeElement.close(); }
  ngAfterViewChecked(): void {
    // Reset after Angular has replaced the selected view, not against stale content.
    if (!this.resetMainScroll) return;
    this.resetMainScroll = false;
    this.mainContent?.nativeElement.scrollTo({ top: 0, left: 0, behavior: 'instant' });
  }
}
