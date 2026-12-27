import { Component, OnDestroy, OnInit, signal } from '@angular/core';
import { HttpClient, HttpErrorResponse } from '@angular/common/http';
import { Subscription, finalize, timeout } from 'rxjs';

interface Overview {
  scope: 'native' | 'container' | 'unknown';
  hostName: string | null; osName: string | null; osVersion: string | null;
  kernel: string | null; architecture: string; cgroup: string; uptimeSeconds: number | null;
  cpu: { logicalCpus: number | null; quotaCores: number | null; quotaState: string; usedCores: number | null } | null;
  memory: { usedBytes: number | null; limitBytes: number | null; limitState: string } | null;
  rootFilesystem: { totalBytes: number; availableBytes: number } | null;
  observedAtUtc: string;
}

@Component({
  selector: 'wf-host-overview', standalone: true,
  styleUrl: './host-overview.component.css',
  template: `
    <section class="panel system-overview" aria-labelledby="system-metrics-title">
      <div class="system-heading">
        <div><h2 id="system-metrics-title">System information</h2>
          <p class="muted">Read-only information about the managed Ubuntu environment.</p></div>
        <button type="button" class="button outline" [disabled]="loading()" (click)="refresh()">Refresh system metrics</button>
      </div>
      @if (error()) { <p class="alert" role="alert">{{ error() }}</p> }
      @if (loading() && !snapshot()) { <p class="state-message" role="status">Reading system metrics…</p> }
      @if (snapshot(); as data) {
        <p class="scope-label">
          <strong>{{data.scope === 'container' ? 'Isolated container' : data.scope === 'native' ? 'Native system' : 'Unverified environment'}}</strong>
          @if(data.scope === 'container') { · Metrics are scoped to this container. Kernel and visible filesystem may be shared. }
          @else if(data.scope === 'unknown') { · Resource usage cannot safely be attributed to this environment. }
        </p>
        <div class="system-grid">
          <article class="tile"><small>Operating system</small><h3>{{ data.osName ?? 'Unavailable' }}</h3>
            <p>Version: {{data.osVersion ?? 'Unavailable'}} · {{data.architecture}}</p>
            @if(data.hostName) { <p>Hostname: {{ data.hostName }}</p> }
            <p>{{data.scope === 'container' ? 'Shared kernel' : 'Kernel'}}: {{data.kernel ?? 'Unavailable'}}</p></article>
          <article class="tile"><small>CPU usage</small>
            <h3>{{data.cpu?.usedCores == null ? 'Unavailable' : data.cpu!.usedCores + ' cores'}}</h3>
            <p>Logical CPUs: {{data.cpu?.logicalCpus ?? 'Unavailable'}}</p>
            @if(data.scope === 'container') { <p>CPU quota: {{limit(data.cpu?.quotaState, data.cpu?.quotaCores, ' cores')}}</p> }
            <p>Average during last sample</p></article>
          <article class="tile"><small>Memory used</small><h3>{{bytes(data.memory?.usedBytes)}}</h3>
            <p>{{data.scope === 'container' ? 'Cgroup limit' : 'Total memory'}}: {{data.memory?.limitState === 'unlimited' ? 'No explicit limit' : bytes(data.memory?.limitBytes)}}</p>
            <p>{{data.scope === 'container' ? 'Container memory charge' : 'Total minus available memory'}}</p></article>
          <article class="tile"><small>Root filesystem</small><h3>{{bytes(data.rootFilesystem?.availableBytes)}} available</h3>
            <p>Total: {{bytes(data.rootFilesystem?.totalBytes)}}</p>
            <p>{{data.scope === 'container' ? 'Visible backing filesystem; not a container quota' : 'Space available to the service on /'}}</p></article>
          <article class="tile"><small>{{data.scope === 'container' ? 'Container uptime' : 'System uptime'}}</small><h3>{{duration(data.uptimeSeconds)}}</h3>
            @if(data.scope === 'container') { <p>Container PID 1 · cgroup {{data.cgroup}}</p> }</article>
        </div>
        <p class="muted sample-note">Last sample: {{timestamp(data.observedAtUtc)}}. Updates every 30 seconds while this page is visible.</p>
      }
    </section>
  `
})
export class HostOverviewComponent implements OnInit, OnDestroy {
  readonly snapshot = signal<Overview | null>(null);
  readonly loading = signal(false);
  readonly error = signal('');
  private request?: Subscription;
  private timer?: ReturnType<typeof setInterval>;
  private readonly visibility = () => {
    if (document.hidden) this.stop();
    else this.start();
  };
  constructor(private readonly http: HttpClient) {}
  ngOnInit() {
    document.addEventListener('visibilitychange', this.visibility);
    if (!document.hidden) this.start();
  }
  ngOnDestroy() {
    document.removeEventListener('visibilitychange', this.visibility);
    this.stop();
  }
  private start() {
    if (this.timer !== undefined) return;
    this.refresh();
    this.timer = setInterval(() => this.refresh(), 30_000);
  }
  private stop() {
    if (this.timer !== undefined) clearInterval(this.timer);
    this.timer = undefined;
    this.request?.unsubscribe();
  }
  refresh() {
    if (document.hidden || this.loading()) return;
    this.loading.set(true);
    this.error.set('');
    this.request = this.http.get<Overview>('/api/host/overview').pipe(timeout(5000), finalize(() => this.loading.set(false)))
      .subscribe({
        next: data => this.snapshot.set(data),
        error: (e: unknown) => {
          this.snapshot.set(null);
          this.error.set(e instanceof HttpErrorResponse && e.status === 401
            ? 'Session expired. Sign in again to view metrics.'
            : 'System metrics are temporarily unavailable. Refresh to retry.');
        }
      });
  }
  bytes(value: number | null | undefined): string {
    if (value == null) return 'Unavailable';
    if (value < 1024) return value + ' B';
    const units = ['KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
    const index = Math.min(units.length - 1, Math.floor(Math.log(value) / Math.log(1024)) - 1);
    return (value / Math.pow(1024, index + 1)).toLocaleString(undefined, {maximumFractionDigits: 1}) + ' ' + units[index];
  }
  limit(state: string | undefined, value: number | null | undefined, unit: string): string {
    return state === 'unlimited' ? 'No explicit limit' : value == null ? 'Unavailable' : value + unit;
  }
  duration(value: number | null): string {
    if (value == null) return 'Unavailable';
    const minutes = Math.floor(value / 60);
    return `${Math.floor(minutes / 1440)}d ${Math.floor(minutes / 60) % 24}h ${minutes % 60}m`;
  }
  timestamp(value: string): string { return new Date(value).toLocaleString(); }
}
