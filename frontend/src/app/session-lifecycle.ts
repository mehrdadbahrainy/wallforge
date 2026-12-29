import { Injectable, computed, signal } from '@angular/core';
import { HttpErrorResponse } from '@angular/common/http';
import { Subject } from 'rxjs';

export interface Session {
  userName: string;
  role: 'admin' | 'viewer';
  mode: 'native' | 'docker-lab' | 'docker-writable-lab' | 'restricted';
  issuedAtUtc: string;
  expiresAtUtc: string;
  absoluteExpiresAtUtc: string;
  serverTimeUtc: string;
  instance: string; // Non-authorizing continuity label, not a credential.
}
export const SESSION_MAX_MS = 20 * 60 * 1000;
const ABSOLUTE_MS = 8 * 60 * 60 * 1000;
const CHECK_INTERVAL_MS = 15_000, RENEW_INTERVAL_MS = 30_000;
export const SESSION_ENDED = 'Session expired or access was revoked. Sign in again. Unconfirmed firewall changes recover independently; other operations are not replayed.';
export const SESSION_UNVERIFIED = 'Session could not be verified. Host controls are locked until verification.';

type SessionEvent = 'ended' | 'locked' | 'restored' | 'warning' | 'warning-cleared';
export function validSession(value: unknown): value is Session {
  if (!value || typeof value !== 'object') return false;
  const s = value as Partial<Session>;
  if (typeof s.userName !== 'string' || !s.userName || (s.role !== 'admin' && s.role !== 'viewer') ||
      !['native', 'docker-lab', 'docker-writable-lab', 'restricted'].includes(s.mode ?? '') ||
      typeof s.issuedAtUtc !== 'string' || typeof s.expiresAtUtc !== 'string' ||
      typeof s.absoluteExpiresAtUtc !== 'string' || typeof s.serverTimeUtc !== 'string' ||
      typeof s.instance !== 'string' || !/^[0-9A-F]{32}$/.test(s.instance)) return false;
  const issued = Date.parse(s.issuedAtUtc), expires = Date.parse(s.expiresAtUtc),
    absolute = Date.parse(s.absoluteExpiresAtUtc), now = Date.parse(s.serverTimeUtc);
  return issued <= now && now < expires && expires <= absolute &&
    expires - now <= SESSION_MAX_MS && absolute - issued === ABSOLUTE_MS;
}
function sameSession(a: Session, b: Session): boolean {
  return a.instance === b.instance && a.userName === b.userName && a.role === b.role && a.mode === b.mode &&
    a.issuedAtUtc === b.issuedAtUtc && a.absoluteExpiresAtUtc === b.absoluteExpiresAtUtc;
}

@Injectable({ providedIn: 'root' })
export class SessionLifecycle {
  readonly session = signal<Session | null>(null);
  readonly verified = signal(false);
  readonly remainingSeconds = signal(0);
  readonly message = signal('');
  readonly status = computed(() => {
    if (!this.verified()) return 'Session unverified';
    const seconds = this.remainingSeconds();
    return `Expires in ${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, '0')}`;
  });
  readonly warning = computed(() => this.verified() && this.remainingSeconds() <= 120);
  readonly absoluteWarning = computed(() => this.session()?.expiresAtUtc === this.session()?.absoluteExpiresAtUtc);
  private warned = false;
  readonly checking = signal(false);
  readonly renewing = signal(false);
  readonly cancelled = new Subject<void>();
  readonly changes = new Subject<SessionEvent>();
  private epoch = 0;
  private monoEnd = 0;
  private wallEnd = 0;
  private nextCheck = 0;
  private nextRenew = 0;
  private check?: () => Promise<Session>;
  private extend?: () => Promise<Session>;
  private timer?: ReturnType<typeof setTimeout>;
  private channel?: BroadcastChannel;
  private wake = () => {
    if (!this.session()) return;
    if (this.expireIfDue()) return;
    if (performance.now() + 1000 >= this.nextCheck || !this.verified()) void this.verify();
  };
  private activity = (event: Event) => {
    // Programmatic scroll events may be browser-generated. Listen only for
    // trusted initiating input, never scroll events, focus, polling or mousemove.
    if (!event.isTrusted || document.visibilityState !== 'visible' || this.warning()) return;
    void this.renew(false);
  };
  private readonly inputs = ['click', 'keydown', 'wheel', 'touchstart'];

  get revision(): number { return this.epoch; }
  start(check: () => Promise<Session>, renew?: () => Promise<Session>): void {
    this.check = check;
    this.extend = renew;
    if (typeof window === 'undefined') return;
    window.addEventListener('focus', this.wake);
    window.addEventListener('pageshow', this.wake);
    document.addEventListener('visibilitychange', this.wake);
    for (const type of this.inputs) document.addEventListener(type, this.activity, {capture:true, passive:true});
    if ('BroadcastChannel' in window) {
      try {
        this.channel = new BroadcastChannel('wallforge-session-state');
        this.channel.onmessage = event => {
          if (!this.session()) return;
          if (event.data === 'changed') {
            this.suspend('Session changed in another tab. Verifying access…');
            void this.verify();
          } else if (event.data === 'renewed') {
            // A hint only, not a credential or deadline. Do not lose an open
            // dialog for a valid same-lease renewal in another tab.
            this.nextCheck = 0;
            void this.verify();
          }
        };
      } catch { /* A periodic authoritative check remains available. */ }
    }
  }
  announceChange(kind = 'changed'): void { try { this.channel?.postMessage(kind); } catch { /* Polling remains available. */ } }
  stop(): void {
    this.epoch++;
    this.cancelled.next();
    this.check = undefined;
    this.extend = undefined;
    clearTimeout(this.timer);
    if (typeof window !== 'undefined') {
      window.removeEventListener('focus', this.wake);
      window.removeEventListener('pageshow', this.wake);
      document.removeEventListener('visibilitychange', this.wake);
      for (const type of this.inputs) document.removeEventListener(type, this.activity, true);
    }
    this.channel?.close();
    this.channel = undefined;
    this.checking.set(false);
    this.renewing.set(false);
  }
  accept(user: unknown, requestedAt: number): boolean {
    if (!validSession(user)) return false;
    const remaining = this.serverRemaining(user, requestedAt);
    if (remaining <= 0) return false;
    this.epoch++;
    this.cancelled.next();
    this.session.set(user);
    this.verified.set(true);
    this.message.set('');
    this.checking.set(false);
    this.renewing.set(false);
    this.setDeadline(remaining);
    this.nextCheck = performance.now() + CHECK_INTERVAL_MS;
    this.nextRenew = performance.now() + RENEW_INTERVAL_MS;
    this.schedule();
    return true;
  }
  private serverRemaining(user: Session, requestedAt: number): number {
    return Date.parse(user.expiresAtUtc) - Date.parse(user.serverTimeUtc) - Math.max(0, performance.now() - requestedAt);
  }
  private setDeadline(remaining: number): void {
    this.monoEnd = performance.now() + remaining;
    this.wallEnd = Date.now() + remaining;
    this.remainingSeconds.set(Math.ceil(remaining / 1000));
    this.syncWarning();
  }
  private syncWarning(): void {
    const warning = this.warning();
    if (warning !== this.warned) {
      this.warned = warning;
      this.changes.next(warning ? 'warning' : 'warning-cleared');
    }
  }
  private remainingMs(): number { return Math.min(this.monoEnd - performance.now(), this.wallEnd - Date.now()); }
  expireIfDue(): boolean {
    if (!this.session()) return true;
    const remaining = this.remainingMs();
    if (remaining <= 0) {
      if (!this.check) { this.end(SESSION_ENDED); return true; }
      // A different tab may have renewed while this one was asleep. Lock at
      // the local deadline, then accept only a verified same-lease response.
      if (this.verified()) {
        this.remainingSeconds.set(0);
        this.suspend();
        this.nextCheck = 0;
      }
      if (performance.now() >= this.nextCheck) void this.verify();
      return true;
    }
    this.remainingSeconds.set(Math.ceil(remaining / 1000));
    this.syncWarning();
    return false;
  }
  private schedule(): void {
    clearTimeout(this.timer);
    if (!this.check || typeof window === 'undefined' || !this.session()) return;
    this.timer = setTimeout(() => {
      if (!this.expireIfDue() && performance.now() >= this.nextCheck) void this.verify();
      this.schedule();
    }, this.remainingMs() > 0 ? Math.max(1, Math.min(1000, this.remainingMs())) : 1000);
  }
  suspend(message = SESSION_UNVERIFIED): void {
    if (!this.session()) return;
    this.message.set(message);
    if (this.verified()) {
      this.verified.set(false);
      this.syncWarning();
      this.epoch++;
      this.cancelled.next();
      this.checking.set(false);
      this.renewing.set(false);
      this.changes.next('locked');
    }
  }
  end(message = SESSION_ENDED): void {
    if (!this.session()) return;
    this.epoch++;
    this.session.set(null);
    this.verified.set(false);
    this.syncWarning();
    this.remainingSeconds.set(0);
    this.checking.set(false);
    this.renewing.set(false);
    clearTimeout(this.timer);
    this.cancelled.next();
    this.message.set(message);
    this.changes.next('ended');
  }

  private acceptCheck(current: unknown, requestedAt: number): boolean {
    const before = this.session();
    if (!before || !validSession(current)) { this.suspend(); return false; }
    if (!sameSession(before, current)) {
      this.end('Authenticated session changed. Sign in again.'); return false;
    }
    // A GET started before a successful renewal may arrive late. Do not
    // regress a newer authoritative renewal or treat stale data as an extension.
    if (Date.parse(current.serverTimeUtc) < Date.parse(before.serverTimeUtc) ||
        Date.parse(current.expiresAtUtc) < Date.parse(before.expiresAtUtc)) {
      this.nextCheck = 0; return false; // no stale extension; recheck while keeping the valid draft
    }
    const serverRemaining = this.serverRemaining(current, requestedAt);
    const remaining = current.expiresAtUtc === before.expiresAtUtc && this.verified()
      ? Math.min(this.remainingMs(), serverRemaining) : serverRemaining;
    if (remaining <= 0) { this.suspend(); this.nextCheck = 0; return false; }
    const restored = !this.verified();
    this.session.set(current);
    this.setDeadline(remaining);
    this.verified.set(true);
    this.syncWarning();
    this.message.set('');
    if (restored) this.changes.next('restored');
    return true;
  }
  async verify(): Promise<void> {
    if (!this.check || this.checking() || !this.session()) return;
    const revision = this.epoch;
    const requestedAt = performance.now();
    this.checking.set(true);
    this.nextCheck = requestedAt + CHECK_INTERVAL_MS;
    try {
      const current = await this.check();
      if (revision === this.epoch) this.acceptCheck(current, requestedAt);
    } catch (error) {
      if (revision !== this.epoch) return;
      if (error instanceof HttpErrorResponse && error.status === 401) this.end(SESSION_ENDED);
      else this.suspend();
    } finally { if (revision === this.epoch) this.checking.set(false); }
  }
  async renew(explicit = true): Promise<void> {
    if (!this.extend || this.renewing() || this.expireIfDue() || !this.verified() || this.absoluteWarning() ||
        (!explicit && performance.now() < this.nextRenew)) return;
    const revision = this.epoch;
    const requestedAt = performance.now();
    this.nextRenew = requestedAt + RENEW_INTERVAL_MS;
    this.renewing.set(true);
    try {
      const current = await this.extend();
      if (revision === this.epoch && this.acceptCheck(current, requestedAt)) this.announceChange('renewed');
    } catch (error) {
      if (revision !== this.epoch) return;
      if (error instanceof HttpErrorResponse && error.status === 401) this.end(SESSION_ENDED);
      else this.suspend(); // Never replay an uncertain renewal or a host mutation.
    } finally { if (revision === this.epoch) this.renewing.set(false); }
  }
}
