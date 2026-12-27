import { Injectable, computed, signal } from '@angular/core';
import { HttpErrorResponse } from '@angular/common/http';
import { Subject } from 'rxjs';

export interface Session {
  userName: string;
  role: 'admin' | 'viewer';
  mode: 'native' | 'docker-lab' | 'docker-writable-lab' | 'restricted';
  issuedAtUtc: string;
  expiresAtUtc: string;
  serverTimeUtc: string;
}
export const SESSION_MAX_MS = 20 * 60 * 1000;
const CHECK_INTERVAL_MS = 15_000;
export const SESSION_ENDED = 'Your session expired or access was revoked. Sign in again. Unconfirmed firewall changes recover independently; other operations are not replayed.';
export const SESSION_UNVERIFIED = 'Session status could not be verified. Host controls are locked until the connection and permissions are verified.';

type SessionEvent = 'ended' | 'locked' | 'restored';
export function validSession(value: unknown): value is Session {
  if (!value || typeof value !== 'object') return false;
  const s = value as Partial<Session>;
  if (typeof s.userName !== 'string' || !s.userName ||
      (s.role !== 'admin' && s.role !== 'viewer') ||
      !['native', 'docker-lab', 'docker-writable-lab', 'restricted'].includes(s.mode ?? '') ||
      typeof s.issuedAtUtc !== 'string' || typeof s.expiresAtUtc !== 'string' || typeof s.serverTimeUtc !== 'string') return false;
  const issued = Date.parse(s.issuedAtUtc), expires = Date.parse(s.expiresAtUtc), now = Date.parse(s.serverTimeUtc);
  return Number.isFinite(issued) && Number.isFinite(expires) && Number.isFinite(now) &&
    issued <= now && now < expires && expires - issued <= SESSION_MAX_MS;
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
  readonly checking = signal(false);
  readonly cancelled = new Subject<void>();
  readonly changes = new Subject<SessionEvent>();
  private epoch = 0;
  private monoEnd = 0;
  private wallEnd = 0;
  private nextCheck = 0;
  private check?: () => Promise<Session>;
  private timer?: ReturnType<typeof setTimeout>;
  private channel?: BroadcastChannel;
  private wake = () => {
    if (!this.session()) return;
    if (this.expireIfDue()) return;
    if (performance.now() + 1000 >= this.nextCheck || !this.verified()) void this.verify();
  };
  private notice = () => {
    if (!this.session()) return;
    this.suspend('Session changed in another tab. Verifying access…');
    void this.verify();
  };

  get revision(): number { return this.epoch; }
  start(check: () => Promise<Session>): void {
    this.check = check;
    if (typeof window === 'undefined') return;
    window.addEventListener('focus', this.wake);
    window.addEventListener('pageshow', this.wake);
    document.addEventListener('visibilitychange', this.wake);
    if ('BroadcastChannel' in window) {
      try {
        this.channel = new BroadcastChannel('wallforge-session-state');
        this.channel.onmessage = event => { if (event.data === 'changed') this.notice(); };
      } catch { /* A periodic authoritative check remains available. */ }
    }
  }
  announceChange(): void { try { this.channel?.postMessage('changed'); } catch { /* Polling remains available. */ } }
  stop(): void {
    this.epoch++;
    this.cancelled.next();
    this.check = undefined;
    clearTimeout(this.timer);
    if (typeof window !== 'undefined') {
      window.removeEventListener('focus', this.wake);
      window.removeEventListener('pageshow', this.wake);
      document.removeEventListener('visibilitychange', this.wake);
    }
    this.channel?.close();
    this.channel = undefined;
    this.checking.set(false);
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
    this.setDeadline(remaining);
    this.nextCheck = performance.now() + CHECK_INTERVAL_MS;
    this.schedule();
    return true;
  }
  private serverRemaining(user: Session, requestedAt: number): number {
    // Conservative full request time subtraction, not a local-wall-clock guess.
    return Date.parse(user.expiresAtUtc) - Date.parse(user.serverTimeUtc) - Math.max(0, performance.now() - requestedAt);
  }
  private setDeadline(remaining: number): void {
    this.monoEnd = performance.now() + remaining;
    this.wallEnd = Date.now() + remaining;
    this.remainingSeconds.set(Math.ceil(remaining / 1000));
  }
  private remainingMs(): number { return Math.min(this.monoEnd - performance.now(), this.wallEnd - Date.now()); }
  expireIfDue(): boolean {
    if (!this.session()) return true;
    const remaining = this.remainingMs();
    if (remaining <= 0) { this.end(SESSION_ENDED); return true; }
    this.remainingSeconds.set(Math.ceil(remaining / 1000));
    return false;
  }
  private schedule(): void {
    clearTimeout(this.timer);
    if (!this.check || typeof window === 'undefined' || !this.session()) return;
    this.timer = setTimeout(() => {
      if (this.expireIfDue()) return;
      if (performance.now() >= this.nextCheck) void this.verify();
      this.schedule();
    }, Math.max(1, Math.min(1000, this.remainingMs())));
  }
  suspend(message = SESSION_UNVERIFIED): void {
    if (!this.session()) return;
    this.message.set(message);
    if (this.verified()) {
      this.verified.set(false);
      this.epoch++;
      this.cancelled.next();
      this.checking.set(false);
      this.changes.next('locked');
    }
  }
  end(message = SESSION_ENDED): void {
    if (!this.session()) return;
    this.epoch++;
    this.session.set(null);
    this.verified.set(false);
    this.remainingSeconds.set(0);
    this.checking.set(false);
    clearTimeout(this.timer);
    this.cancelled.next();
    this.message.set(message);
    this.changes.next('ended');
  }
  async verify(): Promise<void> {
    if (!this.check || this.checking() || this.expireIfDue()) return;
    const before = this.session()!;
    const revision = this.epoch;
    const requestedAt = performance.now();
    this.checking.set(true);
    this.nextCheck = requestedAt + CHECK_INTERVAL_MS;
    try {
      const current = await this.check();
      if (revision !== this.epoch || this.expireIfDue()) return;
      if (!validSession(current)) { this.suspend(); return; }
      // A replacement cookie, account/role/mode change or altered expiry must never
      // inherit protected UI state and identity-bound CSRF from the prior session.
      if (before.userName !== current.userName || before.role !== current.role || before.mode !== current.mode ||
          Date.parse(before.issuedAtUtc) !== Date.parse(current.issuedAtUtc) || Date.parse(before.expiresAtUtc) !== Date.parse(current.expiresAtUtc)) {
        this.end('Your authenticated session changed. Sign in again to continue.'); return;
      }
      const remaining = Math.min(this.remainingMs(), this.serverRemaining(current, requestedAt));
      if (remaining <= 0) { this.end(SESSION_ENDED); return; }
      this.setDeadline(remaining);
      const restored = !this.verified();
      this.verified.set(true);
      this.message.set('');
      if (restored) this.changes.next('restored');
    } catch (error) {
      if (revision !== this.epoch) return;
      if (error instanceof HttpErrorResponse && error.status === 401) this.end(SESSION_ENDED);
      else this.suspend();
    } finally { if (revision === this.epoch) this.checking.set(false); }
  }
}
