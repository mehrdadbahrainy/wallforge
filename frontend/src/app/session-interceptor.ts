import { inject } from '@angular/core';
import { HttpErrorResponse, HttpInterceptorFn } from '@angular/common/http';
import { catchError, takeUntil, throwError } from 'rxjs';
import { SessionLifecycle } from './session-lifecycle';

// Only same-app API requests are affected; no credentials, token storage, retry or
// replay is introduced. Authentication endpoints remain usable for verification.
export const sessionInterceptor: HttpInterceptorFn = (request, next) => {
  if (!request.url.startsWith('/api/')) return next(request);
  const path = request.url.split('?', 1)[0];
  if (['/api/auth/csrf', '/api/auth/login', '/api/health'].includes(path)) return next(request);
  const lifecycle = inject(SessionLifecycle);
  const verification = path === '/api/auth/me' || path === '/api/auth/logout' || path === '/api/auth/renew';
  if (!verification && (lifecycle.expireIfDue() || !lifecycle.verified())) {
    return throwError(() => new HttpErrorResponse({status: 503, statusText: 'Protected session unavailable'}));
  }
  const revision = lifecycle.revision;
  const response = next(request).pipe(catchError(error => {
    if (revision === lifecycle.revision && lifecycle.session() && error instanceof HttpErrorResponse) {
      if (error.status === 401) lifecycle.end();
      else if (!verification && (error.status === 0 || error.headers.has('X-WallForge-Session-Unverified'))) lifecycle.suspend();
    }
    return throwError(() => error);
  }));
  // Unsubscribe outstanding host reads and local mutation observers. A server-side
  // operation already accepted may still execute; the UI never automatically replays it.
  return verification ? response : response.pipe(takeUntil(lifecycle.cancelled));
};
