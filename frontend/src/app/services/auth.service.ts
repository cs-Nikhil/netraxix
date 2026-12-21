import { Injectable, computed, signal } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Observable, catchError, firstValueFrom, map, of, tap } from 'rxjs';
import { getApiBaseUrl } from '../config/runtime-config';

export interface AuthUser {
  user_id: string;
  username: string;
  last_login_at: string | null;
}

export interface AuthSessionResponse {
  user: AuthUser;
  expires_at: string;
  remember_me: boolean;
  csrf_token: string;
}

export function apiBaseUrl(): string {
  return getApiBaseUrl();
}

@Injectable({
  providedIn: 'root'
})
export class AuthService {
  readonly user = signal<AuthUser | null>(null);
  readonly isAuthenticated = computed(() => this.user() !== null);
  readonly sessionChecked = signal(false);
  private readonly csrfTokenSignal = signal<string | null>(null);
  private pendingSessionCheck: Promise<boolean> | null = null;

  constructor(private http: HttpClient) {}

  getCsrfToken(): string | null {
    const inMemory = this.csrfTokenSignal();
    if (inMemory) {
      return inMemory;
    }
    if (typeof document === 'undefined' || !document.cookie) {
      return null;
    }
    const match = document.cookie
      .split(';')
      .map(part => part.trim())
      .find(part => part.startsWith('bids_csrf='));
    return match ? decodeURIComponent(match.substring('bids_csrf='.length)) : null;
  }

  ensureSession(forceRefresh = false): Promise<boolean> {
    if (!forceRefresh && this.sessionChecked()) {
      return Promise.resolve(this.isAuthenticated());
    }
    if (this.pendingSessionCheck) {
      return this.pendingSessionCheck;
    }

    this.pendingSessionCheck = firstValueFrom(
      this.http.get<AuthSessionResponse>(`${getApiBaseUrl()}/auth/me`, { withCredentials: true }).pipe(
        tap(response => {
          this.user.set(response.user);
          this.csrfTokenSignal.set(response.csrf_token);
          this.sessionChecked.set(true);
        }),
        map(() => true),
        catchError(() => {
          this.clearSessionLocally(true);
          return of(false);
        })
      )
    ).finally(() => {
      this.pendingSessionCheck = null;
    });

    return this.pendingSessionCheck;
  }

  login(username: string, password: string, rememberMe: boolean): Observable<AuthSessionResponse> {
    return this.http.post<AuthSessionResponse>(
      `${getApiBaseUrl()}/auth/login`,
      {
        username: username.trim(),
        password,
        remember_me: rememberMe,
      },
      { withCredentials: true }
    ).pipe(
      tap(response => {
        this.user.set(response.user);
        this.csrfTokenSignal.set(response.csrf_token);
        this.sessionChecked.set(true);
      })
    );
  }

  logout(): Observable<{ status: string }> {
    return this.http.post<{ status: string }>(
      `${getApiBaseUrl()}/auth/logout`,
      {},
      { withCredentials: true }
    ).pipe(
      catchError(() => of({ status: 'logged_out' })),
      tap(() => {
        this.clearSessionLocally(true);
      })
    );
  }

  clearSessionLocally(markChecked = true): void {
    this.user.set(null);
    this.csrfTokenSignal.set(null);
    if (markChecked) {
      this.sessionChecked.set(true);
    }
  }
}
