import { TestBed } from '@angular/core/testing';
import { provideHttpClient, withInterceptors } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ActivatedRouteSnapshot, Router, RouterStateSnapshot, UrlTree, provideRouter } from '@angular/router';
import { AuthService } from './services/auth.service';
import { authGuard, guestGuard } from './guards/auth.guard';
import { authInterceptor } from './interceptors/auth.interceptor';
import { routes } from './app.routes';
import { getApiBaseUrl } from './config/runtime-config';

describe('Authentication and route guards', () => {
  let httpMock: HttpTestingController;
  let auth: AuthService;
  let router: Router;

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [
        provideRouter(routes),
        provideHttpClient(withInterceptors([authInterceptor])),
        provideHttpClientTesting(),
      ],
    });
    httpMock = TestBed.inject(HttpTestingController);
    auth = TestBed.inject(AuthService);
    router = TestBed.inject(Router);
  });

  afterEach(() => {
    httpMock.verify();
  });

  it('authGuard redirects unauthenticated users to /login with returnUrl', async () => {
    const guardPromise = TestBed.runInInjectionContext(() =>
      authGuard({} as ActivatedRouteSnapshot, { url: '/dashboard' } as RouterStateSnapshot)
    );

    const req = httpMock.expectOne(`${getApiBaseUrl()}/auth/me`);
    expect(req.request.withCredentials).toBe(true);
    req.flush({ detail: 'Authentication required.' }, { status: 401, statusText: 'Unauthorized' });

    const result = await guardPromise;
    expect(result instanceof UrlTree).toBe(true);
    expect(router.serializeUrl(result as UrlTree)).toBe('/login?returnUrl=%2Fdashboard');
  });

  it('authGuard allows authenticated users and persists csrf token', async () => {
    const guardPromise = TestBed.runInInjectionContext(() =>
      authGuard({} as ActivatedRouteSnapshot, { url: '/dashboard' } as RouterStateSnapshot)
    );

    const req = httpMock.expectOne(`${getApiBaseUrl()}/auth/me`);
    req.flush({
      user: {
        user_id: 'u-1',
        username: 'analyst',
        last_login_at: null,
      },
      expires_at: '2026-12-22T00:00:00+00:00',
      remember_me: false,
      csrf_token: 'csrf-abc',
    });

    const result = await guardPromise;
    expect(result).toBe(true);
    expect(auth.isAuthenticated()).toBe(true);
    expect(auth.getCsrfToken()).toBe('csrf-abc');
  });

  it('guestGuard redirects authenticated users from /login to /dashboard', async () => {
    auth.user.set({
      user_id: 'u-1',
      username: 'analyst',
      last_login_at: null,
    });
    auth.sessionChecked.set(true);

    const result = await TestBed.runInInjectionContext(() =>
      guestGuard({} as ActivatedRouteSnapshot, { url: '/login' } as RouterStateSnapshot)
    );
    expect(result instanceof UrlTree).toBe(true);
    expect(router.serializeUrl(result as UrlTree)).toBe('/dashboard');
  });

  it('authInterceptor sends username/password only and attaches X-CSRF-Token on unsafe API calls', () => {
    auth.login('analyst', 'Secret!234', false).subscribe();
    const loginReq = httpMock.expectOne(`${getApiBaseUrl()}/auth/login`);
    expect(loginReq.request.withCredentials).toBe(true);
    expect(loginReq.request.body).toEqual({
      username: 'analyst',
      password: 'Secret!234',
      remember_me: false,
    });
    expect(loginReq.request.headers.has('X-CSRF-Token')).toBe(false);
    loginReq.flush({
      user: {
        user_id: 'u-1',
        username: 'analyst',
        last_login_at: null,
      },
      expires_at: '2026-12-22T00:00:00+00:00',
      remember_me: false,
      csrf_token: 'csrf-xyz',
    });

    auth.logout().subscribe();
    const logoutReq = httpMock.expectOne(`${getApiBaseUrl()}/auth/logout`);
    expect(logoutReq.request.withCredentials).toBe(true);
    expect(logoutReq.request.headers.get('X-CSRF-Token')).toBe('csrf-xyz');
    logoutReq.flush({ status: 'logged_out' });
    expect(auth.isAuthenticated()).toBe(false);
  });
});
