import { HttpErrorResponse, HttpInterceptorFn } from '@angular/common/http';
import { inject } from '@angular/core';
import { Router } from '@angular/router';
import { catchError, throwError } from 'rxjs';
import { AuthService } from '../services/auth.service';
import { getApiBaseUrl } from '../config/runtime-config';

const UNSAFE_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

export const authInterceptor: HttpInterceptorFn = (req, next) => {
  const apiBase = getApiBaseUrl();
  const isApiCall = req.url.startsWith(apiBase) || req.url.startsWith('/api/');
  if (!isApiCall) {
    return next(req);
  }

  const auth = inject(AuthService);
  const router = inject(Router);
  const isLoginRequest = req.url.endsWith('/auth/login');
  const isMeRequest = req.url.endsWith('/auth/me');
  const isLogoutRequest = req.url.endsWith('/auth/logout');

  let headers = req.headers;
  if (UNSAFE_METHODS.has(req.method.toUpperCase()) && !isLoginRequest) {
    const csrfToken = auth.getCsrfToken();
    if (csrfToken) {
      headers = headers.set('X-CSRF-Token', csrfToken);
    }
  }

  const credentialedReq = req.clone({
    withCredentials: true,
    headers,
  });

  return next(credentialedReq).pipe(
    catchError((error: unknown) => {
      if (
        error instanceof HttpErrorResponse &&
        error.status === 401 &&
        !isLoginRequest &&
        !isMeRequest &&
        !isLogoutRequest
      ) {
        auth.clearSessionLocally(true);
        const currentUrl = router.url || '/';
        const basePath = currentUrl.split('?')[0];
        if (basePath !== '/login' && basePath !== '/') {
          void router.navigate(['/login'], {
            queryParams: { reason: 'expired', returnUrl: currentUrl },
          });
        }
      }
      return throwError(() => error);
    })
  );
};
