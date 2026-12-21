import {
  AfterViewInit,
  Component,
  ElementRef,
  OnDestroy,
  ViewChild,
  signal,
} from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { ActivatedRoute, Router, RouterLink } from '@angular/router';
import { HttpErrorResponse } from '@angular/common/http';
import { AuthService } from '../../services/auth.service';
import { mountLoginVaultScene } from '../../shared/three/login-vault-scene';
import {
  DisposableScene,
  isWebGLAvailable,
  prefersReducedMotion,
} from '../../shared/three/webgl-utils';

@Component({
  selector: 'app-login',
  standalone: true,
  imports: [CommonModule, FormsModule, RouterLink],
  templateUrl: './login.component.html',
  styleUrl: './login.component.css',
})
export class LoginComponent implements AfterViewInit, OnDestroy {
  @ViewChild('vaultHost') vaultHost?: ElementRef<HTMLElement>;

  username = '';
  password = '';
  rememberMe = false;

  readonly showPassword = signal(false);
  readonly loading = signal(false);
  readonly errorMessage = signal('');
  readonly usernameError = signal('');
  readonly passwordError = signal('');
  readonly sessionExpiredNotice = signal(false);
  readonly webglFallback = signal(false);

  private sceneHandle: DisposableScene | null = null;
  private returnUrl = '/dashboard';

  constructor(
    private auth: AuthService,
    private router: Router,
    private route: ActivatedRoute
  ) {
    const query = this.route.snapshot.queryParamMap;
    if (query.get('reason') === 'expired') {
      this.sessionExpiredNotice.set(true);
    }
    this.returnUrl = this.sanitizeReturnUrl(query.get('returnUrl'));
  }

  ngAfterViewInit(): void {
    const host = this.vaultHost?.nativeElement;
    if (!host) return;
    if (!isWebGLAvailable()) {
      this.webglFallback.set(true);
      return;
    }
    try {
      this.sceneHandle = mountLoginVaultScene(host, {
        reducedMotion: prefersReducedMotion(),
      });
    } catch {
      this.webglFallback.set(true);
    }
  }

  ngOnDestroy(): void {
    this.sceneHandle?.dispose();
    this.sceneHandle = null;
  }

  togglePasswordVisibility(): void {
    this.showPassword.update(current => !current);
  }

  submit(): void {
    if (this.loading()) return;

    this.errorMessage.set('');
    this.usernameError.set('');
    this.passwordError.set('');

    const trimmedUsername = this.username.trim();
    let valid = true;
    if (!trimmedUsername) {
      this.usernameError.set('Enter your username.');
      valid = false;
    } else if (trimmedUsername.length > 64) {
      this.usernameError.set('Username exceeds maximum allowed length.');
      valid = false;
    }

    if (!this.password) {
      this.passwordError.set('Enter your password.');
      valid = false;
    }

    if (!valid) return;

    this.loading.set(true);
    this.auth.login(trimmedUsername, this.password, this.rememberMe).subscribe({
      next: () => {
        this.loading.set(false);
        this.password = '';
        void this.router.navigateByUrl(this.returnUrl);
      },
      error: (err: HttpErrorResponse) => {
        this.loading.set(false);
        this.password = '';
        this.errorMessage.set(this.mapError(err));
      },
    });
  }

  private mapError(err: HttpErrorResponse): string {
    const detail =
      err.error && typeof err.error === 'object' && typeof err.error.detail === 'string'
        ? err.error.detail
        : '';
    if (err.status === 0) {
      return 'Authentication service is unreachable. Please verify that the backend API is online and accessible.';
    }
    if (err.status === 429) {
      return detail || 'Too many failed login attempts. Please wait a few minutes and try again.';
    }
    if (err.status === 401) {
      return detail || 'Invalid username or password.';
    }
    if (err.status === 403) {
      return detail || 'Request blocked by origin security policy.';
    }
    return detail || 'Unable to sign in right now. Please try again.';
  }

  private sanitizeReturnUrl(raw: string | null): string {
    if (!raw || !raw.startsWith('/') || raw.startsWith('//') || raw.startsWith('/login')) {
      return '/dashboard';
    }
    return raw;
  }
}
