import { Component, OnDestroy, signal } from '@angular/core';
import {
  NavigationEnd,
  Router,
  RouterLink,
  RouterLinkActive,
  RouterOutlet,
} from '@angular/router';
import { CommonModule } from '@angular/common';
import { Subscription, filter } from 'rxjs';
import { AuthService } from './services/auth.service';
import { getApiHostLabel } from './config/runtime-config';

@Component({
  selector: 'app-root',
  standalone: true,
  imports: [CommonModule, RouterOutlet, RouterLink, RouterLinkActive],
  templateUrl: './app.html',
  styleUrl: './app.css'
})
export class App implements OnDestroy {
  sidebarCollapsed = false;
  readonly apiHostLabel = getApiHostLabel();
  readonly isPublicRoute = signal<boolean>(this.checkPublicUrl(this.initialPath()));
  readonly loggingOut = signal(false);
  private readonly routerSub: Subscription;

  constructor(
    public auth: AuthService,
    private router: Router
  ) {
    this.routerSub = this.router.events
      .pipe(filter((event): event is NavigationEnd => event instanceof NavigationEnd))
      .subscribe(event => {
        this.isPublicRoute.set(this.checkPublicUrl(event.urlAfterRedirects || event.url));
      });
  }

  ngOnDestroy(): void {
    this.routerSub.unsubscribe();
  }

  toggleSidebar(): void {
    this.sidebarCollapsed = !this.sidebarCollapsed;
  }

  signOut(): void {
    if (this.loggingOut()) return;
    this.loggingOut.set(true);
    this.auth.logout().subscribe({
      next: () => {
        this.loggingOut.set(false);
        void this.router.navigate(['/']);
      },
      error: () => {
        this.loggingOut.set(false);
        this.auth.clearSessionLocally(true);
        void this.router.navigate(['/']);
      },
    });
  }

  private initialPath(): string {
    if (typeof window !== 'undefined' && window.location) {
      return window.location.pathname || '/';
    }
    return '/';
  }

  private checkPublicUrl(rawUrl: string): boolean {
    const path = (rawUrl || '/').split('?')[0].split('#')[0];
    return path === '/' || path === '' || path === '/login';
  }
}
