import { Routes } from '@angular/router';
import { DashboardComponent } from './pages/dashboard/dashboard.component';
import { AlertsComponent } from './pages/alerts/alerts.component';
import { NetworkComponent } from './pages/network/network.component';
import { CsvAnalysisComponent } from './pages/csv-analysis/csv-analysis.component';
import { authGuard, guestGuard } from './guards/auth.guard';

export const routes: Routes = [
  {
    path: '',
    pathMatch: 'full',
    loadComponent: () =>
      import('./pages/landing/landing.component').then(m => m.LandingComponent),
  },
  {
    path: 'login',
    canActivate: [guestGuard],
    loadComponent: () =>
      import('./pages/login/login.component').then(m => m.LoginComponent),
  },
  { path: 'dashboard', component: DashboardComponent, canActivate: [authGuard] },
  { path: 'alerts', component: AlertsComponent, canActivate: [authGuard] },
  { path: 'network', component: NetworkComponent, canActivate: [authGuard] },
  { path: 'csv-analysis', component: CsvAnalysisComponent, canActivate: [authGuard] },
  { path: '**', redirectTo: '' },
];
