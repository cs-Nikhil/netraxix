import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { provideHttpClient } from '@angular/common/http';
import { App } from './app';
import { routes } from './app.routes';

describe('App', () => {
  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [App],
      providers: [provideRouter(routes), provideHttpClient()],
    }).compileComponents();
  });

  it('should create the app', () => {
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    expect(app).toBeTruthy();
  });

  it('should hide dashboard shell on public routes and render it on protected routes', async () => {
    const fixture = TestBed.createComponent(App);
    fixture.componentInstance.isPublicRoute.set(true);
    await fixture.whenStable();
    const compiled = fixture.nativeElement as HTMLElement;
    expect(compiled.querySelector('.sidebar')).toBeNull();

    fixture.componentInstance.isPublicRoute.set(false);
    fixture.detectChanges();
    await fixture.whenStable();
    expect(compiled.querySelector('.app-tag')?.textContent).toContain('NETRAXIS');
  });
});
