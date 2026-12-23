import {
  AfterViewInit,
  ChangeDetectorRef,
  Component,
  ElementRef,
  HostListener,
  OnDestroy,
  OnInit,
  ViewChild,
} from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { ApiService, AlertItem } from '../../services/api.service';
import { AlertBreakdown, buildAlertBreakdown } from './alert-evidence';
import type {
  AlertsThreatSceneHandle,
  ThreatArcInput,
} from '../../shared/three/alerts-threat-3d-scene';

function checkWebGL(): boolean {
  if (typeof window === 'undefined' || typeof document === 'undefined') return false;
  try {
    const c = document.createElement('canvas');
    return !!(c.getContext('webgl2') || c.getContext('webgl') || c.getContext('experimental-webgl'));
  } catch {
    return false;
  }
}

function checkReducedMotion(): boolean {
  return (
    typeof window !== 'undefined' &&
    !!window.matchMedia &&
    window.matchMedia('(prefers-reduced-motion: reduce)').matches
  );
}

@Component({
  selector: 'app-alerts',
  standalone: true,
  imports: [CommonModule, FormsModule],
  templateUrl: './alerts.component.html',
  styleUrl: './alerts.component.css',
})
export class AlertsComponent implements OnInit, AfterViewInit, OnDestroy {
  @ViewChild('hero3dHost') hero3dHost?: ElementRef<HTMLElement>;

  alerts: AlertItem[] = [];
  readonly pageSize = 25;
  readonly riskPills = ['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
  readonly skeletonRows = [0, 1, 2, 3, 4, 5];

  currentPage = 1;
  totalAlerts = 0;
  totalPages = 0;
  selectedAlert: AlertItem | null = null;
  selectedBreakdown: AlertBreakdown | null = null;
  evidenceView: 'explained' | 'raw' = 'explained';
  isModalOpen = false;
  alertsLoading = false;
  loadError = '';
  webglFallback = false;

  // Filter state
  filterSourceIp = '';
  filterRiskLevel = 'ALL';
  filterAlertType = 'ALL';
  filterStartDate = '';
  filterEndDate = '';

  private sceneHandle: AlertsThreatSceneHandle | null = null;
  private destroyed = false;

  constructor(private api: ApiService, private cdr: ChangeDetectorRef) {}

  ngOnInit(): void {
    this.applyAlertFilters();
  }

  ngAfterViewInit(): void {
    void this.mountHeroScene();
  }

  ngOnDestroy(): void {
    this.destroyed = true;
    this.sceneHandle?.dispose();
    this.sceneHandle = null;
  }

  @HostListener('document:keydown.escape')
  onEscape(): void {
    if (this.isModalOpen) {
      this.closeModal();
    }
  }

  private async mountHeroScene(): Promise<void> {
    const host = this.hero3dHost?.nativeElement;
    if (!host) return;
    if (!checkWebGL()) {
      this.webglFallback = true;
      this.cdr.detectChanges();
      return;
    }
    try {
      const mod = await import('../../shared/three/alerts-threat-3d-scene');
      if (this.destroyed || !this.hero3dHost?.nativeElement) return;
      this.sceneHandle = mod.mountAlertsThreat3DScene(
        this.hero3dHost.nativeElement,
        this.toArcs(this.alerts),
        { reducedMotion: checkReducedMotion() }
      );
    } catch {
      this.webglFallback = true;
      this.cdr.detectChanges();
    }
  }

  private toArcs(items: AlertItem[]): ThreatArcInput[] {
    return items.map((a) => ({
      sourceIp: String(a.Source_IP || ''),
      destIp: String(a.Destination_IP || ''),
      riskLevel: a.Risk_Level,
      riskScore: a.Risk_Score,
    }));
  }

  applyAlertFilters(): void {
    this.currentPage = 1;
    this.loadAlertsPage();
  }

  setRiskPill(level: string): void {
    if (this.filterRiskLevel === level) return;
    this.filterRiskLevel = level;
    this.applyAlertFilters();
  }

  private loadAlertsPage(): void {
    this.alertsLoading = true;
    this.loadError = '';
    this.cdr.detectChanges();
    this.api
      .getAlerts({
        source_ip: this.filterSourceIp,
        risk_level: this.filterRiskLevel,
        alert_type: this.filterAlertType,
        start_date: this.filterStartDate,
        end_date: this.filterEndDate,
        page: this.currentPage,
        page_size: this.pageSize,
      })
      .subscribe({
        next: (res) => {
          if (this.destroyed) return;
          this.alerts = res.items || [];
          this.totalAlerts = res.total || 0;
          this.totalPages = res.total_pages || 0;
          this.alertsLoading = false;
          this.sceneHandle?.setAlerts(this.toArcs(this.alerts));
          this.cdr.detectChanges();
        },
        error: () => {
          if (this.destroyed) return;
          this.alertsLoading = false;
          this.loadError = 'Unable to load alerts right now. Verify the backend API is running and reachable.';
          this.cdr.detectChanges();
        },
      });
  }

  pageRiskCount(level: string): number {
    return this.alerts.filter((a) => a.Risk_Level === level).length;
  }

  goToPage(page: number): void {
    if (page < 1 || page > this.totalPages || page === this.currentPage || this.alertsLoading) return;
    this.currentPage = page;
    this.loadAlertsPage();
  }

  previousPage(): void { this.goToPage(this.currentPage - 1); }
  nextPage(): void { this.goToPage(this.currentPage + 1); }

  get firstDisplayedAlert(): number {
    return this.totalAlerts ? (this.currentPage - 1) * this.pageSize + 1 : 0;
  }
  get lastDisplayedAlert(): number {
    return Math.min(this.currentPage * this.pageSize, this.totalAlerts);
  }
  get pageNumbers(): number[] {
    if (!this.totalPages) return [];
    const start = Math.max(1, Math.min(this.currentPage - 2, this.totalPages - 4));
    const end = Math.min(this.totalPages, start + 4);
    return Array.from({ length: end - start + 1 }, (_, index) => start + index);
  }

  resetFilters(): void {
    this.filterSourceIp = '';
    this.filterRiskLevel = 'ALL';
    this.filterAlertType = 'ALL';
    this.filterStartDate = '';
    this.filterEndDate = '';
    this.applyAlertFilters();
  }

  openAlertModal(alert: AlertItem): void {
    this.selectedAlert = alert;
    this.selectedBreakdown = buildAlertBreakdown(alert);
    this.evidenceView = 'explained';
    this.isModalOpen = true;
    this.cdr.detectChanges();
  }

  closeModal(): void {
    this.isModalOpen = false;
    this.selectedAlert = null;
    this.selectedBreakdown = null;
    this.cdr.detectChanges();
  }

  setEvidenceView(view: 'explained' | 'raw'): void {
    this.evidenceView = view;
    this.cdr.detectChanges();
  }
}
