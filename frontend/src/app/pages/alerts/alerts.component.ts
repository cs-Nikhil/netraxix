import { Component, OnInit } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { ApiService, AlertItem } from '../../services/api.service';

@Component({
  selector: 'app-alerts',
  standalone: true,
  imports: [CommonModule, FormsModule],
  templateUrl: './alerts.component.html',
  styleUrl: './alerts.component.css'
})
export class AlertsComponent implements OnInit {
  alerts: AlertItem[] = [];
  readonly pageSize = 25;
  currentPage = 1;
  totalAlerts = 0;
  totalPages = 0;
  selectedAlert: AlertItem | null = null;
  isModalOpen = false;
  alertsLoading = false;

  // Filter state
  filterSourceIp = '';
  filterRiskLevel = 'ALL';
  filterAlertType = 'ALL';
  filterStartDate = '';
  filterEndDate = '';

  constructor(private api: ApiService) {}

  ngOnInit(): void {
    this.applyAlertFilters();
  }

  applyAlertFilters(): void {
    this.currentPage = 1;
    this.loadAlertsPage();
  }

  private loadAlertsPage(): void {
    this.alertsLoading = true;
    this.api.getAlerts({
      source_ip: this.filterSourceIp,
      risk_level: this.filterRiskLevel,
      alert_type: this.filterAlertType,
      start_date: this.filterStartDate,
      end_date: this.filterEndDate,
      page: this.currentPage,
      page_size: this.pageSize
    }).subscribe({
      next: (res) => {
        this.alerts = res.items;
        this.totalAlerts = res.total;
        this.totalPages = res.total_pages;
        this.alertsLoading = false;
      },
      error: (err) => {
        console.error('Error loading alerts', err);
        this.alertsLoading = false;
      }
    });
  }

  goToPage(page: number): void {
    if (page < 1 || page > this.totalPages || page === this.currentPage || this.alertsLoading) return;
    this.currentPage = page;
    this.loadAlertsPage();
  }

  previousPage(): void { this.goToPage(this.currentPage - 1); }
  nextPage(): void { this.goToPage(this.currentPage + 1); }

  get firstDisplayedAlert(): number { return this.totalAlerts ? (this.currentPage - 1) * this.pageSize + 1 : 0; }
  get lastDisplayedAlert(): number { return Math.min(this.currentPage * this.pageSize, this.totalAlerts); }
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
    this.isModalOpen = true;
  }

  closeModal(): void {
    this.isModalOpen = false;
    this.selectedAlert = null;
  }
}
