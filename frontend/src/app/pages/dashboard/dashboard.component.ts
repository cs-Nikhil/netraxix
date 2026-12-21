import { Component, OnInit, ElementRef, ViewChild, AfterViewInit } from '@angular/core';
import { CommonModule } from '@angular/common';
import { ApiService, KPIs, ChartCategoryItem, TopSuspiciousIP, TimelinesResponse } from '../../services/api.service';
import Chart from 'chart.js/auto';

@Component({
  selector: 'app-dashboard',
  standalone: true,
  imports: [CommonModule],
  templateUrl: './dashboard.component.html',
  styleUrl: './dashboard.component.css'
})
export class DashboardComponent implements OnInit {
  kpis: KPIs | null = null;
  loading = true;

  timelineResolution: 'hourly' | 'daily' = 'hourly';

  private timelineChart: Chart | null = null;
  private riskChart: Chart | null = null;
  private topIpsChart: Chart | null = null;
  private destChart: Chart | null = null;
  private protoChart: Chart | null = null;
  private portChart: Chart | null = null;

  @ViewChild('timelineCanvas') timelineCanvas!: ElementRef<HTMLCanvasElement>;
  @ViewChild('riskCanvas') riskCanvas!: ElementRef<HTMLCanvasElement>;
  @ViewChild('topIpsCanvas') topIpsCanvas!: ElementRef<HTMLCanvasElement>;
  @ViewChild('destCanvas') destCanvas!: ElementRef<HTMLCanvasElement>;
  @ViewChild('protoCanvas') protoCanvas!: ElementRef<HTMLCanvasElement>;
  @ViewChild('portCanvas') portCanvas!: ElementRef<HTMLCanvasElement>;

  constructor(private api: ApiService) {}

  ngOnInit(): void {
    this.loadData();
  }

  loadData(): void {
    this.loading = true;
    
    this.api.getKPIs().subscribe({
      next: (res) => {
        this.kpis = res;
        this.loading = false;
      },
      error: (err) => {
        console.error('Error loading KPIs', err);
        this.loading = false;
      }
    });

    this.api.getTimelines(this.timelineResolution).subscribe({
      next: (res) => this.renderTimelineChart(res),
      error: (err) => console.error('Error loading timelines', err)
    });

    this.api.getRiskDistribution().subscribe({
      next: (res) => this.renderRiskChart(res)
    });

    this.api.getTopSuspiciousIPs(10).subscribe({
      next: (res) => this.renderTopIpsChart(res)
    });

    this.api.getDestinationAnalysis(10).subscribe({
      next: (res) => this.renderDestChart(res)
    });

    this.api.getProtocolDistribution().subscribe({
      next: (res) => this.renderProtoChart(res)
    });

    this.api.getPortDistribution(10).subscribe({
      next: (res) => this.renderPortChart(res)
    });
  }

  setTimelineResolution(res: 'hourly' | 'daily'): void {
    this.timelineResolution = res;
    this.api.getTimelines(res).subscribe({
      next: (data) => this.renderTimelineChart(data),
      error: (err) => console.error('Error updating timeline resolution', err)
    });
  }

  private renderTimelineChart(data: TimelinesResponse): void {
    if (!this.timelineCanvas) return;
    if (this.timelineChart) this.timelineChart.destroy();

    let labels: string[] = [];
    let eventCounts: number[] = [];
    let alertCounts: number[] = [];

    if (data.timeline && data.timeline.length) {
      labels = data.timeline.map(item => item.timestamp);
      eventCounts = data.timeline.map(item => item.network_events);
      alertCounts = data.timeline.map(item => item.security_alerts);
    } else {
      labels = data.event_timeline.map(item => item._id.toString());
      eventCounts = data.event_timeline.map(item => item.count);
      const alertMap = new Map<string, number>();
      data.alert_timeline.forEach(item => alertMap.set(item._id.toString(), item.count));
      alertCounts = labels.map(label => alertMap.get(label) || 0);
    }

    this.timelineChart = new Chart(this.timelineCanvas.nativeElement, {
      type: 'line',
      data: {
        labels: labels,
        datasets: [
          {
            label: 'Network Events',
            data: eventCounts,
            borderColor: '#3b82f6',
            backgroundColor: 'rgba(59, 130, 246, 0.1)',
            fill: true,
            tension: 0.3
          },
          {
            label: 'Security Alerts',
            data: alertCounts,
            borderColor: '#ef4444',
            backgroundColor: 'rgba(239, 68, 68, 0.2)',
            fill: true,
            tension: 0.3
          }
        ]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { labels: { color: '#94a3b8' } } },
        scales: {
          x: { ticks: { color: '#64748b' }, grid: { color: '#1e293b' } },
          y: { ticks: { color: '#64748b' }, grid: { color: '#1e293b' } }
        }
      }
    });
  }

  private renderRiskChart(data: ChartCategoryItem[]): void {
    if (!this.riskCanvas) return;
    if (this.riskChart) this.riskChart.destroy();

    const levelOrder = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
    const countMap = new Map<string, number>();
    data.forEach(item => countMap.set(item._id.toString().toUpperCase(), item.count));

    const labels = levelOrder;
    const values = levelOrder.map(l => countMap.get(l) || 0);
    const colors = ['#22c55e', '#f59e0b', '#ef4444', '#991b1b'];

    this.riskChart = new Chart(this.riskCanvas.nativeElement, {
      type: 'doughnut',
      data: {
        labels: labels,
        datasets: [{
          data: values,
          backgroundColor: colors,
          borderWidth: 2,
          borderColor: '#0f172a'
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: { position: 'bottom', labels: { color: '#94a3b8' } }
        }
      }
    });
  }

  private renderTopIpsChart(data: TopSuspiciousIP[]): void {
    if (!this.topIpsCanvas) return;
    if (this.topIpsChart) this.topIpsChart.destroy();

    const labels = data.map(item => item._id);
    const counts = data.map(item => item.Alert_Count);
    const risks = data.map(item => item.Max_Risk);

    this.topIpsChart = new Chart(this.topIpsCanvas.nativeElement, {
      type: 'bar',
      data: {
        labels: labels,
        datasets: [{
          label: 'Alert Count',
          data: counts,
          backgroundColor: '#ef4444',
          borderRadius: 4
        }]
      },
      options: {
        indexAxis: 'y',
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: { display: false },
          tooltip: {
            callbacks: {
              afterBody: (items) => {
                const idx = items[0].dataIndex;
                return `Max Risk Score: ${risks[idx]}`;
              }
            }
          }
        },
        scales: {
          x: { ticks: { color: '#64748b' }, grid: { color: '#1e293b' } },
          y: { ticks: { color: '#94a3b8' }, grid: { color: '#1e293b' } }
        }
      }
    });
  }

  private renderDestChart(data: ChartCategoryItem[]): void {
    if (!this.destCanvas) return;
    if (this.destChart) this.destChart.destroy();

    const labels = data.map(item => item._id.toString());
    const counts = data.map(item => item.count);

    this.destChart = new Chart(this.destCanvas.nativeElement, {
      type: 'bar',
      data: {
        labels: labels,
        datasets: [{
          label: 'Connections',
          data: counts,
          backgroundColor: '#3b82f6',
          borderRadius: 4
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { ticks: { color: '#64748b' }, grid: { color: '#1e293b' } },
          y: { ticks: { color: '#64748b' }, grid: { color: '#1e293b' } }
        }
      }
    });
  }

  private renderProtoChart(data: ChartCategoryItem[]): void {
    if (!this.protoCanvas) return;
    if (this.protoChart) this.protoChart.destroy();

    const labels = data.map(item => item._id.toString());
    const counts = data.map(item => item.count);

    this.protoChart = new Chart(this.protoCanvas.nativeElement, {
      type: 'pie',
      data: {
        labels: labels,
        datasets: [{
          data: counts,
          backgroundColor: ['#06b6d4', '#8b5cf6', '#f43f5e'],
          borderWidth: 2,
          borderColor: '#0f172a'
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: { position: 'bottom', labels: { color: '#94a3b8' } }
        }
      }
    });
  }

  private renderPortChart(data: ChartCategoryItem[]): void {
    if (!this.portCanvas) return;
    if (this.portChart) this.portChart.destroy();

    const labels = data.map(item => `Port ${item._id}`);
    const counts = data.map(item => item.count);

    this.portChart = new Chart(this.portCanvas.nativeElement, {
      type: 'bar',
      data: {
        labels: labels,
        datasets: [{
          label: 'Target Frequency',
          data: counts,
          backgroundColor: '#10b981',
          borderRadius: 4
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { ticks: { color: '#64748b' }, grid: { color: '#1e293b' } },
          y: { ticks: { color: '#64748b' }, grid: { color: '#1e293b' } }
        }
      }
    });
  }
}
