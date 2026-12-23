import {
  ChangeDetectorRef,
  Component,
  ElementRef,
  OnDestroy,
  OnInit,
  ViewChild,
} from '@angular/core';
import { CommonModule } from '@angular/common';
import {
  ApiService,
  ChartCategoryItem,
  KPIs,
  TimelinesResponse,
  TopSuspiciousIP,
} from '../../services/api.service';
import Chart from 'chart.js/auto';

interface RiskSummaryItem {
  level: string;
  count: number;
  color: string;
}

interface ProtoSummaryItem {
  label: string;
  count: number;
  color: string;
}

@Component({
  selector: 'app-dashboard',
  standalone: true,
  imports: [CommonModule],
  templateUrl: './dashboard.component.html',
  styleUrl: './dashboard.component.css',
})
export class DashboardComponent implements OnInit, OnDestroy {
  kpis: KPIs | null = null;
  displayKpis = {
    total_events: 0,
    normal_events: 0,
    anomalies: 0,
    lm_alerts: 0,
    high_critical_alerts: 0,
    suspicious_hosts: 0,
  };

  loading = true;
  refreshing = false;
  lastUpdated = '';
  timelineResolution: 'hourly' | 'daily' = 'hourly';

  riskSummary: RiskSummaryItem[] = [];
  totalRiskAlerts = 0;
  protoSummary: ProtoSummaryItem[] = [];
  totalProtoEvents = 0;

  private timelineChart: Chart | null = null;
  private riskChart: Chart | null = null;
  private topIpsChart: Chart | null = null;
  private destChart: Chart | null = null;
  private protoChart: Chart | null = null;
  private portChart: Chart | null = null;

  private countRafId: number | null = null;
  private destroyed = false;
  private pendingRequests = 0;
  private readonly reducedMotion =
    typeof window !== 'undefined' &&
    !!window.matchMedia &&
    window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  @ViewChild('timelineCanvas') timelineCanvas?: ElementRef<HTMLCanvasElement>;
  @ViewChild('riskCanvas') riskCanvas?: ElementRef<HTMLCanvasElement>;
  @ViewChild('topIpsCanvas') topIpsCanvas?: ElementRef<HTMLCanvasElement>;
  @ViewChild('destCanvas') destCanvas?: ElementRef<HTMLCanvasElement>;
  @ViewChild('protoCanvas') protoCanvas?: ElementRef<HTMLCanvasElement>;
  @ViewChild('portCanvas') portCanvas?: ElementRef<HTMLCanvasElement>;

  constructor(private api: ApiService, private cdr: ChangeDetectorRef) {}

  ngOnInit(): void {
    this.loadData();
  }

  ngOnDestroy(): void {
    this.destroyed = true;
    if (this.countRafId !== null) {
      cancelAnimationFrame(this.countRafId);
      this.countRafId = null;
    }
    this.destroyAllCharts();
  }

  loadData(): void {
    const isInitial = this.kpis === null;
    this.loading = isInitial;
    this.refreshing = true;
    this.pendingRequests = 7;
    this.cdr.detectChanges();

    const done = () => {
      this.pendingRequests = Math.max(0, this.pendingRequests - 1);
      if (this.pendingRequests === 0) {
        this.refreshing = false;
        this.lastUpdated = new Date().toLocaleTimeString([], {
          hour: '2-digit',
          minute: '2-digit',
          second: '2-digit',
        });
      }
      if (!this.destroyed) this.cdr.detectChanges();
    };

    this.api.getKPIs().subscribe({
      next: (res) => {
        if (this.destroyed) return;
        this.kpis = res;
        this.loading = false;
        this.animateKpiCounters(res);
        done();
      },
      error: (err) => {
        console.error('Error loading KPIs', err);
        this.loading = false;
        done();
      },
    });

    this.api.getTimelines(this.timelineResolution).subscribe({
      next: (res) => {
        if (!this.destroyed) this.renderTimelineChart(res);
        done();
      },
      error: (err) => {
        console.error('Error loading timelines', err);
        done();
      },
    });

    this.api.getRiskDistribution().subscribe({
      next: (res) => {
        if (!this.destroyed) this.renderRiskChart(res);
        done();
      },
      error: () => done(),
    });

    this.api.getTopSuspiciousIPs(10).subscribe({
      next: (res) => {
        if (!this.destroyed) this.renderTopIpsChart(res);
        done();
      },
      error: () => done(),
    });

    this.api.getDestinationAnalysis(10).subscribe({
      next: (res) => {
        if (!this.destroyed) this.renderDestChart(res);
        done();
      },
      error: () => done(),
    });

    this.api.getProtocolDistribution().subscribe({
      next: (res) => {
        if (!this.destroyed) this.renderProtoChart(res);
        done();
      },
      error: () => done(),
    });

    this.api.getPortDistribution(10).subscribe({
      next: (res) => {
        if (!this.destroyed) this.renderPortChart(res);
        done();
      },
      error: () => done(),
    });
  }

  setTimelineResolution(res: 'hourly' | 'daily'): void {
    if (this.timelineResolution === res) return;
    this.timelineResolution = res;
    this.cdr.detectChanges();
    this.api.getTimelines(res).subscribe({
      next: (data) => {
        if (!this.destroyed) {
          this.renderTimelineChart(data);
          this.cdr.detectChanges();
        }
      },
      error: (err) => console.error('Error updating timeline resolution', err),
    });
  }

  sharePct(value: number | undefined): number {
    const total = this.kpis?.total_events || 0;
    if (!total || !value) return 0;
    return Math.min(100, (value / total) * 100);
  }

  private animateKpiCounters(target: KPIs): void {
    if (this.countRafId !== null) {
      cancelAnimationFrame(this.countRafId);
      this.countRafId = null;
    }
    const keys: Array<keyof typeof this.displayKpis> = [
      'total_events',
      'normal_events',
      'anomalies',
      'lm_alerts',
      'high_critical_alerts',
      'suspicious_hosts',
    ];
    if (this.reducedMotion) {
      for (const k of keys) this.displayKpis[k] = target[k] ?? 0;
      this.cdr.detectChanges();
      return;
    }

    const startVals = { ...this.displayKpis };
    const startTime = performance.now();
    const duration = 850;

    const tick = (now: number) => {
      if (this.destroyed) return;
      const t = Math.min(1, (now - startTime) / duration);
      // Ease-out cubic for crisp deceleration
      const eased = 1 - Math.pow(1 - t, 3);
      for (const k of keys) {
        const from = startVals[k];
        const to = target[k] ?? 0;
        this.displayKpis[k] = Math.round(from + (to - from) * eased);
      }
      this.cdr.detectChanges();
      if (t < 1) {
        this.countRafId = requestAnimationFrame(tick);
      } else {
        this.countRafId = null;
      }
    };
    this.countRafId = requestAnimationFrame(tick);
  }

  private destroyAllCharts(): void {
    this.timelineChart?.destroy();
    this.riskChart?.destroy();
    this.topIpsChart?.destroy();
    this.destChart?.destroy();
    this.protoChart?.destroy();
    this.portChart?.destroy();
    this.timelineChart = this.riskChart = this.topIpsChart = this.destChart = this.protoChart = this.portChart = null;
  }

  private makeVerticalGradient(
    ctx: CanvasRenderingContext2D,
    topColor: string,
    bottomColor: string,
    height = 260
  ): CanvasGradient {
    const grad = ctx.createLinearGradient(0, 0, 0, height);
    grad.addColorStop(0, topColor);
    grad.addColorStop(1, bottomColor);
    return grad;
  }

  private makeHorizontalGradient(
    ctx: CanvasRenderingContext2D,
    leftColor: string,
    rightColor: string,
    width = 360
  ): CanvasGradient {
    const grad = ctx.createLinearGradient(0, 0, width, 0);
    grad.addColorStop(0, leftColor);
    grad.addColorStop(1, rightColor);
    return grad;
  }

  private chartAnim(duration = 750): false | { duration: number; easing: 'easeOutQuart' } {
    return this.reducedMotion ? false : { duration, easing: 'easeOutQuart' };
  }

  private renderTimelineChart(data: TimelinesResponse): void {
    const canvas = this.timelineCanvas?.nativeElement;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;
    this.timelineChart?.destroy();

    let labels: string[] = [];
    let eventCounts: number[] = [];
    let alertCounts: number[] = [];

    if (data.timeline && data.timeline.length) {
      labels = data.timeline.map((item) => item.timestamp);
      eventCounts = data.timeline.map((item) => item.network_events);
      alertCounts = data.timeline.map((item) => item.security_alerts);
    } else {
      labels = data.event_timeline.map((item) => item._id.toString());
      eventCounts = data.event_timeline.map((item) => item.count);
      const alertMap = new Map<string, number>();
      data.alert_timeline.forEach((item) => alertMap.set(item._id.toString(), item.count));
      alertCounts = labels.map((label) => alertMap.get(label) || 0);
    }

    const eventFill = this.makeVerticalGradient(ctx, 'rgba(56, 189, 248, 0.32)', 'rgba(56, 189, 248, 0.0)');
    const alertFill = this.makeVerticalGradient(ctx, 'rgba(251, 113, 133, 0.36)', 'rgba(251, 113, 133, 0.0)');

    this.timelineChart = new Chart(ctx, {
      type: 'line',
      data: {
        labels,
        datasets: [
          {
            label: 'Network Events',
            data: eventCounts,
            borderColor: '#38bdf8',
            backgroundColor: eventFill,
            borderWidth: 2.2,
            pointRadius: labels.length > 50 ? 0 : 2.5,
            pointHoverRadius: 5,
            pointBackgroundColor: '#38bdf8',
            fill: true,
            tension: 0.35,
          },
          {
            label: 'Security Alerts',
            data: alertCounts,
            borderColor: '#fb7185',
            backgroundColor: alertFill,
            borderWidth: 2.2,
            pointRadius: labels.length > 50 ? 0 : 2.5,
            pointHoverRadius: 5,
            pointBackgroundColor: '#fb7185',
            fill: true,
            tension: 0.35,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        animation: this.chartAnim(900),
        interaction: { mode: 'index', intersect: false },
        plugins: {
          legend: {
            position: 'top',
            align: 'end',
            labels: { color: '#a5bddb', usePointStyle: true, boxWidth: 8, padding: 14 },
          },
          tooltip: {
            backgroundColor: 'rgba(6, 13, 27, 0.94)',
            borderColor: '#2e517d',
            borderWidth: 1,
            titleColor: '#f0f7ff',
            bodyColor: '#c3d7f0',
            padding: 10,
          },
        },
        scales: {
          x: {
            ticks: { color: '#6f89a8', maxRotation: 30, autoSkip: true, maxTicksLimit: 14 },
            grid: { color: 'rgba(30, 51, 80, 0.4)' },
          },
          y: {
            ticks: { color: '#6f89a8' },
            grid: { color: 'rgba(30, 51, 80, 0.45)' },
            beginAtZero: true,
          },
        },
      },
    });
  }

  private renderRiskChart(data: ChartCategoryItem[]): void {
    const canvas = this.riskCanvas?.nativeElement;
    if (!canvas) return;
    this.riskChart?.destroy();

    const levelOrder = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
    const colors = ['#34d399', '#f59e0b', '#fb7185', '#be123c'];
    const countMap = new Map<string, number>();
    data.forEach((item) => countMap.set(item._id.toString().toUpperCase(), item.count));

    const values = levelOrder.map((l) => countMap.get(l) || 0);
    this.riskSummary = levelOrder.map((level, i) => ({ level, count: values[i], color: colors[i] }));
    this.totalRiskAlerts = values.reduce((a, b) => a + b, 0);

    this.riskChart = new Chart(canvas, {
      type: 'doughnut',
      data: {
        labels: levelOrder,
        datasets: [
          {
            data: values,
            backgroundColor: colors,
            borderWidth: 3,
            borderColor: '#0c1729',
            hoverOffset: 8,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: '72%',
        animation: this.chartAnim(950),
        plugins: {
          legend: { display: false },
          tooltip: {
            backgroundColor: 'rgba(6, 13, 27, 0.94)',
            borderColor: '#2e517d',
            borderWidth: 1,
            padding: 10,
          },
        },
      },
    });
  }

  private renderTopIpsChart(data: TopSuspiciousIP[]): void {
    const canvas = this.topIpsCanvas?.nativeElement;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;
    this.topIpsChart?.destroy();

    const labels = data.map((item) => item._id);
    const counts = data.map((item) => item.Alert_Count);
    const risks = data.map((item) => item.Max_Risk);
    const barGrad = this.makeHorizontalGradient(ctx, 'rgba(244, 63, 94, 0.65)', '#fb7185', 380);

    this.topIpsChart = new Chart(ctx, {
      type: 'bar',
      data: {
        labels,
        datasets: [
          {
            label: 'Alert Count',
            data: counts,
            backgroundColor: barGrad,
            borderRadius: 5,
            borderSkipped: false,
          },
        ],
      },
      options: {
        indexAxis: 'y',
        responsive: true,
        maintainAspectRatio: false,
        animation: this.chartAnim(850),
        plugins: {
          legend: { display: false },
          tooltip: {
            backgroundColor: 'rgba(6, 13, 27, 0.94)',
            borderColor: '#2e517d',
            borderWidth: 1,
            callbacks: {
              afterBody: (items) => `Max Risk Score: ${risks[items[0].dataIndex]}`,
            },
          },
        },
        scales: {
          x: { ticks: { color: '#6f89a8' }, grid: { color: 'rgba(30, 51, 80, 0.45)' } },
          y: {
            ticks: { color: '#a5bddb', font: { family: 'ui-monospace, monospace', size: 11 } },
            grid: { display: false },
          },
        },
      },
    });
  }

  private renderDestChart(data: ChartCategoryItem[]): void {
    const canvas = this.destCanvas?.nativeElement;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;
    this.destChart?.destroy();

    const labels = data.map((item) => item._id.toString());
    const counts = data.map((item) => item.count);
    const barGrad = this.makeVerticalGradient(ctx, '#38bdf8', 'rgba(37, 99, 235, 0.45)');

    this.destChart = new Chart(ctx, {
      type: 'bar',
      data: {
        labels,
        datasets: [
          {
            label: 'Connections',
            data: counts,
            backgroundColor: barGrad,
            borderRadius: { topLeft: 5, topRight: 5 },
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        animation: this.chartAnim(850),
        plugins: {
          legend: { display: false },
          tooltip: {
            backgroundColor: 'rgba(6, 13, 27, 0.94)',
            borderColor: '#2e517d',
            borderWidth: 1,
          },
        },
        scales: {
          x: {
            ticks: { color: '#8aa3c2', maxRotation: 35, autoSkip: true, font: { size: 10 } },
            grid: { display: false },
          },
          y: { ticks: { color: '#6f89a8' }, grid: { color: 'rgba(30, 51, 80, 0.45)' } },
        },
      },
    });
  }

  private renderProtoChart(data: ChartCategoryItem[]): void {
    const canvas = this.protoCanvas?.nativeElement;
    if (!canvas) return;
    this.protoChart?.destroy();

    const palette = ['#22d3ee', '#a78bfa', '#fb7185', '#34d399'];
    const labels = data.map((item) => item._id.toString());
    const counts = data.map((item) => item.count);
    this.protoSummary = labels.map((label, i) => ({
      label,
      count: counts[i],
      color: palette[i % palette.length],
    }));
    this.totalProtoEvents = counts.reduce((a, b) => a + b, 0);

    this.protoChart = new Chart(canvas, {
      type: 'doughnut',
      data: {
        labels,
        datasets: [
          {
            data: counts,
            backgroundColor: palette,
            borderWidth: 3,
            borderColor: '#0c1729',
            hoverOffset: 8,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: '62%',
        animation: this.chartAnim(900),
        plugins: {
          legend: { display: false },
          tooltip: {
            backgroundColor: 'rgba(6, 13, 27, 0.94)',
            borderColor: '#2e517d',
            borderWidth: 1,
          },
        },
      },
    });
  }

  private renderPortChart(data: ChartCategoryItem[]): void {
    const canvas = this.portCanvas?.nativeElement;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;
    this.portChart?.destroy();

    const labels = data.map((item) => `:${item._id}`);
    const counts = data.map((item) => item.count);
    const barGrad = this.makeVerticalGradient(ctx, '#34d399', 'rgba(13, 148, 136, 0.4)');

    this.portChart = new Chart(ctx, {
      type: 'bar',
      data: {
        labels,
        datasets: [
          {
            label: 'Target Frequency',
            data: counts,
            backgroundColor: barGrad,
            borderRadius: { topLeft: 5, topRight: 5 },
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        animation: this.chartAnim(850),
        plugins: {
          legend: { display: false },
          tooltip: {
            backgroundColor: 'rgba(6, 13, 27, 0.94)',
            borderColor: '#2e517d',
            borderWidth: 1,
          },
        },
        scales: {
          x: {
            ticks: { color: '#9ab3d1', font: { family: 'ui-monospace, monospace', size: 11 } },
            grid: { display: false },
          },
          y: { ticks: { color: '#6f89a8' }, grid: { color: 'rgba(30, 51, 80, 0.45)' } },
        },
      },
    });
  }
}
