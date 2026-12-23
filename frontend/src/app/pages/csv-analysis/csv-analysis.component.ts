import {
  AfterViewInit,
  ChangeDetectorRef,
  Component,
  ElementRef,
  HostListener,
  OnDestroy,
  ViewChild,
} from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { HttpErrorResponse } from '@angular/common/http';
import Chart from 'chart.js/auto';
import {
  AlertItem,
  ApiService,
  CsvAnalysisResponse,
  CsvBinaryMetrics,
  CsvCommunicationEdge,
  CsvJobStatus,
  CsvSourceAnalysis,
} from '../../services/api.service';
import { CsvTopology3DComponent } from './csv-topology-3d.component';

type WorkbenchTab = 'overview' | 'topology' | 'alerts' | 'hosts' | 'evaluation';
type EdgeFilter = 'all' | 'suspicious' | 'internal';

@Component({
  selector: 'app-csv-analysis',
  standalone: true,
  imports: [CommonModule, FormsModule, CsvTopology3DComponent],
  templateUrl: './csv-analysis.component.html',
  styleUrl: './csv-analysis.component.css',
})
export class CsvAnalysisComponent implements AfterViewInit, OnDestroy {
  readonly maxFileBytes = 100 * 1024 * 1024;
  readonly pipelineSteps = [
    { key: 'validate', label: 'Upload & Validate', detail: 'Header, schema & row limit' },
    { key: 'partition', label: 'Clean & Partition', detail: 'Timestamps, dedup & shards' },
    { key: 'score', label: 'Features & ML Scoring', detail: '15-min windows, IF & LM' },
    { key: 'finalize', label: 'Build Report', detail: 'Aggregations & alerts' },
  ];
  readonly requiredSchema = [
    { name: 'Timestamp', note: 'ISO 8601, YYYY-MM-DD HH:MM:SS, or YYMMDDHHMMSS' },
    { name: 'Source_IP', note: 'IPv4/IPv6 (aliases: src_ip, source, src)' },
    { name: 'Destination_IP', note: 'IPv4/IPv6 (aliases: dst_ip, dest_ip, target_ip)' },
    { name: 'Source_Port', note: '0–65535 (aliases: src_port, sport)' },
    { name: 'Destination_Port', note: '0–65535 (aliases: dst_port, dport)' },
    { name: 'Protocol', note: 'TCP / UDP (auto-maps 6→TCP, 17→UDP)' },
    { name: 'Flow_Duration', note: 'Non-negative flow duration' },
    { name: 'Total_Packets', note: 'Or Fwd + Bwd packet columns' },
    { name: 'Total_Bytes', note: 'Or Fwd + Bwd byte/length columns' },
  ];

  // Upload state
  selectedFile: File | null = null;
  analysisMode: 'historical' | 'file-only' = 'historical';
  isDragging = false;
  showSchemaHelp = false;
  fileError = '';
  errorMessage = '';
  statusNotice = '';

  // Running job state
  loading = false;
  cancelling = false;
  jobStatus: CsvJobStatus | null = null;
  elapsedSeconds = 0;

  // Results workbench state
  analysis: CsvAnalysisResponse | null = null;
  activeTab: WorkbenchTab = 'overview';
  showDiagnostics = false;

  // Overview-only state
  overviewSearchIp = '';
  overviewRiskFilter = 'ALL';
  showAdvancedDetails = false;
  selectedAttentionItem: {
    source_ip: string;
    risk_level: string;
    risk_score: number;
    plain_reason: string;
    raw_reasons: string[];
    destinations_count: number;
    timestamp: string;
    total_connections: number;
    suspicious_connections: number;
    ml_anomaly_count: number;
    lm_score: number;
    baseline_source: string;
    baseline_confidence: string;
    destination_ips: string[];
    ports: number[];
    protocols: string[];
    has_alert_record: boolean;
    anomaly_flagged: boolean;
    lm_detected: boolean;
    sample_record: Record<string, unknown> | null;
  } | null = null;

  // Alerts tab state
  alertSearch = '';
  alertRiskFilter = 'ALL';
  alertTypeFilter = 'ALL';
  selectedAlert: AlertItem | null = null;

  // Hosts & Connections tab state
  sourceFilter = '';
  selectedSourceIp = '';
  selectedSource: CsvSourceAnalysis | null = null;
  sortColumn: keyof CsvSourceAnalysis = 'overall_risk_score';
  sortDescending = true;
  edgeFilter: EdgeFilter = 'all';
  edgeSearch = '';

  // Evaluation tab state
  evalView: 'combined' | 'ml' = 'combined';

  private viewReady = false;
  private charts: Chart[] = [];
  private pollTimer: ReturnType<typeof setTimeout> | null = null;
  private elapsedTimer: ReturnType<typeof setInterval> | null = null;
  private activeJobId: string | null = null;
  private startedAtMs = 0;
  private destroyed = false;

  @ViewChild('timelineCanvas') timelineCanvas?: ElementRef<HTMLCanvasElement>;
  @ViewChild('classificationCanvas') classificationCanvas?: ElementRef<HTMLCanvasElement>;
  @ViewChild('riskCanvas') riskCanvas?: ElementRef<HTMLCanvasElement>;
  @ViewChild('sourceCanvas') sourceCanvas?: ElementRef<HTMLCanvasElement>;
  @ViewChild('portCanvas') portCanvas?: ElementRef<HTMLCanvasElement>;

  constructor(private api: ApiService, private changeDetector: ChangeDetectorRef) {}

  ngAfterViewInit(): void {
    this.viewReady = true;
    this.scheduleChartRender();
  }

  ngOnDestroy(): void {
    this.destroyed = true;
    this.stopPolling();
    this.stopElapsedTimer();
    this.destroyCharts();
  }

  @HostListener('document:keydown.escape')
  onEscape(): void {
    if (this.selectedAttentionItem) {
      this.selectedAttentionItem = null;
      this.changeDetector.detectChanges();
      return;
    }
    if (this.selectedAlert) {
      this.selectedAlert = null;
      this.changeDetector.detectChanges();
    }
  }

  // --- File Selection & Drag-and-Drop ---

  onDragOver(event: DragEvent): void {
    event.preventDefault();
    event.stopPropagation();
    if (!this.loading) this.isDragging = true;
  }

  onDragLeave(event: DragEvent): void {
    event.preventDefault();
    event.stopPropagation();
    this.isDragging = false;
  }

  onDrop(event: DragEvent): void {
    event.preventDefault();
    event.stopPropagation();
    this.isDragging = false;
    if (this.loading) return;
    const file = event.dataTransfer?.files?.[0];
    if (file) this.validateAndSetFile(file);
  }

  onFileSelected(event: Event): void {
    const input = event.target as HTMLInputElement;
    const file = input.files?.[0];
    if (!file) return;
    if (!this.validateAndSetFile(file)) {
      input.value = '';
    }
  }

  private validateAndSetFile(file: File): boolean {
    this.fileError = '';
    this.errorMessage = '';
    this.statusNotice = '';
    if (!file.name.toLowerCase().endsWith('.csv')) {
      this.fileError = 'Select a file with a .csv extension.';
      return false;
    }
    if (file.size === 0) {
      this.fileError = 'The selected CSV file is empty.';
      return false;
    }
    if (file.size > this.maxFileBytes) {
      this.fileError = 'The selected file exceeds the 100 MB upload limit.';
      return false;
    }
    this.selectedFile = file;
    this.changeDetector.detectChanges();
    return true;
  }

  removeFile(input?: HTMLInputElement): void {
    this.stopPolling();
    this.stopElapsedTimer();
    this.loading = false;
    this.cancelling = false;
    this.jobStatus = null;
    this.activeJobId = null;
    this.selectedFile = null;
    this.fileError = '';
    if (input) input.value = '';
    this.changeDetector.detectChanges();
  }

  newAnalysis(): void {
    this.stopPolling();
    this.stopElapsedTimer();
    this.destroyCharts();
    this.analysis = null;
    this.jobStatus = null;
    this.activeJobId = null;
    this.loading = false;
    this.cancelling = false;
    this.selectedFile = null;
    this.selectedSource = null;
    this.selectedSourceIp = '';
    this.selectedAlert = null;
    this.activeTab = 'overview';
    this.errorMessage = '';
    this.fileError = '';
    this.statusNotice = '';
    this.elapsedSeconds = 0;
    this.changeDetector.detectChanges();
  }

  downloadSampleCsv(): void {
    const sample = [
      'Timestamp,Source_IP,Destination_IP,Source_Port,Destination_Port,Protocol,Flow_Duration,Total_Packets,Total_Bytes,Label',
      '2026-09-10 08:00:00,192.168.1.10,192.168.1.40,49152,443,TCP,0.62,20,14200,Normal',
      '2026-09-10 08:01:00,192.168.1.10,192.168.1.2,51024,53,UDP,0.18,4,420,Normal',
      '2026-09-10 08:02:00,192.168.1.10,192.168.1.1,52010,80,TCP,0.45,16,11800,Normal',
      '2026-09-10 08:05:00,192.168.1.10,192.168.1.53,53001,445,TCP,0.09,32,26500,Potential_Lateral_Movement',
      '2026-09-10 08:05:20,192.168.1.10,192.168.1.57,53002,3389,TCP,0.08,36,28900,Potential_Lateral_Movement',
    ].join('\n');
    this.triggerDownload(sample, 'netraxis_sample_traffic.csv', 'text/csv;charset=utf-8');
  }

  // --- Analysis Job Execution, Polling & Cancellation ---

  analyze(): void {
    if (!this.selectedFile || this.loading) return;
    this.stopPolling();
    this.stopElapsedTimer();
    this.destroyCharts();
    this.loading = true;
    this.cancelling = false;
    this.errorMessage = '';
    this.statusNotice = '';
    this.analysis = null;
    this.jobStatus = null;
    this.selectedSource = null;
    this.selectedAlert = null;
    this.activeTab = 'overview';
    this.startElapsedTimer();
    this.changeDetector.detectChanges();

    this.api.startCsvAnalysis(this.selectedFile, this.analysisMode).subscribe({
      next: job => {
        if (this.destroyed) return;
        this.activeJobId = job.job_id;
        this.jobStatus = job;
        this.changeDetector.detectChanges();
        if (job.status === 'completed') {
          this.fetchJobResult(job.job_id);
        } else if (job.status === 'cancelled') {
          this.finishCancelled();
        } else if (job.status === 'failed') {
          this.finishFailed(job.error || 'CSV analysis failed. Check the file schema and try again.');
        } else {
          this.schedulePoll(job.job_id, 600);
        }
      },
      error: (error: HttpErrorResponse) => {
        if (this.destroyed) return;
        this.finishFailed(this.extractError(error));
      },
    });
  }

  cancelAnalysis(): void {
    if (!this.loading || this.cancelling) return;
    const jobId = this.activeJobId;
    if (!jobId) {
      this.finishCancelled('Upload reset.');
      return;
    }
    this.cancelling = true;
    this.statusNotice = 'Stopping analysis job…';
    this.changeDetector.detectChanges();
    this.api.cancelCsvJob(jobId).subscribe({
      next: () => {
        if (this.destroyed) return;
        this.finishCancelled('Analysis job was cancelled. Temporary files are cleaned up automatically.');
      },
      error: () => {
        if (this.destroyed) return;
        // Job may have already completed or expired; clear polling cleanly.
        this.finishCancelled('Cancellation requested. Polling stopped.');
      },
    });
  }

  private schedulePoll(jobId: string, delayMs = 900): void {
    this.stopPolling();
    this.pollTimer = setTimeout(() => {
      if (this.destroyed || this.activeJobId !== jobId) return;
      this.api.getCsvJobStatus(jobId).subscribe({
        next: status => {
          if (this.destroyed || this.activeJobId !== jobId) return;
          this.jobStatus = status;
          this.changeDetector.detectChanges();
          if (status.status === 'completed') {
            this.fetchJobResult(jobId);
          } else if (status.status === 'cancelled') {
            this.finishCancelled('Analysis job was cancelled.');
          } else if (status.status === 'failed') {
            this.finishFailed(status.error || 'CSV analysis failed. Check the file schema and try again.');
          } else {
            this.schedulePoll(jobId, 900);
          }
        },
        error: (error: HttpErrorResponse) => {
          if (this.destroyed || this.activeJobId !== jobId) return;
          this.finishFailed(this.extractError(error));
        },
      });
    }, delayMs);
  }

  private fetchJobResult(jobId: string): void {
    this.stopPolling();
    this.api.getCsvJobResult(jobId).subscribe({
      next: result => {
        if (this.destroyed || this.activeJobId !== jobId) return;
        this.stopElapsedTimer();
        this.analysis = result;
        this.loading = false;
        this.cancelling = false;
        this.activeTab = 'overview';
        if (result.source_ip_analysis?.length) {
          this.selectSource(result.source_ip_analysis[0]);
        }
        this.changeDetector.detectChanges();
        this.scheduleChartRender();
      },
      error: (error: HttpErrorResponse) => {
        if (this.destroyed || this.activeJobId !== jobId) return;
        this.finishFailed(this.extractError(error));
      },
    });
  }

  private finishFailed(message: string): void {
    this.stopPolling();
    this.stopElapsedTimer();
    this.loading = false;
    this.cancelling = false;
    this.errorMessage = message;
    this.changeDetector.detectChanges();
  }

  private finishCancelled(message = 'Analysis cancelled.'): void {
    this.stopPolling();
    this.stopElapsedTimer();
    this.loading = false;
    this.cancelling = false;
    this.activeJobId = null;
    this.jobStatus = null;
    this.statusNotice = message;
    this.changeDetector.detectChanges();
  }

  private stopPolling(): void {
    if (this.pollTimer !== null) {
      clearTimeout(this.pollTimer);
      this.pollTimer = null;
    }
  }

  private startElapsedTimer(): void {
    this.startedAtMs = Date.now();
    this.elapsedSeconds = 0;
    this.elapsedTimer = setInterval(() => {
      if (this.destroyed) return;
      this.elapsedSeconds = Math.floor((Date.now() - this.startedAtMs) / 1000);
      this.changeDetector.detectChanges();
    }, 500);
  }

  private stopElapsedTimer(): void {
    if (this.elapsedTimer !== null) {
      clearInterval(this.elapsedTimer);
      this.elapsedTimer = null;
    }
  }

  get currentStepIndex(): number {
    const status = this.jobStatus;
    if (!status) return 0;
    if (status.status === 'completed') return 4;
    const stage = (status.stage || '').toLowerCase();
    if (stage.includes('finaliz')) return 3;
    if (stage.includes('loading detection') || stage.includes('engineering') || stage.includes('scoring')) return 2;
    if (stage.includes('validat') || stage.includes('partition')) return 1;
    return 0;
  }

  formatElapsed(totalSeconds: number): string {
    const mins = Math.floor(totalSeconds / 60);
    const secs = totalSeconds % 60;
    return mins > 0 ? `${mins}m ${secs}s` : `${secs}s`;
  }

  private extractError(error: HttpErrorResponse): string {
    const detail = typeof error.error === 'object' && error.error?.detail ? error.error.detail : '';
    return (
      detail ||
      (error.status === 0
        ? 'The analysis service is unreachable. Check that FastAPI is running.'
        : 'CSV analysis failed. Check the file schema and try again.')
    );
  }

  // --- Tabs & Exports ---

  setTab(tab: WorkbenchTab): void {
    this.activeTab = tab;
    this.changeDetector.detectChanges();
    if (tab === 'overview') {
      this.scheduleChartRender();
    } else {
      this.destroyCharts();
    }
  }

  exportJson(): void {
    if (!this.analysis) return;
    const safeName = this.analysis.filename.replace(/\.csv$/i, '') || 'netraxis-analysis';
    this.triggerDownload(
      JSON.stringify(this.analysis, null, 2),
      `${safeName}_report.json`,
      'application/json;charset=utf-8'
    );
  }

  exportSourcesCsv(): void {
    if (!this.analysis) return;
    const headers = [
      'Source_IP',
      'Total_Connections',
      'Suspicious_Connections',
      'Unique_Destinations',
      'New_Destinations',
      'ML_Anomalies',
      'ML_Min_Score',
      'LM_Score',
      'Overall_Risk_Score',
      'Risk_Level',
      'Baseline_Source',
      'Baseline_Confidence',
      'Reasons',
    ];
    const escape = (val: unknown) => `"${String(val ?? '').replace(/"/g, '""')}"`;
    const rows = this.analysis.source_ip_analysis.map(row =>
      [
        row.source_ip,
        row.total_connections,
        row.suspicious_connections,
        row.unique_destination_ips,
        row.new_destination_count,
        row.ml_anomaly_count,
        row.ml_min_anomaly_score ?? '',
        row.lateral_movement_score,
        row.overall_risk_score,
        row.risk_level,
        row.baseline_source,
        row.baseline_confidence ?? 'unavailable',
        (row.detection_reasons || []).join(' | '),
      ]
        .map(escape)
        .join(',')
    );
    const safeName = this.analysis.filename.replace(/\.csv$/i, '') || 'netraxis-analysis';
    this.triggerDownload([headers.join(','), ...rows].join('\n'), `${safeName}_hosts.csv`, 'text/csv;charset=utf-8');
  }

  private triggerDownload(content: string, filename: string, mimeType: string): void {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  // --- Derived Filtered Views ---

  get hasGroundTruth(): boolean {
    return Boolean(this.analysis?.ground_truth_evaluation?.available);
  }

  get activeEvalMetrics(): CsvBinaryMetrics | null {
    const gt = this.analysis?.ground_truth_evaluation;
    if (!gt?.available) return null;
    return this.evalView === 'ml' ? gt.ml_binary_metrics : gt.combined_alert_metrics;
  }

  get filteredAlerts(): AlertItem[] {
    const q = this.alertSearch.trim().toLowerCase();
    return (this.analysis?.alerts || []).filter(alert => {
      if (this.alertRiskFilter !== 'ALL' && alert.Risk_Level !== this.alertRiskFilter) return false;
      if (this.alertTypeFilter !== 'ALL' && alert.Alert_Type !== this.alertTypeFilter) return false;
      if (!q) return true;
      return (
        String(alert.Source_IP || '').toLowerCase().includes(q) ||
        String(alert.Destination_IP || '').toLowerCase().includes(q) ||
        String(alert.Alert_Type || '').toLowerCase().includes(q) ||
        (alert.Reasons || []).some(r => r.toLowerCase().includes(q))
      );
    });
  }

  get alertTypes(): string[] {
    const types = new Set((this.analysis?.alerts || []).map(a => a.Alert_Type).filter(Boolean));
    return Array.from(types).sort();
  }

  get filteredSources(): CsvSourceAnalysis[] {
    const query = this.sourceFilter.trim().toLowerCase();
    return [...(this.analysis?.source_ip_analysis || [])]
      .filter(row => !query || row.source_ip.toLowerCase().includes(query))
      .sort((a, b) => {
        const av = a[this.sortColumn] ?? '';
        const bv = b[this.sortColumn] ?? '';
        const result = String(av).localeCompare(String(bv), undefined, { numeric: true });
        return this.sortDescending ? -result : result;
      });
  }

  get filteredEdges(): CsvCommunicationEdge[] {
    const q = this.edgeSearch.trim().toLowerCase();
    return (this.analysis?.communication_edges || []).filter(edge => {
      if (this.edgeFilter === 'suspicious' && edge.suspicious_connections === 0) return false;
      if (this.edgeFilter === 'internal' && !edge.internal_destination) return false;
      if (!q) return true;
      return edge.source_ip.toLowerCase().includes(q) || edge.destination_ip.toLowerCase().includes(q);
    });
  }

  sortSources(column: keyof CsvSourceAnalysis): void {
    if (this.sortColumn === column) {
      this.sortDescending = !this.sortDescending;
    } else {
      this.sortColumn = column;
      this.sortDescending = column !== 'source_ip';
    }
  }

  selectSource(row: CsvSourceAnalysis): void {
    this.selectedSourceIp = row.source_ip;
    this.selectedSource = row;
  }

  openAlert(alert: AlertItem): void {
    this.selectedAlert = alert;
    this.changeDetector.detectChanges();
  }

  closeAlert(): void {
    this.selectedAlert = null;
    this.changeDetector.detectChanges();
  }

  riskClass(level: string | undefined): string {
    return (level || 'LOW').toLowerCase();
  }

  percent(val: number | undefined | null): string {
    if (val === undefined || val === null || Number.isNaN(val)) return '—';
    return `${(val * 100).toFixed(2)}%`;
  }

  riskShare(level: string): number {
    const total = this.analysis?.summary.total_records || 0;
    if (!total) return 0;
    return ((this.analysis?.risk_distribution?.[level] || 0) / total) * 100;
  }

  // --- Overview & Timeline Helpers (strictly real backend values) ---

  get overviewRiskSum(): number {
    const rd = this.analysis?.risk_distribution;
    if (!rd) return 0;
    return (rd['LOW'] || 0) + (rd['MEDIUM'] || 0) + (rd['HIGH'] || 0) + (rd['CRITICAL'] || 0);
  }

  get overviewSuspiciousCount(): number {
    const rd = this.analysis?.risk_distribution;
    if (!rd) return 0;
    return (rd['MEDIUM'] || 0) + (rd['HIGH'] || 0) + (rd['CRITICAL'] || 0);
  }

  get overviewSkippedMessage(): string | null {
    const warnings = this.analysis?.warnings || [];
    const hit = warnings.find(w => w.toLowerCase().includes('removed by validation'));
    return hit || null;
  }

  get overviewBaselineCoverage(): { historical: number; derived: number; unavailable: number } {
    const counts = { historical: 0, derived: 0, unavailable: 0 };
    for (const s of this.analysis?.source_ip_analysis || []) {
      if (!s.baseline_available) counts.unavailable++;
      else if (s.baseline_source === 'historical') counts.historical++;
      else counts.derived++;
    }
    return counts;
  }

  get overviewBehavioralAlertCount(): number {
    return (this.analysis?.alerts || []).filter(a => Number(a.Behavioral_Score) > 0).length;
  }

  get overviewRiskTiers(): Array<{ level: string; title: string; range: string; count: number; share: number; desc: string }> {
    const rd = this.analysis?.risk_distribution || {};
    const total = this.overviewRiskSum || this.analysis?.summary.total_records || 0;
    const pct = (c: number) => (total ? (c / total) * 100 : 0);
    return [
      { level: 'LOW', title: 'Low Risk', range: '0–24', count: rd['LOW'] || 0, share: pct(rd['LOW'] || 0), desc: 'Normal everyday network traffic.' },
      { level: 'MEDIUM', title: 'Medium Risk', range: '25–49', count: rd['MEDIUM'] || 0, share: pct(rd['MEDIUM'] || 0), desc: 'Slightly unusual activity worth monitoring.' },
      { level: 'HIGH', title: 'High Risk', range: '50–74', count: rd['HIGH'] || 0, share: pct(rd['HIGH'] || 0), desc: 'Strong signs of suspicious behavior.' },
      { level: 'CRITICAL', title: 'Critical Risk', range: '75–100', count: rd['CRITICAL'] || 0, share: pct(rd['CRITICAL'] || 0), desc: 'Severe threat indicators — review immediately.' },
    ];
  }

  plainReason(reasons: string[] | undefined): string {
    if (!reasons || !reasons.length) return 'No unusual behavior recorded';
    const joined = reasons.join(' ').toLowerCase();
    if (joined.includes('lateral movement') || joined.includes('east-west')) {
      return 'Contacted multiple internal devices unusually fast';
    }
    if (joined.includes('new destinations') || joined.includes('never contacted')) {
      return 'Connected to devices it does not normally visit';
    }
    if (joined.includes('unusual destination port') || joined.includes('unusual for this host')) {
      return 'Used an uncommon network port or service';
    }
    if (joined.includes('byte volume')) {
      return 'Sent or received an unusual amount of data';
    }
    if (joined.includes('connection burst') || joined.includes('exceptionally high')) {
      return 'Made far more connections than usual';
    }
    if (joined.includes('ml anomaly') || joined.includes('structural')) {
      return 'Unusual traffic pattern compared to normal activity';
    }
    return reasons[0];
  }

  get overviewAttentionRows() {
    const res = this.analysis;
    if (!res) return [];
    const latestAlertByIp = new Map<string, AlertItem>();
    for (const alert of res.alerts || []) {
      const existing = latestAlertByIp.get(alert.Source_IP);
      if (!existing || String(alert.Event_Timestamp) > String(existing.Event_Timestamp)) {
        latestAlertByIp.set(alert.Source_IP, alert);
      }
    }
    const edgesBySource = new Map<string, CsvCommunicationEdge[]>();
    for (const edge of res.communication_edges || []) {
      const list = edgesBySource.get(edge.source_ip) || [];
      list.push(edge);
      edgesBySource.set(edge.source_ip, list);
    }
    const sampleByIp = new Map<string, Record<string, unknown>>();
    for (const rec of res.records || []) {
      const ip = String(rec['Source_IP'] || '');
      if (ip && !sampleByIp.has(ip)) sampleByIp.set(ip, rec);
    }

    const q = this.overviewSearchIp.trim().toLowerCase();
    return (res.source_ip_analysis || [])
      .filter(s => s.suspicious_connections > 0 || s.risk_level !== 'LOW')
      .filter(s => this.overviewRiskFilter === 'ALL' || s.risk_level === this.overviewRiskFilter)
      .filter(s => !q || s.source_ip.toLowerCase().includes(q))
      .map(s => {
        const alert = latestAlertByIp.get(s.source_ip);
        const edges = edgesBySource.get(s.source_ip) || [];
        const dests = Array.from(new Set(edges.map(e => e.destination_ip)));
        const ports = Array.from(new Set(edges.flatMap(e => e.ports || []))).sort((a, b) => a - b);
        const protocols = Array.from(new Set(edges.flatMap(e => e.protocols || []))).sort();
        return {
          source_ip: s.source_ip,
          risk_level: s.risk_level,
          risk_score: s.overall_risk_score,
          plain_reason: this.plainReason(s.detection_reasons),
          raw_reasons: s.detection_reasons || [],
          destinations_count: s.unique_destination_ips,
          timestamp: alert ? alert.Event_Timestamp : '—',
          total_connections: s.total_connections,
          suspicious_connections: s.suspicious_connections,
          ml_anomaly_count: s.ml_anomaly_count,
          lm_score: s.lateral_movement_score,
          baseline_source: s.baseline_source,
          baseline_confidence: s.baseline_confidence || 'unavailable',
          destination_ips: s.new_destinations.length ? s.new_destinations : dests,
          ports,
          protocols,
          has_alert_record: Boolean(alert),
          anomaly_flagged: s.ml_anomaly_count > 0,
          lm_detected: s.lateral_movement_score >= 25,
          sample_record: sampleByIp.get(s.source_ip) || null,
        };
      });
  }

  openAttentionDetails(item: NonNullable<CsvAnalysisComponent['selectedAttentionItem']>): void {
    this.selectedAttentionItem = item;
    this.changeDetector.detectChanges();
  }

  closeAttentionDetails(): void {
    this.selectedAttentionItem = null;
    this.changeDetector.detectChanges();
  }

  toggleAdvancedDetails(): void {
    this.showAdvancedDetails = !this.showAdvancedDetails;
    this.changeDetector.detectChanges();
    if (this.showAdvancedDetails) {
      this.scheduleChartRender();
    }
  }

  private formatTimelineLabel(raw: string): string {
    const cleaned = raw.replace('T', ' ');
    const match = cleaned.match(/^(\d{4})-(\d{2})-(\d{2})\s+(\d{2})/);
    if (!match) return cleaned;
    const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
    const m = months[Math.max(0, Math.min(11, parseInt(match[2], 10) - 1))];
    return `${m} ${parseInt(match[3], 10)}, ${match[4]}:00`;
  }

  // --- Charts ---

  private scheduleChartRender(): void {
    setTimeout(() => {
      if (!this.destroyed && this.activeTab === 'overview') {
        this.renderCharts();
      }
    });
  }

  private destroyCharts(): void {
    this.charts.forEach(chart => chart.destroy());
    this.charts = [];
  }

  private renderCharts(): void {
    if (!this.viewReady || !this.analysis || this.activeTab !== 'overview') {
      return;
    }
    this.destroyCharts();
    const result = this.analysis;
    const axisStyle = {
      x: { ticks: { color: '#7892b2', maxRotation: 0, autoSkip: true }, grid: { color: 'rgba(32, 54, 84, 0.5)' } },
      y: { ticks: { color: '#7892b2' }, grid: { color: 'rgba(32, 54, 84, 0.5)' } },
    };
    const legendStyle = { labels: { color: '#9ab1cf', boxWidth: 10, padding: 12 } };

    if (this.timelineCanvas?.nativeElement && result.timeline?.length) {
      const labels = result.timeline.map(t => this.formatTimelineLabel(t.timestamp));
      this.charts.push(
        new Chart(this.timelineCanvas.nativeElement, {
          type: 'line',
          data: {
            labels,
            datasets: [
              {
                label: 'Total connections',
                data: result.timeline.map(t => t.total_records),
                borderColor: '#38bdf8',
                backgroundColor: 'rgba(56, 189, 248, 0.14)',
                borderWidth: 2,
                fill: true,
                tension: 0.32,
                pointRadius: result.timeline.length > 48 ? 0 : 2.5,
              },
              {
                label: 'Unusual network activity',
                data: result.timeline.map(t => t.anomaly_records),
                borderColor: '#f59e0b',
                backgroundColor: 'transparent',
                borderWidth: 2,
                tension: 0.32,
                pointRadius: result.timeline.length > 48 ? 0 : 2.5,
              },
              {
                label: 'Possible lateral movement',
                data: result.timeline.map(t => t.potential_lateral_movement_records),
                borderColor: '#fb7185',
                backgroundColor: 'transparent',
                borderWidth: 2,
                tension: 0.32,
                pointRadius: result.timeline.length > 48 ? 0 : 2.5,
              },
              {
                label: 'High & critical risk events',
                data: result.timeline.map(t => t.high_critical_alerts),
                borderColor: '#c084fc',
                backgroundColor: 'transparent',
                borderWidth: 2,
                borderDash: [4, 3],
                tension: 0.32,
                pointRadius: result.timeline.length > 48 ? 0 : 2.5,
              },
            ],
          },
          options: {
            responsive: true,
            maintainAspectRatio: false,
            interaction: { mode: 'index', intersect: false },
            plugins: {
              legend: legendStyle,
              tooltip: {
                backgroundColor: 'rgba(6, 13, 27, 0.94)',
                borderColor: '#2c4f7a',
                borderWidth: 1,
                padding: 10,
              },
            },
            scales: axisStyle,
          },
        })
      );
    }

    if (this.classificationCanvas?.nativeElement) {
      this.charts.push(
        new Chart(this.classificationCanvas.nativeElement, {
          type: 'bar',
          data: {
            labels: ['Normal', 'ML Anomaly', 'Potential LM', 'No Baseline'],
            datasets: [
              {
                data: [
                  result.classification_distribution.normal || 0,
                  result.classification_distribution.anomaly || 0,
                  result.classification_distribution.potential_lateral_movement || 0,
                  result.classification_distribution.unclassified || 0,
                ],
                backgroundColor: ['#34d399', '#f59e0b', '#fb7185', '#64748b'],
                borderRadius: 5,
              },
            ],
          },
          options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { display: false } },
            scales: axisStyle,
          },
        })
      );
    }

    if (this.riskCanvas?.nativeElement) {
      const riskLabels = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
      this.charts.push(
        new Chart(this.riskCanvas.nativeElement, {
          type: 'doughnut',
          data: {
            labels: riskLabels,
            datasets: [
              {
                data: riskLabels.map(level => result.risk_distribution[level] || 0),
                backgroundColor: ['#34d399', '#f59e0b', '#fb7185', '#be123c'],
                borderColor: '#0d1729',
                borderWidth: 3,
              },
            ],
          },
          options: {
            responsive: true,
            maintainAspectRatio: false,
            cutout: '62%',
            plugins: { legend: legendStyle },
          },
        })
      );
    }

    if (this.sourceCanvas?.nativeElement) {
      this.charts.push(
        new Chart(this.sourceCanvas.nativeElement, {
          type: 'bar',
          data: {
            labels: result.top_source_ips.map(item => item.ip),
            datasets: [
              {
                label: 'Suspicious records',
                data: result.top_source_ips.map(item => item.suspicious_count),
                backgroundColor: '#fb7185',
                borderRadius: 4,
              },
            ],
          },
          options: {
            responsive: true,
            maintainAspectRatio: false,
            indexAxis: 'y',
            plugins: { legend: { display: false } },
            scales: axisStyle,
          },
        })
      );
    }

    if (this.portCanvas?.nativeElement) {
      this.charts.push(
        new Chart(this.portCanvas.nativeElement, {
          type: 'bar',
          data: {
            labels: result.port_distribution.map(item => `:${item.port}`),
            datasets: [
              {
                label: 'Connections',
                data: result.port_distribution.map(item => item.count),
                backgroundColor: '#22d3ee',
                borderRadius: 4,
              },
            ],
          },
          options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { display: false } },
            scales: axisStyle,
          },
        })
      );
    }
  }
}
