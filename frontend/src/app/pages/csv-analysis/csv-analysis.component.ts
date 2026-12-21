import { AfterViewInit, ChangeDetectorRef, Component, ElementRef, OnDestroy, ViewChild } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { HttpErrorResponse } from '@angular/common/http';
import Chart from 'chart.js/auto';
import { ApiService, CsvAnalysisResponse, CsvSourceAnalysis } from '../../services/api.service';

@Component({
  selector: 'app-csv-analysis',
  standalone: true,
  imports: [CommonModule, FormsModule],
  templateUrl: './csv-analysis.component.html',
  styleUrl: './csv-analysis.component.css'
})
export class CsvAnalysisComponent implements AfterViewInit, OnDestroy {
  readonly maxFileBytes = 100 * 1024 * 1024;
  selectedFile: File | null = null;
  analysis: CsvAnalysisResponse | null = null;
  analysisMode: 'historical' | 'file-only' = 'historical';
  loading = false;
  errorMessage = '';
  fileError = '';
  sourceFilter = '';
  selectedSourceIp = '';
  selectedSource: CsvSourceAnalysis | null = null;
  sortColumn: keyof CsvSourceAnalysis = 'overall_risk_score';
  sortDescending = true;
  private viewReady = false;
  private charts: Chart[] = [];

  @ViewChild('classificationCanvas') classificationCanvas!: ElementRef<HTMLCanvasElement>;
  @ViewChild('riskCanvas') riskCanvas!: ElementRef<HTMLCanvasElement>;
  @ViewChild('sourceCanvas') sourceCanvas!: ElementRef<HTMLCanvasElement>;
  @ViewChild('portCanvas') portCanvas!: ElementRef<HTMLCanvasElement>;

  constructor(private api: ApiService, private changeDetector: ChangeDetectorRef) {}
  ngAfterViewInit(): void { this.viewReady = true; this.renderCharts(); }
  ngOnDestroy(): void { this.destroyCharts(); }

  onFileSelected(event: Event): void {
    this.fileError = ''; this.errorMessage = '';
    const input = event.target as HTMLInputElement; const file = input.files?.[0];
    if (!file) return;
    if (!file.name.toLowerCase().endsWith('.csv')) { this.fileError = 'Select a CSV file with a .csv extension.'; input.value = ''; return; }
    if (file.size === 0) { this.fileError = 'The selected file is empty.'; input.value = ''; return; }
    if (file.size > this.maxFileBytes) { this.fileError = 'The selected file exceeds the 100 MB upload limit.'; input.value = ''; return; }
    this.selectedFile = file;
  }

  removeFile(input?: HTMLInputElement): void { this.selectedFile = null; this.fileError = ''; if (input) input.value = ''; }

  analyze(): void {
    if (!this.selectedFile || this.loading) return;
    this.loading = true; this.errorMessage = ''; this.analysis = null; this.selectedSource = null;
    this.api.analyzeCsv(this.selectedFile, this.analysisMode).subscribe({
      next: result => {
        this.analysis = result;
        this.loading = false;
        if (result.source_ip_analysis && result.source_ip_analysis.length > 0) {
          this.selectSource(result.source_ip_analysis[0]);
        }
        this.changeDetector.detectChanges();
        setTimeout(() => this.renderCharts());
      },
      error: (error: HttpErrorResponse) => { this.loading = false; this.errorMessage = this.extractError(error); }
    });
  }

  private extractError(error: HttpErrorResponse): string {
    const detail = typeof error.error === 'object' && error.error?.detail ? error.error.detail : '';
    return detail || (error.status === 0 ? 'The analysis service is unreachable. Check that FastAPI is running.' : 'CSV analysis failed. Check the file schema and try again.');
  }

  get filteredSources(): CsvSourceAnalysis[] {
    const query = this.sourceFilter.trim().toLowerCase();
    return [...(this.analysis?.source_ip_analysis || [])].filter(row => !query || row.source_ip.toLowerCase().includes(query)).sort((a, b) => {
      const result = String(a[this.sortColumn]).localeCompare(String(b[this.sortColumn]), undefined, { numeric: true });
      return this.sortDescending ? -result : result;
    });
  }

  sortSources(column: keyof CsvSourceAnalysis): void {
    if (this.sortColumn === column) this.sortDescending = !this.sortDescending;
    else { this.sortColumn = column; this.sortDescending = column === 'overall_risk_score'; }
  }

  selectSource(row: CsvSourceAnalysis): void { this.selectedSourceIp = row.source_ip; this.selectedSource = row; }
  riskClass(level: string | undefined): string { return (level || 'LOW').toLowerCase(); }

  private destroyCharts(): void { this.charts.forEach(chart => chart.destroy()); this.charts = []; }
  private renderCharts(): void {
    if (!this.viewReady || !this.analysis || !this.classificationCanvas || !this.riskCanvas || !this.sourceCanvas || !this.portCanvas) {
      return;
    }
    this.destroyCharts();
    const result = this.analysis;
    const common = { responsive: true, maintainAspectRatio: false, plugins: { legend: { labels: { color: '#91a5bf' } } }, scales: { x: { ticks: { color: '#7187a4' }, grid: { color: '#1c2b42' } }, y: { ticks: { color: '#7187a4' }, grid: { color: '#1c2b42' } } } };
    this.charts.push(new Chart(this.classificationCanvas.nativeElement, { type: 'bar', data: { labels: ['Normal', 'ML anomaly', 'Lateral movement', 'Unclassified'], datasets: [{ data: [result.classification_distribution.normal || 0, result.classification_distribution.anomaly || 0, result.classification_distribution.potential_lateral_movement || 0, result.classification_distribution.unclassified || 0], backgroundColor: ['#3ac79f', '#e9ad55', '#ef6570', '#6d82a1'], borderRadius: 4 }] }, options: { ...common, plugins: { legend: { display: false } } } }));
    const riskLabels = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
    this.charts.push(new Chart(this.riskCanvas.nativeElement, { type: 'doughnut', data: { labels: riskLabels, datasets: [{ data: riskLabels.map(level => result.risk_distribution[level] || 0), backgroundColor: ['#3ac79f', '#e9ad55', '#ef6570', '#a63e55'], borderColor: '#101a2b', borderWidth: 3 }] }, options: { responsive: true, maintainAspectRatio: false, plugins: common.plugins } }));
    this.charts.push(new Chart(this.sourceCanvas.nativeElement, { type: 'bar', data: { labels: result.top_source_ips.map(item => item.ip), datasets: [{ label: 'Suspicious records', data: result.top_source_ips.map(item => item.suspicious_count), backgroundColor: '#ef6570', borderRadius: 3 }] }, options: { ...common, indexAxis: 'y', plugins: { legend: { display: false } } } }));
    this.charts.push(new Chart(this.portCanvas.nativeElement, { type: 'bar', data: { labels: result.port_distribution.map(item => `Port ${item.port}`), datasets: [{ label: 'Connections', data: result.port_distribution.map(item => item.count), backgroundColor: '#49c5b1', borderRadius: 3 }] }, options: { ...common, plugins: { legend: { display: false } } } }));
  }
}
