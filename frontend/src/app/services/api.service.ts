import { Injectable } from '@angular/core';
import { HttpClient, HttpParams } from '@angular/common/http';
import { Observable } from 'rxjs';
import { getApiBaseUrl } from '../config/runtime-config';

export interface KPIs {
  total_events: number;
  normal_events: number;
  anomalies: number;
  total_alerts: number;
  lm_alerts: number;
  high_critical_alerts: number;
  suspicious_hosts: number;
}

export interface ChartCategoryItem {
  _id: string | number;
  count: number;
}

export interface TopSuspiciousIP {
  _id: string;
  Alert_Count: number;
  Max_Risk: number;
}

export interface SynchronizedTimelineItem {
  timestamp: string;
  network_events: number;
  security_alerts: number;
}

export interface TimelinesResponse {
  resolution?: string;
  total_buckets?: number;
  timeline?: SynchronizedTimelineItem[];
  event_timeline: ChartCategoryItem[];
  alert_timeline: ChartCategoryItem[];
}

export interface NetworkEventSample {
  Source_IP: string;
  Destination_IP: string;
  Destination_Port: number;
  Protocol: string;
  Timestamp: string;
}

export interface AlertItem {
  Alert_ID: string;
  Event_Timestamp: string;
  Source_IP: string;
  Destination_IP: string;
  Alert_Type: string;
  Risk_Score: number;
  Risk_Level: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  Anomaly_Score: boolean | number;
  Behavioral_Score: number;
  Lateral_Movement_Score: number;
  Reasons: string[];
  Status: string;
  Created_Timestamp: string;
}

export interface PaginatedAlertsResponse {
  items: AlertItem[];
  page: number;
  page_size: number;
  total: number;
  total_pages: number;
}

export interface CsvAnalysisSummary {
  total_records: number;
  normal_records: number;
  anomaly_records: number;
  potential_lateral_movement_records: number;
  high_critical_alerts: number;
  unique_source_ips: number;
  suspicious_source_ips: number;
  unclassified_records?: number;
}

export interface CsvSourceAnalysis {
  source_ip: string;
  total_connections: number;
  suspicious_connections: number;
  unique_destination_ips: number;
  new_destinations: string[];
  new_destination_count: number;
  ml_anomaly_count: number;
  ml_min_anomaly_score: number | null;
  lateral_movement_score: number;
  overall_risk_score: number;
  risk_level: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  detection_reasons: string[];
  baseline_available: boolean;
  baseline_source: string;
  baseline_confidence?: 'high' | 'medium' | 'low' | 'unavailable';
}

export interface CsvScoreDiagnostics {
  ml_min_score: number | null;
  ml_max_score: number | null;
  ml_mean_score: number | null;
  ml_flagged_rate: number;
}

export interface CsvBinaryMetrics {
  confusion_matrix: { TN: number; FP: number; FN: number; TP: number };
  accuracy: number;
  precision: number;
  recall: number;
  f1_score: number;
  false_positive_rate: number;
  false_negative_rate: number;
}

export interface CsvPerClassRate {
  label: string;
  count: number;
  ml_flagged_rate: number;
  lm_flagged_rate: number;
  alert_rate: number;
  high_critical_rate: number;
  normal_classified_rate: number;
}

export interface CsvGroundTruthEvaluation {
  available: boolean;
  evaluated_rows: number;
  label_counts: Record<string, number>;
  ml_binary_metrics: CsvBinaryMetrics | null;
  combined_alert_metrics: CsvBinaryMetrics | null;
  per_class_rates: CsvPerClassRate[];
  note: string;
}

export interface CsvDestinationAnalysis {
  destination_ip: string;
  connection_count: number;
  suspicious_connections: number;
  source_ips: string[];
  ports: number[];
  protocols: string[];
  internal: boolean;
}

export interface CsvCommunicationEdge {
  source_ip: string;
  destination_ip: string;
  connection_count: number;
  suspicious_connections: number;
  ports: number[];
  protocols: string[];
  max_risk_score: number;
  risk_level: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  internal_destination: boolean;
}

export interface CsvTimelineItem {
  timestamp: string;
  total_records: number;
  anomaly_records: number;
  potential_lateral_movement_records: number;
  high_critical_alerts: number;
}

export interface CsvAnalysisResponse {
  analysis_id: string;
  filename: string;
  status: string;
  mode: 'historical' | 'file-only';
  baseline_mode: string;
  summary: CsvAnalysisSummary;
  classification_distribution: {
    normal: number;
    anomaly: number;
    potential_lateral_movement: number;
    unclassified: number;
  };
  source_ip_analysis: CsvSourceAnalysis[];
  destination_analysis: CsvDestinationAnalysis[];
  communication_edges: CsvCommunicationEdge[];
  risk_distribution: Record<string, number>;
  top_source_ips: Array<{ ip: string; count: number; suspicious_count: number }>;
  top_destination_ips: Array<{ ip: string; count: number }>;
  port_distribution: Array<{ port: number; count: number }>;
  timeline: CsvTimelineItem[];
  score_diagnostics?: CsvScoreDiagnostics;
  ground_truth_evaluation?: CsvGroundTruthEvaluation;
  records: Array<Record<string, unknown>>;
  alerts: AlertItem[];
  warnings: string[];
}

export interface CsvJobStatus {
  job_id: string;
  filename: string;
  mode: 'historical' | 'file-only';
  status: 'queued' | 'running' | 'completed' | 'failed' | 'cancelled';
  stage: string;
  progress_pct: number;
  processed_rows: number;
  total_rows: number;
  error: string | null;
  created_at: string;
  updated_at: string;
  completed_at: string | null;
}

@Injectable({
  providedIn: 'root'
})
export class ApiService {
  private get baseUrl(): string {
    return getApiBaseUrl();
  }

  constructor(private http: HttpClient) {}

  getKPIs(): Observable<KPIs> {
    return this.http.get<KPIs>(`${this.baseUrl}/kpis`);
  }

  getRiskDistribution(): Observable<ChartCategoryItem[]> {
    return this.http.get<ChartCategoryItem[]>(`${this.baseUrl}/risk-distribution`);
  }

  getTopSuspiciousIPs(limit = 10): Observable<TopSuspiciousIP[]> {
    return this.http.get<TopSuspiciousIP[]>(`${this.baseUrl}/top-suspicious-ips?limit=${limit}`);
  }

  getDestinationAnalysis(limit = 15): Observable<ChartCategoryItem[]> {
    return this.http.get<ChartCategoryItem[]>(`${this.baseUrl}/destination-analysis?limit=${limit}`);
  }

  getProtocolDistribution(): Observable<ChartCategoryItem[]> {
    return this.http.get<ChartCategoryItem[]>(`${this.baseUrl}/protocol-distribution`);
  }

  getPortDistribution(limit = 10): Observable<ChartCategoryItem[]> {
    return this.http.get<ChartCategoryItem[]>(`${this.baseUrl}/port-distribution?limit=${limit}`);
  }

  getTimelines(resolution = 'hourly'): Observable<TimelinesResponse> {
    return this.http.get<TimelinesResponse>(`${this.baseUrl}/timelines?resolution=${resolution}`);
  }

  getEventsSample(limit = 500): Observable<NetworkEventSample[]> {
    return this.http.get<NetworkEventSample[]>(`${this.baseUrl}/events/sample?limit=${limit}`);
  }

  getAlerts(filters: {
    source_ip?: string;
    risk_level?: string;
    alert_type?: string;
    start_date?: string;
    end_date?: string;
    page?: number;
    page_size?: number;
  } = {}): Observable<PaginatedAlertsResponse> {
    let params = new HttpParams();
    if (filters.source_ip) params = params.set('source_ip', filters.source_ip);
    if (filters.risk_level) params = params.set('risk_level', filters.risk_level);
    if (filters.alert_type) params = params.set('alert_type', filters.alert_type);
    if (filters.start_date) params = params.set('start_date', filters.start_date);
    if (filters.end_date) params = params.set('end_date', filters.end_date);
    params = params.set('page', (filters.page || 1).toString());
    params = params.set('page_size', (filters.page_size || 25).toString());

    return this.http.get<PaginatedAlertsResponse>(`${this.baseUrl}/alerts`, { params });
  }

  getAlertById(alertId: string): Observable<AlertItem> {
    return this.http.get<AlertItem>(`${this.baseUrl}/alerts/${alertId}`);
  }

  startCsvAnalysis(file: File, mode: 'historical' | 'file-only' = 'historical', includeRecords = false): Observable<CsvJobStatus> {
    const body = new FormData();
    body.append('file', file, file.name);
    body.append('mode', mode);
    body.append('include_records', String(includeRecords));
    return this.http.post<CsvJobStatus>(`${this.baseUrl}/analyze-csv`, body);
  }

  getCsvJobStatus(jobId: string): Observable<CsvJobStatus> {
    return this.http.get<CsvJobStatus>(`${this.baseUrl}/analyze-csv/jobs/${encodeURIComponent(jobId)}`);
  }

  getCsvJobResult(jobId: string): Observable<CsvAnalysisResponse> {
    return this.http.get<CsvAnalysisResponse>(`${this.baseUrl}/analyze-csv/jobs/${encodeURIComponent(jobId)}/result`);
  }

  cancelCsvJob(jobId: string): Observable<CsvJobStatus> {
    return this.http.post<CsvJobStatus>(`${this.baseUrl}/analyze-csv/jobs/${encodeURIComponent(jobId)}/cancel`, {});
  }
}
