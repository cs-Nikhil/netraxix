import {
  AfterViewInit,
  ChangeDetectorRef,
  Component,
  ElementRef,
  Input,
  OnChanges,
  OnDestroy,
  SimpleChanges,
  ViewChild,
} from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { CsvAnalysisResponse, CsvSourceAnalysis } from '../../services/api.service';
import type {
  TopologyEdgeData,
  TopologyHostRole,
  TopologyHoverInfo,
  TopologyLabelMode,
  TopologyNodeData,
  TopologySceneHandle,
} from '../../shared/three/csv-topology-3d-scene';

function checkWebGLAvailable(): boolean {
  if (typeof window === 'undefined' || typeof document === 'undefined') return false;
  try {
    const canvas = document.createElement('canvas');
    return !!(canvas.getContext('webgl2') || canvas.getContext('webgl') || canvas.getContext('experimental-webgl'));
  } catch {
    return false;
  }
}

function checkReducedMotion(): boolean {
  return typeof window !== 'undefined' && !!window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
}

type ConnectionsFilter = 'all' | 'top10' | 'top25' | 'top50' | 'suspicious';
type HostTypeFilter = 'all' | 'hub' | 'internal' | 'external' | 'source';
type StatusFilter = 'all' | 'suspicious' | 'normal';
type ViewMode = 'network' | 'top';

@Component({
  selector: 'app-csv-topology-3d',
  standalone: true,
  imports: [CommonModule, FormsModule],
  template: `
    <div class="topo-wrapper">
      <!-- Compact SOC Filter Bar (mirrors Network Topology UX) -->
      <div class="topo-toolbar">
        <input
          class="search-input"
          [(ngModel)]="searchIp"
          (ngModelChange)="rebuildGraph()"
          placeholder="Search IP…"
        />

        <label class="filter-chip">
          Protocol
          <select [(ngModel)]="protocolFilter" (ngModelChange)="rebuildGraph()">
            <option value="ALL">All</option>
            <option *ngFor="let p of availableProtocols" [value]="p">{{ p }}</option>
          </select>
        </label>

        <label class="filter-chip">
          Host type
          <select [(ngModel)]="hostTypeFilter" (ngModelChange)="rebuildGraph()">
            <option value="all">All</option>
            <option value="hub">Core Hubs</option>
            <option value="internal">Internal</option>
            <option value="external">External</option>
            <option value="source">Sources</option>
          </select>
        </label>

        <label class="filter-chip">
          Status
          <select [(ngModel)]="statusFilter" (ngModelChange)="rebuildGraph()">
            <option value="all">All</option>
            <option value="suspicious">Suspicious</option>
            <option value="normal">Normal</option>
          </select>
        </label>

        <label class="filter-chip">
          Connections
          <select [(ngModel)]="connectionsFilter" (ngModelChange)="rebuildGraph()">
            <option value="all">All</option>
            <option value="top10">Top 10</option>
            <option value="top25">Top 25</option>
            <option value="top50">Top 50</option>
            <option value="suspicious">Suspicious only</option>
          </select>
        </label>

        <div class="mode-switch">
          <button type="button" [class.active]="viewMode === 'network'" (click)="setViewMode('network')">Network</button>
          <button type="button" [class.active]="viewMode === 'top'" (click)="setViewMode('top')">Top</button>
        </div>
      </div>

      <!-- Main 3D Stage + Inspector Drawer -->
      <div class="topo-body">
        <div class="stage-card">
          <div class="stage-hud-top">
            <span class="live-status">
              <span class="dot"></span>
              3D TOPOLOGY · {{ visibleNodes.length }} hosts · {{ visibleEdges.length }} edges
            </span>
            <div class="hud-actions">
              <button type="button" class="hud-btn" (click)="cycleLabels()">Labels: {{ labelMode }}</button>
              <button type="button" class="hud-btn" [class.active]="autoRotate" (click)="toggleOrbit()">
                {{ autoRotate ? 'Orbit: On' : 'Orbit: Off' }}
              </button>
              <button type="button" class="hud-btn" *ngIf="selectedNode" (click)="focusSelected()">Focus Selected</button>
              <button type="button" class="hud-btn" (click)="fitGraph()">Fit Graph</button>
              <button type="button" class="hud-btn" (click)="resetView()">Reset View</button>
            </div>
          </div>

          <div class="webgl-stage" #stageHost></div>

          <div class="fallback-msg" *ngIf="webglUnavailable">
            WebGL is unavailable in this browser environment. Switch to the <strong>Hosts &amp; Connections</strong> tab to inspect all edges.
          </div>

          <div class="fallback-msg" *ngIf="!webglUnavailable && !visibleNodes.length">
            No hosts or edges match the current filter criteria.
          </div>

          <!-- Hover Tooltip -->
          <div
            class="hover-tooltip"
            *ngIf="hoverInfo as hi"
            [style.left.px]="hi.x + 14"
            [style.top.px]="hi.y + 14"
          >
            <div class="tt-ip mono">{{ hi.node.id }}</div>
            <div class="tt-meta">
              <span class="role-dot" [ngClass]="hi.node.role"></span>{{ hi.node.role | uppercase }} · {{ hi.node.degree }} neighbors · {{ hi.node.totalFlows | number }} flows
            </div>
            <div class="tt-risk" *ngIf="hi.node.isSuspicious">
              Risk {{ hi.node.riskScore }} ({{ hi.node.riskLevel }}) · {{ hi.node.suspiciousFlows | number }} flagged
            </div>
          </div>

          <!-- Bottom Legend & Controls Hint -->
          <div class="stage-hud-bottom">
            <div class="legend">
              <span><i class="lg hub"></i>Core Hub / Server</span>
              <span><i class="lg suspicious"></i>Suspicious Host</span>
              <span><i class="lg internal"></i>Normal Internal</span>
              <span><i class="lg external"></i>External</span>
            </div>
            <span class="hint">Drag to orbit · Scroll to zoom · Right-drag to pan · Click node to focus</span>
          </div>
        </div>

        <!-- Side Inspector Panel -->
        <aside class="inspector-card">
          <ng-container *ngIf="selectedNode as node; else emptyInspector">
            <div class="ins-kicker">SELECTED HOST</div>
            <div class="ins-ip mono">{{ node.id }}</div>
            <div class="ins-badges">
              <span class="role-pill" [ngClass]="node.role">{{ node.role | uppercase }}</span>
              <span class="risk-pill" [ngClass]="node.riskLevel.toLowerCase()">{{ node.riskScore }} · {{ node.riskLevel }}</span>
            </div>

            <div class="ins-stats">
              <div><strong>{{ node.degree }}</strong><span>degree</span></div>
              <div><strong>{{ node.inbound }}</strong><span>inbound</span></div>
              <div><strong>{{ node.outbound }}</strong><span>outbound</span></div>
            </div>

            <div class="ins-kv"><span>Total Flows</span><strong>{{ node.totalFlows | number }}</strong></div>
            <div class="ins-kv"><span>Flagged Flows</span><strong [class.bad]="node.suspiciousFlows > 0">{{ node.suspiciousFlows | number }}</strong></div>
            <div class="ins-kv" *ngIf="node.baselineSource"><span>Baseline</span><strong>{{ node.baselineSource }} ({{ node.baselineConfidence || 'high' }})</strong></div>
            <div class="ins-kv" *ngIf="node.newDestinationCount !== undefined"><span>New Destinations</span><strong>{{ node.newDestinationCount }}</strong></div>
            <div class="ins-kv" *ngIf="node.ports.length">
              <span>Ports</span>
              <strong class="mono">{{ node.ports | slice:0:8 }}</strong>
            </div>

            <div class="ins-section">
              <div class="ins-kicker">CONNECTED PARTNERS ({{ node.partners.length }})</div>
              <div class="partner-list">
                <button
                  type="button"
                  class="partner-btn"
                  *ngFor="let p of node.partners | slice:0:20"
                  (click)="jumpToNode(p.ip)"
                >
                  <span class="p-dir">{{ p.direction === 'out' ? '→' : p.direction === 'in' ? '←' : '↔' }}</span>
                  <span class="mono">{{ p.ip }}</span>
                  <strong [class.bad]="p.suspicious > 0">{{ p.flows | number }}</strong>
                </button>
              </div>
            </div>

            <div class="ins-section" *ngIf="node.reasons?.length">
              <div class="ins-kicker">DETECTION REASONS</div>
              <ul class="reason-list">
                <li *ngFor="let r of node.reasons">{{ r }}</li>
              </ul>
            </div>
          </ng-container>

          <ng-template #emptyInspector>
            <div class="ins-empty">
              <div class="ins-kicker">INTERACTIVE 3D INSPECTOR</div>
              <h3>Explore your uploaded network</h3>
              <p>Click any host sphere in 3D space to highlight its direct East-West neighborhood, inspect connections, and jump between partners.</p>
              <div class="ins-summary" *ngIf="analysis">
                <div><span>Total Hosts</span><strong>{{ allNodes.length }}</strong></div>
                <div><span>Suspicious</span><strong class="bad">{{ suspiciousHostCount }}</strong></div>
                <div><span>Edges</span><strong>{{ allEdges.length }}</strong></div>
              </div>
            </div>
          </ng-template>
        </aside>
      </div>
    </div>
  `,
  styles: [`
    :host { display: block; }
    .topo-wrapper { display: flex; flex-direction: column; gap: 0.75rem; }
    .topo-toolbar {
      display: flex; align-items: center; gap: 0.55rem; flex-wrap: wrap;
      padding: 0.7rem 0.85rem; border-radius: 9px;
      background: #0c1729; border: 1px solid #1f334f;
    }
    .search-input {
      min-width: 170px; flex: 1; max-width: 240px;
      background: #07101f; border: 1px solid #284264; border-radius: 6px;
      color: #e4f0ff; padding: 0.42rem 0.65rem; font-size: 0.76rem;
    }
    .filter-chip {
      display: inline-flex; align-items: center; gap: 0.35rem;
      color: #7c95b4; font-size: 0.72rem;
    }
    .filter-chip select {
      background: #07101f; border: 1px solid #284264; border-radius: 6px;
      color: #dce9fa; padding: 0.36rem 0.5rem; font-size: 0.73rem;
    }
    .mode-switch {
      margin-left: auto; display: inline-flex; border: 1px solid #264062;
      border-radius: 6px; overflow: hidden; background: #07101f;
    }
    .mode-switch button {
      border: 0; background: transparent; color: #87a2c2; padding: 0.36rem 0.7rem;
      font-size: 0.72rem; font-weight: 600; cursor: pointer;
    }
    .mode-switch button.active { background: #0284c7; color: #fff; }
    .topo-body {
      display: grid; grid-template-columns: minmax(0, 1fr) 295px; gap: 0.8rem; align-items: stretch;
    }
    .stage-card {
      position: relative; overflow: hidden; border-radius: 10px;
      background: radial-gradient(circle at 50% 45%, #172d52 0%, #0a162b 68%, #060d1b 100%);
      border: 1px solid #29466e; min-height: 600px; display: flex; flex-direction: column;
    }
    .webgl-stage { width: 100%; height: 600px; overflow: hidden; }
    .stage-hud-top {
      position: absolute; top: 0.7rem; left: 0.8rem; right: 0.8rem; z-index: 4;
      display: flex; align-items: center; justify-content: space-between; gap: 0.5rem;
      flex-wrap: wrap; pointer-events: none;
    }
    .live-status {
      display: inline-flex; align-items: center; gap: 0.45rem;
      padding: 0.3rem 0.65rem; border-radius: 999px;
      background: rgba(6, 13, 27, 0.78); border: 1px solid #243c5e;
      color: #a9c4e2; font-size: 0.7rem; font-weight: 600; backdrop-filter: blur(4px);
    }
    .live-status .dot { width: 6px; height: 6px; border-radius: 50%; background: #34d399; }
    .hud-actions { display: flex; gap: 0.35rem; flex-wrap: wrap; pointer-events: auto; }
    .hud-btn {
      padding: 0.28rem 0.6rem; border-radius: 5px; font-size: 0.68rem; font-weight: 600;
      background: rgba(11, 22, 40, 0.84); border: 1px solid #2a4569; color: #b7cde8;
      cursor: pointer; backdrop-filter: blur(4px);
    }
    .hud-btn:hover { border-color: #38bdf8; color: #fff; }
    .hud-btn.active { border-color: #38bdf8; background: rgba(2, 132, 199, 0.35); color: #e0f2fe; }
    .stage-hud-bottom {
      position: absolute; bottom: 0.6rem; left: 0.8rem; right: 0.8rem; z-index: 4;
      display: flex; align-items: center; justify-content: space-between; gap: 0.6rem;
      flex-wrap: wrap; pointer-events: none;
    }
    .legend { display: flex; gap: 0.75rem; flex-wrap: wrap; font-size: 0.68rem; color: #9cb5d4; }
    .legend span { display: inline-flex; align-items: center; gap: 0.35rem; }
    .lg { width: 9px; height: 9px; border-radius: 50%; display: inline-block; }
    .lg.hub { background: #2dd4bf; }
    .lg.suspicious { background: #fb7185; }
    .lg.internal { background: #38bdf8; }
    .lg.external { background: #34d399; }
    .hint { font-size: 0.66rem; color: #6783a3; }
    .fallback-msg {
      position: absolute; inset: 0; display: grid; place-items: center; text-align: center;
      padding: 2rem; color: #9ab3d1; font-size: 0.85rem; pointer-events: none;
    }
    .hover-tooltip {
      position: absolute; z-index: 10; pointer-events: none;
      padding: 0.5rem 0.7rem; border-radius: 7px;
      background: rgba(6, 13, 27, 0.94); border: 1px solid #38bdf8;
      box-shadow: 0 8px 24px rgba(0, 0, 0, 0.5); font-size: 0.7rem; max-width: 260px;
    }
    .tt-ip { color: #f1f7ff; font-weight: 700; margin-bottom: 0.15rem; }
    .tt-meta { color: #9bb4d2; display: flex; align-items: center; gap: 0.35rem; }
    .tt-risk { color: #fda4af; margin-top: 0.18rem; font-weight: 600; }
    .role-dot { width: 7px; height: 7px; border-radius: 50%; display: inline-block; }
    .role-dot.hub { background: #2dd4bf; }
    .role-dot.suspicious { background: #fb7185; }
    .role-dot.internal { background: #38bdf8; }
    .role-dot.external { background: #34d399; }
    .inspector-card {
      padding: 0.95rem; border-radius: 10px;
      background: linear-gradient(155deg, #0f1b2f, #0b1424);
      border: 1px solid #1f334f; display: flex; flex-direction: column; max-height: 600px; overflow-y: auto;
    }
    .ins-kicker { color: #6f94c4; font-size: 0.62rem; font-weight: 800; letter-spacing: 0.12em; }
    .ins-ip { margin: 0.3rem 0 0.45rem; color: #f4f8ff; font-size: 1rem; font-weight: 700; }
    .ins-badges { display: flex; gap: 0.35rem; flex-wrap: wrap; }
    .role-pill, .risk-pill { padding: 0.16rem 0.42rem; border-radius: 4px; font-size: 0.62rem; font-weight: 700; }
    .role-pill.hub { color: #5eead4; background: rgba(45, 212, 191, 0.15); }
    .role-pill.suspicious { color: #fda4af; background: rgba(251, 113, 133, 0.16); }
    .role-pill.internal { color: #7dd3fc; background: rgba(56, 189, 248, 0.15); }
    .role-pill.external { color: #6ee7b7; background: rgba(52, 211, 153, 0.15); }
    .risk-pill.low { color: #6ee7b7; background: rgba(16, 185, 129, 0.14); }
    .risk-pill.medium { color: #fcd34d; background: rgba(245, 158, 11, 0.15); }
    .risk-pill.high { color: #fda4af; background: rgba(244, 63, 94, 0.18); }
    .risk-pill.critical { color: #fecdd3; background: rgba(190, 18, 60, 0.38); }
    .ins-stats { display: grid; grid-template-columns: repeat(3, 1fr); gap: 0.35rem; margin: 0.85rem 0; }
    .ins-stats div {
      padding: 0.45rem 0.25rem; border-radius: 6px; border: 1px solid #203754;
      background: #081221; text-align: center;
    }
    .ins-stats strong { display: block; color: #f0f6ff; font-size: 0.95rem; }
    .ins-stats span { color: #6e88a7; font-size: 0.62rem; }
    .ins-kv {
      display: flex; justify-content: space-between; gap: 0.5rem;
      padding: 0.42rem 0; border-bottom: 1px solid #1a2e49; font-size: 0.72rem;
    }
    .ins-kv span { color: #7790ae; }
    .ins-kv strong { color: #e6f0fc; text-align: right; word-break: break-word; }
    .bad { color: #fb7185 !important; }
    .ins-section { margin-top: 0.85rem; }
    .partner-list { display: flex; flex-direction: column; gap: 0.3rem; margin-top: 0.45rem; max-height: 170px; overflow-y: auto; }
    .partner-btn {
      display: flex; align-items: center; gap: 0.4rem; width: 100%;
      padding: 0.36rem 0.5rem; border-radius: 5px; border: 1px solid #1f3451;
      background: #081221; color: #c7d9ee; font-size: 0.69rem; cursor: pointer; text-align: left;
    }
    .partner-btn:hover { border-color: #38bdf8; }
    .partner-btn strong { margin-left: auto; color: #8bb0d8; }
    .p-dir { color: #38bdf8; }
    .reason-list { margin: 0.45rem 0 0; padding-left: 1rem; color: #b5c8df; font-size: 0.69rem; line-height: 1.45; }
    .ins-empty { padding: 1.5rem 0.25rem; }
    .ins-empty h3 { margin: 0.4rem 0; color: #edf4ff; font-size: 0.96rem; }
    .ins-empty p { margin: 0; color: #7a93b1; font-size: 0.75rem; line-height: 1.5; }
    .ins-summary { display: grid; grid-template-columns: repeat(3, 1fr); gap: 0.4rem; margin-top: 1.1rem; }
    .ins-summary div { padding: 0.55rem 0.25rem; border-radius: 6px; background: #081221; border: 1px solid #203754; text-align: center; }
    .ins-summary span { display: block; font-size: 0.62rem; color: #738eab; }
    .ins-summary strong { font-size: 1rem; color: #f0f6ff; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
    @media (max-width: 1120px) {
      .topo-body { grid-template-columns: 1fr; }
      .inspector-card { max-height: none; }
      .webgl-stage { height: 480px; }
      .stage-card { min-height: 480px; }
    }
  `],
})
export class CsvTopology3DComponent implements AfterViewInit, OnChanges, OnDestroy {
  @Input({ required: true }) analysis!: CsvAnalysisResponse;
  @ViewChild('stageHost') stageHost?: ElementRef<HTMLElement>;

  searchIp = '';
  protocolFilter = 'ALL';
  hostTypeFilter: HostTypeFilter = 'all';
  statusFilter: StatusFilter = 'all';
  connectionsFilter: ConnectionsFilter = 'all';
  viewMode: ViewMode = 'network';
  labelMode: TopologyLabelMode = 'smart';
  autoRotate = false;
  webglUnavailable = false;

  allNodes: TopologyNodeData[] = [];
  allEdges: TopologyEdgeData[] = [];
  visibleNodes: TopologyNodeData[] = [];
  visibleEdges: TopologyEdgeData[] = [];
  availableProtocols: string[] = [];
  selectedNode: TopologyNodeData | null = null;
  hoverInfo: TopologyHoverInfo | null = null;

  private sceneHandle: TopologySceneHandle | null = null;
  private mountFn: typeof import('../../shared/three/csv-topology-3d-scene').mountCsvTopology3DScene | null = null;
  private viewReady = false;
  private destroyed = false;

  constructor(private cdr: ChangeDetectorRef) {}

  get suspiciousHostCount(): number {
    return this.allNodes.filter(n => n.isSuspicious).length;
  }

  ngAfterViewInit(): void {
    this.viewReady = true;
    this.deriveFullTopology();
    this.rebuildGraph();
  }

  ngOnChanges(changes: SimpleChanges): void {
    if (changes['analysis'] && this.viewReady) {
      this.deriveFullTopology();
      this.rebuildGraph();
    }
  }

  ngOnDestroy(): void {
    this.destroyed = true;
    this.disposeScene();
  }

  private deriveFullTopology(): void {
    const res = this.analysis;
    if (!res) {
      this.allNodes = [];
      this.allEdges = [];
      return;
    }

    const sourceMap = new Map<string, CsvSourceAnalysis>(
      (res.source_ip_analysis || []).map(s => [s.source_ip, s])
    );
    const destMap = new Map(
      (res.destination_analysis || []).map(d => [d.destination_ip, d])
    );

    const protoSet = new Set<string>();
    const rawEdges = res.communication_edges || [];

    const edgeList: TopologyEdgeData[] = rawEdges.map((e, i) => {
      (e.protocols || []).forEach(p => protoSet.add(p));
      return {
        id: `${e.source_ip}->${e.destination_ip}-${i}`,
        source: e.source_ip,
        target: e.destination_ip,
        flows: e.connection_count,
        suspiciousFlows: e.suspicious_connections,
        riskScore: e.max_risk_score,
        riskLevel: e.risk_level,
        isSuspicious: e.suspicious_connections > 0 || e.risk_level === 'HIGH' || e.risk_level === 'CRITICAL',
        isInternal: e.internal_destination,
        ports: e.ports || [],
        protocols: e.protocols || [],
      };
    });

    const nodeIds = new Set<string>();
    for (const e of edgeList) {
      nodeIds.add(e.source);
      nodeIds.add(e.target);
    }

    const riskRank = { LOW: 0, MEDIUM: 1, HIGH: 2, CRITICAL: 3 } as const;
    const inbound = new Map<string, number>();
    const outbound = new Map<string, number>();
    const neighbors = new Map<string, Set<string>>();
    const partnerStats = new Map<string, Map<string, { inF: number; outF: number; susp: number; riskLevel: string }>>();

    for (const id of nodeIds) {
      inbound.set(id, 0);
      outbound.set(id, 0);
      neighbors.set(id, new Set());
      partnerStats.set(id, new Map());
    }

    for (const e of edgeList) {
      outbound.set(e.source, (outbound.get(e.source) || 0) + 1);
      inbound.set(e.target, (inbound.get(e.target) || 0) + 1);
      neighbors.get(e.source)?.add(e.target);
      neighbors.get(e.target)?.add(e.source);

      const sMap = partnerStats.get(e.source)!;
      const sp = sMap.get(e.target) || { inF: 0, outF: 0, susp: 0, riskLevel: e.riskLevel };
      sp.outF += e.flows;
      sp.susp += e.suspiciousFlows;
      if (riskRank[e.riskLevel] > riskRank[sp.riskLevel as keyof typeof riskRank]) sp.riskLevel = e.riskLevel;
      sMap.set(e.target, sp);

      const tMap = partnerStats.get(e.target)!;
      const tp = tMap.get(e.source) || { inF: 0, outF: 0, susp: 0, riskLevel: e.riskLevel };
      tp.inF += e.flows;
      tp.susp += e.suspiciousFlows;
      if (riskRank[e.riskLevel] > riskRank[tp.riskLevel as keyof typeof riskRank]) tp.riskLevel = e.riskLevel;
      tMap.set(e.source, tp);
    }

    const nodeList: TopologyNodeData[] = [];
    for (const id of nodeIds) {
      const src = sourceMap.get(id);
      const dst = destMap.get(id);
      const inDeg = inbound.get(id) || 0;
      const outDeg = outbound.get(id) || 0;
      const deg = neighbors.get(id)?.size || 0;
      const isInternal = dst ? dst.internal : this.isPrivateIp(id);
      const isSusp = src ? src.suspicious_connections > 0 : false;
      const isHub = !src && isInternal && inDeg >= 2;

      let role: TopologyHostRole = 'internal';
      if (!isInternal) role = 'external';
      else if (isHub || (inDeg >= 4 && inDeg >= outDeg)) role = 'hub';
      else if (isSusp) role = 'suspicious';

      const ports = Array.from(new Set([...(dst?.ports || [])])).sort((a, b) => a - b);
      const protocols = Array.from(new Set([...(dst?.protocols || [])])).sort();
      const partners = Array.from(partnerStats.get(id)!.entries())
        .map(([ip, st]) => ({
          ip,
          direction: (st.inF > 0 && st.outF > 0 ? 'both' : st.outF > 0 ? 'out' : 'in') as 'in' | 'out' | 'both',
          flows: st.inF + st.outF,
          suspicious: st.susp,
          riskLevel: st.riskLevel,
        }))
        .sort((a, b) => b.flows - a.flows);

      nodeList.push({
        id,
        role,
        isSuspicious: isSusp,
        isInternal,
        isSource: Boolean(src),
        degree: deg,
        inbound: inDeg,
        outbound: outDeg,
        totalFlows: src ? src.total_connections : dst ? dst.connection_count : partners.reduce((a, p) => a + p.flows, 0),
        suspiciousFlows: src ? src.suspicious_connections : dst ? dst.suspicious_connections : 0,
        riskScore: src ? src.overall_risk_score : 0,
        riskLevel: src ? src.risk_level : 'LOW',
        ports,
        protocols,
        baselineSource: src?.baseline_source,
        baselineConfidence: src?.baseline_confidence,
        newDestinationCount: src?.new_destination_count,
        reasons: src?.detection_reasons,
        partners,
      });
    }

    this.availableProtocols = Array.from(protoSet).sort();
    this.allNodes = nodeList;
    this.allEdges = edgeList;
  }

  private isPrivateIp(ip: string): boolean {
    return /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.)/.test(ip.trim());
  }

  setViewMode(mode: ViewMode): void {
    this.viewMode = mode;
    this.rebuildGraph();
  }

  rebuildGraph(): void {
    let edges = [...this.allEdges];

    if (this.protocolFilter !== 'ALL') {
      edges = edges.filter(e => e.protocols.includes(this.protocolFilter));
    }
    if (this.connectionsFilter === 'suspicious') {
      edges = edges.filter(e => e.isSuspicious);
    }
    if (this.viewMode === 'top' || this.connectionsFilter === 'top10' || this.connectionsFilter === 'top25' || this.connectionsFilter === 'top50') {
      edges.sort((a, b) => b.flows - a.flows);
      const limit =
        this.connectionsFilter === 'top10' ? 10 :
        this.connectionsFilter === 'top25' ? 25 :
        this.connectionsFilter === 'top50' ? 50 : 30;
      edges = edges.slice(0, limit);
    }

    const q = this.searchIp.trim().toLowerCase();
    const allowedNodeIds = new Set<string>();
    for (const nd of this.allNodes) {
      if (this.hostTypeFilter === 'hub' && nd.role !== 'hub') continue;
      if (this.hostTypeFilter === 'internal' && !nd.isInternal) continue;
      if (this.hostTypeFilter === 'external' && nd.isInternal) continue;
      if (this.hostTypeFilter === 'source' && !nd.isSource) continue;
      if (this.statusFilter === 'suspicious' && !nd.isSuspicious) continue;
      if (this.statusFilter === 'normal' && nd.isSuspicious) continue;
      allowedNodeIds.add(nd.id);
    }

    // If search query is set, include matches and their direct neighbors
    if (q) {
      const matched = new Set<string>();
      for (const id of allowedNodeIds) {
        if (id.toLowerCase().includes(q)) matched.add(id);
      }
      const expanded = new Set<string>(matched);
      for (const e of edges) {
        if (matched.has(e.source)) expanded.add(e.target);
        if (matched.has(e.target)) expanded.add(e.source);
      }
      edges = edges.filter(e => expanded.has(e.source) && expanded.has(e.target));
      this.visibleNodes = this.allNodes.filter(nd => expanded.has(nd.id));
    } else {
      edges = edges.filter(e => allowedNodeIds.has(e.source) && allowedNodeIds.has(e.target));
      const connected = new Set<string>();
      for (const e of edges) {
        connected.add(e.source);
        connected.add(e.target);
      }
      this.visibleNodes = this.allNodes.filter(nd => connected.has(nd.id));
    }
    this.visibleEdges = edges;

    if (this.selectedNode && !this.visibleNodes.some(nd => nd.id === this.selectedNode!.id)) {
      this.selectedNode = null;
    }

    void this.mountOrRemountScene();
  }

  private async mountOrRemountScene(): Promise<void> {
    this.disposeScene();
    this.hoverInfo = null;
    if (!this.stageHost?.nativeElement || this.visibleNodes.length === 0) {
      this.cdr.detectChanges();
      return;
    }
    if (!checkWebGLAvailable()) {
      this.webglUnavailable = true;
      this.cdr.detectChanges();
      return;
    }
    this.webglUnavailable = false;
    if (!this.mountFn) {
      const mod = await import('../../shared/three/csv-topology-3d-scene');
      if (this.destroyed) return;
      this.mountFn = mod.mountCsvTopology3DScene;
    }
    if (!this.stageHost?.nativeElement || this.destroyed) return;
    this.sceneHandle = this.mountFn(this.stageHost.nativeElement, this.visibleNodes, this.visibleEdges, {
      reducedMotion: checkReducedMotion(),
      onSelect: (nodeId) => {
        this.selectedNode = nodeId ? this.visibleNodes.find(nd => nd.id === nodeId) ?? null : null;
        this.cdr.detectChanges();
      },
      onHover: (info) => {
        this.hoverInfo = info;
        this.cdr.detectChanges();
      },
    });
    this.sceneHandle.setLabelMode(this.labelMode);
    this.sceneHandle.setAutoRotate(this.autoRotate);
    if (this.selectedNode) {
      this.sceneHandle.updateSelection(this.selectedNode.id);
    }
    this.cdr.detectChanges();
  }

  private disposeScene(): void {
    this.sceneHandle?.dispose();
    this.sceneHandle = null;
  }

  jumpToNode(ip: string): void {
    const found = this.visibleNodes.find(nd => nd.id === ip);
    if (!found) return;
    this.selectedNode = found;
    this.sceneHandle?.updateSelection(found.id);
    this.sceneHandle?.focusNode(found.id);
    this.cdr.detectChanges();
  }

  cycleLabels(): void {
    const order: TopologyLabelMode[] = ['smart', 'all', 'off'];
    this.labelMode = order[(order.indexOf(this.labelMode) + 1) % order.length];
    this.sceneHandle?.setLabelMode(this.labelMode);
    this.cdr.detectChanges();
  }

  toggleOrbit(): void {
    this.autoRotate = !this.autoRotate;
    this.sceneHandle?.setAutoRotate(this.autoRotate);
    this.cdr.detectChanges();
  }

  focusSelected(): void {
    if (this.selectedNode) this.sceneHandle?.focusNode(this.selectedNode.id);
  }

  fitGraph(): void {
    this.sceneHandle?.fitGraph();
  }

  resetView(): void {
    this.selectedNode = null;
    this.sceneHandle?.resetView();
    this.cdr.detectChanges();
  }
}
