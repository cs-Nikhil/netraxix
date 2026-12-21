import { Component, OnDestroy, OnInit } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { ApiService, NetworkEventSample, TopSuspiciousIP } from '../../services/api.service';

type HostType = 'Internal' | 'Server' | 'External' | 'Suspicious';
type StatusFilter = 'All' | 'Normal' | 'Suspicious';
type DensityFilter = 'all' | 'top10' | 'top25' | 'top50' | 'highActivity' | 'suspiciousOnly';
type ViewMode = 'network' | 'topConnections';

export interface GraphNode {
  id: string;
  x: number;
  y: number;
  vx: number;
  vy: number;
  degree: number;
  inbound: number;
  outbound: number;
  totalFlows: number;
  protocols: string[];
  ports: number[];
  type: HostType;
  suspicious: boolean;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  count: number;
  protocols: string[];
  ports: number[];
  suspicious: boolean;
  isBiDirectional?: boolean;
}

export interface PartnerSummary {
  ip: string;
  count: number;
  direction: 'Inbound' | 'Outbound';
  type: HostType;
  suspicious: boolean;
}

@Component({
  selector: 'app-network',
  standalone: true,
  imports: [CommonModule, FormsModule],
  templateUrl: './network.component.html',
  styleUrl: './network.component.css'
})
export class NetworkComponent implements OnInit, OnDestroy {
  sampleLimit = 300;
  events: NetworkEventSample[] = [];
  topIps: TopSuspiciousIP[] = [];
  loading = true;

  // View & Filter State
  viewMode: ViewMode = 'network';
  searchTerm = '';
  protocolFilter = 'All';
  hostTypeFilter = 'All';
  statusFilter: StatusFilter = 'All';
  densityFilter: DensityFilter = 'all';

  // Selection & Hover State
  selectedIp: string | null = null;
  hoveredIp: string | null = null;
  hoveredEdge: GraphEdge | null = null;
  tooltipX = 0;
  tooltipY = 0;

  // Viewport / Pan & Zoom
  zoom = 1;
  panX = 0;
  panY = 0;
  isPanning = false;
  private panStart = { x: 0, y: 0, panX: 0, panY: 0 };
  private simulationFrame: number | null = null;
  private simulationTick = 0;
  private dragNode: GraphNode | null = null;

  // Graph Data
  nodes: GraphNode[] = [];
  edges: GraphEdge[] = [];
  visibleNodes: GraphNode[] = [];
  visibleEdges: GraphEdge[] = [];
  availableProtocols: string[] = [];
  selectedNode: GraphNode | null = null;
  selectedPartners: PartnerSummary[] = [];

  // Time Filters
  minTimestamp = '';
  maxTimestamp = '';
  fromTimestamp = '';
  toTimestamp = '';

  constructor(private api: ApiService) {}

  ngOnInit(): void {
    this.loadData();
  }

  ngOnDestroy(): void {
    if (this.simulationFrame !== null) {
      cancelAnimationFrame(this.simulationFrame);
    }
  }

  loadData(): void {
    this.loading = true;
    this.selectedIp = null;
    this.selectedNode = null;
    
    this.api.getEventsSample(this.sampleLimit).subscribe({
      next: (res) => {
        this.events = res;
        this.setTimeBounds();
        this.buildGraph();
        this.loading = false;
      },
      error: (err) => {
        console.error('Error loading network graph events', err);
        this.loading = false;
      }
    });

    this.api.getTopSuspiciousIPs(50).subscribe({
      next: (res) => {
        this.topIps = res;
        if (this.events.length) {
          this.buildGraph();
        }
      }
    });
  }

  private setTimeBounds(): void {
    const times = this.events.map(event => event.Timestamp).filter(Boolean).sort();
    this.minTimestamp = times[0] || '';
    this.maxTimestamp = times[times.length - 1] || '';
    this.fromTimestamp = this.toInputTimestamp(this.minTimestamp);
    this.toTimestamp = this.toInputTimestamp(this.maxTimestamp);
  }

  private toInputTimestamp(value: string): string {
    return value ? value.replace(' ', 'T') : '';
  }

  private buildGraph(): void {
    const eventList = this.filteredEvents();
    const nodeMap = new Map<string, GraphNode>();
    const edgeMap = new Map<string, GraphEdge>();
    const suspicious = new Set(this.topIps.map(item => item._id));

    const ensureNode = (id: string): GraphNode => {
      let node = nodeMap.get(id);
      if (!node) {
        node = {
          id,
          x: 0,
          y: 0,
          vx: 0,
          vy: 0,
          degree: 0,
          inbound: 0,
          outbound: 0,
          totalFlows: 0,
          protocols: [],
          ports: [],
          type: 'Internal',
          suspicious: suspicious.has(id)
        };
        nodeMap.set(id, node);
      }
      return node;
    };

    // Aggregate flows into host-to-host edges
    eventList.forEach((event) => {
      const source = ensureNode(event.Source_IP);
      const target = ensureNode(event.Destination_IP);

      source.outbound++;
      target.inbound++;
      source.totalFlows++;
      target.totalFlows++;

      if (event.Protocol) {
        source.protocols = this.unique([...source.protocols, event.Protocol]);
        target.protocols = this.unique([...target.protocols, event.Protocol]);
      }
      if (event.Destination_Port) {
        target.ports = this.uniqueNumbers([...target.ports, event.Destination_Port]);
      }

      const edgeId = `${event.Source_IP}→${event.Destination_IP}`;
      let edge = edgeMap.get(edgeId);
      if (!edge) {
        edge = {
          id: edgeId,
          source: event.Source_IP,
          target: event.Destination_IP,
          count: 0,
          protocols: [],
          ports: [],
          suspicious: false
        };
        edgeMap.set(edgeId, edge);
      }
      edge.count++;
      if (event.Protocol) edge.protocols = this.unique([...edge.protocols, event.Protocol]);
      if (event.Destination_Port) edge.ports = this.uniqueNumbers([...edge.ports, event.Destination_Port]);
      edge.suspicious = edge.suspicious || suspicious.has(event.Source_IP) || suspicious.has(event.Destination_IP);
    });

    // Detect bidirectional edge relationships
    edgeMap.forEach((edge) => {
      const reverseId = `${edge.target}→${edge.source}`;
      if (edgeMap.has(reverseId)) {
        edge.isBiDirectional = true;
      }
    });

    // Node Type Classification & Initial Radial Position Placement
    const nodeList = Array.from(nodeMap.values());
    const totalCount = nodeList.length;
    const cx = 500;
    const cy = 290;
    const radius = Math.min(340, 140 + totalCount * 4.5);

    nodeList.forEach((node, idx) => {
      node.degree = node.inbound + node.outbound;
      node.suspicious = suspicious.has(node.id);
      node.type = this.classifyHostType(node);

      // Initial layout circle position to prevent compressed initial state
      const angle = (idx / Math.max(1, totalCount)) * 2 * Math.PI;
      const jitter = (idx % 3 - 1) * 35;
      node.x = cx + (radius + jitter) * Math.cos(angle);
      node.y = cy + (radius + jitter) * Math.sin(angle);
      node.vx = 0;
      node.vy = 0;
    });

    this.nodes = nodeList;
    this.edges = Array.from(edgeMap.values());
    this.availableProtocols = this.unique(this.events.map(event => event.Protocol).filter(Boolean));

    this.applyFilters();
    this.startSimulation();
  }

  private filteredEvents(): NetworkEventSample[] {
    return this.events.filter(event => {
      const protocolMatch = this.protocolFilter === 'All' || event.Protocol === this.protocolFilter;
      const eventTime = this.toInputTimestamp(event.Timestamp);
      const fromMatch = !this.fromTimestamp || eventTime >= this.fromTimestamp;
      const toMatch = !this.toTimestamp || eventTime <= this.toTimestamp;
      return protocolMatch && fromMatch && toMatch;
    });
  }

  applyFilters(): void {
    let filteredNodes = [...this.nodes];

    // Apply Host Type & Status Filters
    filteredNodes = filteredNodes.filter(node => {
      const hostMatch = this.hostTypeFilter === 'All' || node.type === this.hostTypeFilter;
      const statusMatch = this.statusFilter === 'All' ||
        (this.statusFilter === 'Suspicious' ? node.suspicious : !node.suspicious);
      return hostMatch && statusMatch;
    });

    // Apply View Mode
    if (this.viewMode === 'topConnections') {
      // Filter for top 30% edges by flow count
      const avgFlow = this.edges.reduce((sum, e) => sum + e.count, 0) / Math.max(1, this.edges.length);
      const topEdges = this.edges.filter(e => e.count >= Math.max(2, avgFlow));
      const activeIds = new Set<string>();
      topEdges.forEach(e => { activeIds.add(e.source); activeIds.add(e.target); });
      filteredNodes = filteredNodes.filter(node => activeIds.has(node.id));
    }

    // Apply Density View Filter
    if (this.densityFilter !== 'all') {
      if (this.densityFilter === 'top10') {
        const topIds = new Set(filteredNodes.sort((a, b) => b.degree - a.degree).slice(0, 10).map(n => n.id));
        filteredNodes = filteredNodes.filter(node => topIds.has(node.id));
      } else if (this.densityFilter === 'top25') {
        const topIds = new Set(filteredNodes.sort((a, b) => b.degree - a.degree).slice(0, 25).map(n => n.id));
        filteredNodes = filteredNodes.filter(node => topIds.has(node.id));
      } else if (this.densityFilter === 'top50') {
        const topIds = new Set(filteredNodes.sort((a, b) => b.degree - a.degree).slice(0, 50).map(n => n.id));
        filteredNodes = filteredNodes.filter(node => topIds.has(node.id));
      } else if (this.densityFilter === 'highActivity') {
        const activeIds = new Set<string>();
        this.edges.filter(e => e.count > 2).forEach(e => { activeIds.add(e.source); activeIds.add(e.target); });
        filteredNodes = filteredNodes.filter(node => activeIds.has(node.id));
      } else if (this.densityFilter === 'suspiciousOnly') {
        filteredNodes = filteredNodes.filter(node => node.suspicious);
      }
    }

    this.visibleNodes = filteredNodes;
    const visibleIds = new Set(this.visibleNodes.map(node => node.id));
    this.visibleEdges = this.edges.filter(edge => visibleIds.has(edge.source) && visibleIds.has(edge.target));

    if (this.selectedIp && !visibleIds.has(this.selectedIp)) {
      this.clearSelection();
    }
    this.updateDetails();
  }

  setViewMode(mode: ViewMode): void {
    this.viewMode = mode;
    this.applyFilters();
    this.startSimulation();
  }

  onFilterChange(): void {
    this.applyFilters();
    this.startSimulation();
  }

  private classifyHostType(node: GraphNode): HostType {
    if (node.suspicious) return 'Suspicious';
    if (!this.isPrivateIp(node.id)) return 'External';
    return node.inbound > node.outbound * 1.3 ? 'Server' : 'Internal';
  }

  private isPrivateIp(ip: string): boolean {
    return /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[0-1])\.)/.test(ip) || ip === 'localhost';
  }

  private unique(values: string[]): string[] {
    return Array.from(new Set(values));
  }

  private uniqueNumbers(values: number[]): number[] {
    return Array.from(new Set(values));
  }

  // --- Optimized Force Simulation with Repulsion, Collision & Link Spacing ---

  private startSimulation(): void {
    if (this.simulationFrame !== null) {
      cancelAnimationFrame(this.simulationFrame);
    }
    this.simulationTick = 0;
    const tick = () => {
      this.simulationTick++;
      this.runSimulationTick();
      if (this.simulationTick < 220) {
        this.simulationFrame = requestAnimationFrame(tick);
      } else {
        this.simulationFrame = null;
      }
    };
    this.simulationFrame = requestAnimationFrame(tick);
  }

  private runSimulationTick(): void {
    const active = this.visibleNodes;
    if (!active.length) return;

    const visibleIds = new Set(active.map(node => node.id));
    const links = this.visibleEdges.filter(edge => visibleIds.has(edge.source) && visibleIds.has(edge.target));

    // Dampen velocities
    active.forEach(node => {
      node.vx *= 0.82;
      node.vy *= 0.82;
    });

    // 1. Stronger Repulsion & Collision Detection between nodes
    const len = active.length;
    for (let i = 0; i < len; i++) {
      const a = active[i];
      const rA = this.nodeRadius(a);
      for (let j = i + 1; j < len; j++) {
        const b = active[j];
        const rB = this.nodeRadius(b);
        let dx = a.x - b.x;
        let dy = a.y - b.y;
        let dist = Math.hypot(dx, dy);
        
        if (dist === 0) {
          dx = (Math.random() - 0.5) * 2;
          dy = (Math.random() - 0.5) * 2;
          dist = Math.hypot(dx, dy);
        }

        // Coulomb repulsion
        const repForce = 5200 / (dist * dist);
        let fx = (dx / dist) * repForce;
        let fy = (dy / dist) * repForce;

        // Collision detection force padding
        const minDist = rA + rB + 28;
        if (dist < minDist) {
          const overlap = (minDist - dist) * 0.25;
          fx += (dx / dist) * overlap;
          fy += (dy / dist) * overlap;
        }

        a.vx += fx;
        a.vy += fy;
        b.vx -= fx;
        b.vy -= fy;
      }
    }

    // 2. Link Spring Distance Force
    const targetLinkDistance = Math.min(240, Math.max(140, 6000 / Math.max(10, active.length)));
    links.forEach(link => {
      const source = active.find(n => n.id === link.source);
      const target = active.find(n => n.id === link.target);
      if (!source || !target) return;

      const dx = target.x - source.x;
      const dy = target.y - source.y;
      const dist = Math.max(1, Math.hypot(dx, dy));
      const springForce = (dist - targetLinkDistance) * 0.0035;

      const fx = (dx / dist) * springForce;
      const fy = (dy / dist) * springForce;

      source.vx += fx;
      source.vy += fy;
      target.vx -= fx;
      target.vy -= fy;
    });

    // 3. Gentle Centering Gravity Force & Viewport Bounds
    active.forEach(node => {
      const centerForce = this.simulationTick < 90 ? 0.0015 : 0.004;
      node.vx += (500 - node.x) * centerForce;
      node.vy += (290 - node.y) * centerForce;

      if (this.dragNode?.id !== node.id) {
        node.x = Math.max(45, Math.min(955, node.x + node.vx));
        node.y = Math.max(45, Math.min(535, node.y + node.vy));
      }
    });
  }

  // --- Visual Styling Helpers ---

  nodeRadius(node: GraphNode): number {
    // Degree-proportional sizing (min 8px, max 20px)
    return Math.min(20, Math.max(8, 7 + Math.sqrt(node.degree) * 1.8));
  }

  edgeWidth(edge: GraphEdge): number {
    // Flow count frequency weighting
    if (edge.count <= 1) return 1.2;
    if (edge.count <= 4) return 2.5;
    return Math.min(5.5, 2.5 + Math.sqrt(edge.count) * 0.8);
  }

  edgeOpacity(edge: GraphEdge): number {
    const activeIp = this.hoveredIp || this.selectedIp;
    if (activeIp) {
      const isConnected = edge.source === activeIp || edge.target === activeIp;
      return isConnected ? 0.95 : 0.04; // Focus + Context de-emphasis
    }
    if (edge.suspicious) return 0.55;
    if (edge.count > 3) return 0.35;
    return 0.14; // Subtle normal edge opacity
  }

  edgeStroke(edge: GraphEdge): string {
    const activeIp = this.hoveredIp || this.selectedIp;
    if (activeIp) {
      const isConnected = edge.source === activeIp || edge.target === activeIp;
      if (isConnected) {
        return edge.suspicious ? '#ef4444' : '#60a5fa';
      }
      return '#263852';
    }
    if (edge.suspicious) return '#f05c68';
    if (edge.count > 4) return '#3b82f6';
    return '#3b5278';
  }

  // Generate Curved Path string for bidirectional or offset edges
  edgePath(edge: GraphEdge): string {
    const sourceNode = this.nodes.find(n => n.id === edge.source);
    const targetNode = this.nodes.find(n => n.id === edge.target);
    if (!sourceNode || !targetNode) return '';

    const x1 = sourceNode.x;
    const y1 = sourceNode.y;
    const x2 = targetNode.x;
    const y2 = targetNode.y;

    if (edge.isBiDirectional) {
      // Curved quadratic bezier arc for bidirectional paths
      const mx = (x1 + x2) / 2;
      const my = (y1 + y2) / 2;
      const dx = x2 - x1;
      const dy = y2 - y1;
      const dist = Math.hypot(dx, dy) || 1;
      const curveOffset = Math.min(35, 12 + dist * 0.06);
      const cx = mx - (dy / dist) * curveOffset;
      const cy = my + (dx / dist) * curveOffset;
      return `M ${x1} ${y1} Q ${cx} ${cy} ${x2} ${y2}`;
    }

    return `M ${x1} ${y1} L ${x2} ${y2}`;
  }

  // --- Focus + Context & Neighborhood State ---

  isNodeSelected(target: string | GraphNode): boolean {
    const id = typeof target === 'string' ? target : target.id;
    return this.selectedIp === id;
  }

  isNodeHovered(target: string | GraphNode): boolean {
    const id = typeof target === 'string' ? target : target.id;
    return this.hoveredIp === id;
  }

  isNodeNeighbor(id: string): boolean {
    const activeIp = this.hoveredIp || this.selectedIp;
    if (!activeIp) return false;
    return this.visibleEdges.some(e =>
      (e.source === activeIp && e.target === id) || (e.target === activeIp && e.source === id)
    );
  }

  isNodeDimmed(node: GraphNode): boolean {
    const activeIp = this.hoveredIp || this.selectedIp;
    if (!activeIp) return false;
    if (node.id === activeIp) return false;
    return !this.isNodeNeighbor(node.id);
  }

  shouldShowNodeLabel(node: GraphNode): boolean {
    if (this.zoom > 1.35) return true; // Show all labels when zoomed in
    if (this.selectedIp === node.id || this.hoveredIp === node.id) return true;
    if (this.isNodeNeighbor(node.id)) return true;
    if (node.suspicious && node.degree > 3) return true;
    return false;
  }

  nodeClass(node: GraphNode): string {
    let classes = `node-${node.type.toLowerCase()}`;
    if (this.selectedIp === node.id) classes += ' selected';
    if (this.hoveredIp === node.id) classes += ' hovered';
    return classes;
  }

  // --- Node & Graph Interactions ---

  selectNode(node: GraphNode): void {
    if (this.selectedIp === node.id) {
      this.clearSelection();
    } else {
      this.selectedIp = node.id;
      this.updateDetails();
      this.focusNode(node);
    }
  }

  clearSelection(): void {
    this.selectedIp = null;
    this.selectedNode = null;
    this.selectedPartners = [];
  }

  private updateDetails(): void {
    this.selectedNode = this.nodes.find(node => node.id === this.selectedIp) || null;
    if (!this.selectedNode) {
      this.selectedPartners = [];
      return;
    }

    const partnerMap = new Map<string, { count: number; direction: 'Inbound' | 'Outbound' }>();
    this.edges.forEach(edge => {
      if (edge.source === this.selectedIp) {
        partnerMap.set(edge.target, {
          count: (partnerMap.get(edge.target)?.count || 0) + edge.count,
          direction: 'Outbound'
        });
      }
      if (edge.target === this.selectedIp) {
        partnerMap.set(edge.source, {
          count: (partnerMap.get(edge.source)?.count || 0) + edge.count,
          direction: 'Inbound'
        });
      }
    });

    this.selectedPartners = Array.from(partnerMap.entries())
      .sort((a, b) => b[1].count - a[1].count)
      .map(([ip, data]) => {
        const pNode = this.nodes.find(n => n.id === ip);
        return {
          ip,
          count: data.count,
          direction: data.direction,
          type: pNode ? pNode.type : 'Internal',
          suspicious: pNode ? pNode.suspicious : false
        };
      });
  }

  focusNode(node: GraphNode): void {
    this.zoom = 1.4;
    this.panX = 500 - node.x * this.zoom;
    this.panY = 290 - node.y * this.zoom;
  }

  focusSelectedNode(): void {
    if (this.selectedNode) {
      this.focusNode(this.selectedNode);
    }
  }

  resetView(): void {
    this.zoom = 1;
    this.panX = 0;
    this.panY = 0;
    this.clearSelection();
  }

  fitGraph(): void {
    this.zoom = 1;
    this.panX = 0;
    this.panY = 0;
  }

  zoomIn(): void {
    this.zoom = Math.min(2.8, this.zoom + 0.15);
  }

  zoomOut(): void {
    this.zoom = Math.max(0.5, this.zoom - 0.15);
  }

  onSearch(): void {
    const query = this.searchTerm.trim().toLowerCase();
    if (!query) {
      this.clearSelection();
      return;
    }
    const match = this.visibleNodes.find(node => node.id.toLowerCase().includes(query)) ||
                  this.nodes.find(node => node.id.toLowerCase().includes(query));
    if (match) {
      this.selectedIp = match.id;
      this.updateDetails();
      this.focusNode(match);
    }
  }

  showNodeTooltip(node: GraphNode, event: MouseEvent): void {
    this.hoveredIp = node.id;
    this.tooltipX = event.offsetX + 18;
    this.tooltipY = event.offsetY + 18;
  }

  showEdgeTooltip(edge: GraphEdge, event: MouseEvent): void {
    this.hoveredEdge = edge;
    this.tooltipX = event.offsetX + 18;
    this.tooltipY = event.offsetY + 18;
  }

  hideTooltip(): void {
    this.hoveredIp = null;
    this.hoveredEdge = null;
  }

  get hoveredNode(): GraphNode | null {
    return this.nodes.find(node => node.id === this.hoveredIp) || null;
  }

  // --- Drag & Pan Handlers ---

  startPan(event: MouseEvent): void {
    if ((event.target as Element).tagName.toLowerCase() !== 'svg') return;
    this.isPanning = true;
    this.panStart = { x: event.clientX, y: event.clientY, panX: this.panX, panY: this.panY };
  }

  movePan(event: MouseEvent): void {
    if (this.dragNode) {
      this.dragNode.x = (event.offsetX - this.panX) / this.zoom;
      this.dragNode.y = (event.offsetY - this.panY) / this.zoom;
      return;
    }
    if (!this.isPanning) return;
    this.panX = this.panStart.panX + event.clientX - this.panStart.x;
    this.panY = this.panStart.panY + event.clientY - this.panStart.y;
  }

  endPan(): void {
    this.isPanning = false;
    this.dragNode = null;
  }

  startNodeDrag(node: GraphNode, event: MouseEvent): void {
    event.stopPropagation();
    this.dragNode = node;
    this.selectNode(node);
  }

  onWheel(event: WheelEvent): void {
    event.preventDefault();
    this.zoom = Math.max(0.5, Math.min(2.8, this.zoom + (event.deltaY < 0 ? 0.08 : -0.08)));
  }

  trackNode(_: number, node: GraphNode): string {
    return node.id;
  }

  trackEdge(_: number, edge: GraphEdge): string {
    return edge.id;
  }
}
