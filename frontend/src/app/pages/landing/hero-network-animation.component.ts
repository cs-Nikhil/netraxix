import {
  AfterViewInit,
  ChangeDetectorRef,
  Component,
  ElementRef,
  OnDestroy,
  ViewChild,
} from '@angular/core';
import { CommonModule } from '@angular/common';
import type {
  HeroNetworkSceneHandle,
  HeroPhaseId,
  HeroPhaseState,
} from '../../shared/three/hero-network-scene';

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

const PHASES: ReadonlyArray<{ id: HeroPhaseId; short: string; label: string }> = [
  { id: 'monitoring', short: 'Monitor', label: 'NETWORK MONITORING' },
  { id: 'suspicious', short: 'Activity', label: 'UNUSUAL ACTIVITY DETECTED' },
  { id: 'lateral', short: 'Lateral', label: 'POSSIBLE LATERAL MOVEMENT' },
  { id: 'analysis', short: 'Analyze', label: 'BEHAVIORAL THREAT ANALYSIS' },
  { id: 'alert', short: 'Alert', label: 'SECURITY ALERT GENERATED' },
];

@Component({
  selector: 'app-hero-network-animation',
  standalone: true,
  imports: [CommonModule],
  template: `
    <div class="stage" [class.reduced]="reducedMotion">
      <!-- Subtle ambient glow frame -->
      <div class="stage-bg" aria-hidden="true"></div>
      <div class="stage-grid" aria-hidden="true"></div>

      <!-- Loading state (non-blocking, fades immediately when WebGL mounts) -->
      <div class="stage-loading" *ngIf="loading && !webglFallback" aria-hidden="true">
        <span class="loader-ring"></span>
        <span>Initializing 3D network view</span>
      </div>

      <!-- Three.js WebGL host -->
      <div #canvasHost class="stage-canvas" [class.ready]="!loading && !webglFallback"></div>

      <!-- Static accessible fallback when WebGL is unavailable or context is lost -->
      <div class="stage-fallback" *ngIf="webglFallback" role="img" aria-label="Conceptual enterprise network monitoring diagram">
        <svg viewBox="0 0 420 260" fill="none">
          <circle cx="210" cy="130" r="95" stroke="rgba(56,189,248,0.16)" stroke-dasharray="4 6" />
          <circle cx="210" cy="130" r="52" stroke="rgba(0,229,255,0.28)" />
          <line x1="210" y1="130" x2="120" y2="75" stroke="#38bdf8" stroke-opacity="0.55" />
          <line x1="210" y1="130" x2="305" y2="78" stroke="#38bdf8" stroke-opacity="0.55" />
          <line x1="210" y1="130" x2="315" y2="185" stroke="#38bdf8" stroke-opacity="0.55" />
          <line x1="210" y1="130" x2="115" y2="188" stroke="#38bdf8" stroke-opacity="0.55" />
          <path d="M72 195 Q138 115 210 130 Q255 92 305 78" stroke="#ff5a3c" stroke-width="2" stroke-dasharray="5 4" />
          <circle cx="210" cy="130" r="16" fill="#08203f" stroke="#00e5ff" stroke-width="2" />
          <circle cx="120" cy="75" r="8" fill="#0ea5e9" />
          <circle cx="305" cy="78" r="8" fill="#fb923c" />
          <circle cx="315" cy="185" r="7" fill="#38bdf8" />
          <circle cx="115" cy="188" r="7" fill="#38bdf8" />
          <circle cx="72" cy="195" r="9" fill="#ff3b5c" />
        </svg>
      </div>

      <!-- Minimal top floating phase label -->
      <div class="phase-badge" [ngClass]="phase.id" role="status" aria-live="polite">
        <span class="badge-dot"></span>
        <span>{{ phase.label }}</span>
      </div>

      <!-- Compact Behavioral Analysis indicator (Scene 4) -->
      <div class="analysis-chip" [class.visible]="phase.id === 'analysis'">
        <span class="scan-bars" aria-hidden="true"><i></i><i></i><i></i></span>
        <span>Scoring host deviation &amp; east-west hops</span>
      </div>

      <!-- Compact Security Alert overlay (Scene 5) -->
      <div class="alert-overlay" [class.visible]="phase.id === 'alert'" role="status">
        <div class="alert-head">
          <span class="alert-dot"></span>
          <strong>SECURITY ALERT</strong>
        </div>
        <ul>
          <li>Suspicious device detected</li>
          <li>Possible lateral movement</li>
          <li>Investigation required</li>
        </ul>
      </div>

      <!-- Bottom minimalist timeline bar + conceptual label -->
      <div class="stage-footer">
        <div class="phase-track" aria-hidden="true">
          <div
            class="seg"
            *ngFor="let p of phases; let i = index"
            [class.active]="phase.index === i"
            [class.done]="phase.index > i"
            [ngClass]="p.id"
          ></div>
        </div>
        <div class="footer-meta">
          <span class="phase-step">{{ phases[phase.index].short }} · 0{{ phase.index + 1 }}/05</span>
          <span class="sim-note">Conceptual visualization</span>
        </div>
      </div>
    </div>
  `,
  styles: [`
    :host {
      display: block;
      width: 100%;
    }
    .stage {
      position: relative;
      width: 100%;
      height: clamp(330px, 42vw, 490px);
      border-radius: 22px;
      overflow: hidden;
      background: radial-gradient(circle at 52% 48%, rgba(12, 42, 84, 0.55) 0%, rgba(4, 12, 28, 0.92) 66%, rgba(2, 6, 17, 0.96) 100%);
      border: 1px solid rgba(56, 189, 248, 0.24);
      box-shadow: 0 26px 70px rgba(0, 0, 0, 0.5), inset 0 1px 0 rgba(125, 211, 252, 0.14);
    }
    .stage-bg {
      position: absolute;
      inset: 0;
      pointer-events: none;
      background:
        radial-gradient(circle at 22% 76%, rgba(255, 59, 92, 0.12), transparent 36%),
        radial-gradient(circle at 76% 24%, rgba(0, 229, 255, 0.14), transparent 38%);
    }
    .stage-grid {
      position: absolute;
      inset: 0;
      pointer-events: none;
      background-image:
        linear-gradient(rgba(56, 189, 248, 0.05) 1px, transparent 1px),
        linear-gradient(90deg, rgba(56, 189, 248, 0.05) 1px, transparent 1px);
      background-size: 44px 44px;
      mask-image: radial-gradient(circle at 50% 50%, black 42%, transparent 92%);
    }
    .stage-canvas {
      position: absolute;
      inset: 0;
      opacity: 0;
      transition: opacity 0.45s ease;
    }
    .stage-canvas.ready { opacity: 1; }
    .stage-loading {
      position: absolute;
      inset: 0;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      gap: 0.7rem;
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.72rem;
      color: #7dd3fc;
    }
    .loader-ring {
      width: 28px;
      height: 28px;
      border-radius: 50%;
      border: 2px solid rgba(56, 189, 248, 0.2);
      border-top-color: #00e5ff;
      animation: spin 0.9s linear infinite;
    }
    @keyframes spin { to { transform: rotate(360deg); } }
    .stage-fallback {
      position: absolute;
      inset: 0;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 1.5rem;
    }
    .stage-fallback svg { width: 100%; max-width: 420px; height: auto; }

    .phase-badge {
      position: absolute;
      top: 1rem;
      left: 1rem;
      z-index: 4;
      display: inline-flex;
      align-items: center;
      gap: 0.48rem;
      padding: 0.36rem 0.76rem;
      border-radius: 999px;
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.66rem;
      font-weight: 700;
      letter-spacing: 0.09em;
      color: #a5f3fc;
      background: rgba(3, 12, 28, 0.8);
      border: 1px solid rgba(0, 229, 255, 0.34);
      backdrop-filter: blur(10px);
      transition: border-color 0.35s ease, color 0.35s ease;
    }
    .badge-dot {
      width: 7px;
      height: 7px;
      border-radius: 50%;
      background: #00e5ff;
      box-shadow: 0 0 8px #00e5ff;
      transition: background 0.35s ease, box-shadow 0.35s ease;
    }
    .phase-badge.suspicious { border-color: rgba(251, 146, 60, 0.55); color: #fed7aa; }
    .phase-badge.suspicious .badge-dot { background: #fb923c; box-shadow: 0 0 10px #fb923c; }
    .phase-badge.lateral, .phase-badge.alert { border-color: rgba(255, 59, 92, 0.58); color: #fecdd3; }
    .phase-badge.lateral .badge-dot, .phase-badge.alert .badge-dot { background: #ff3b5c; box-shadow: 0 0 10px #ff3b5c; }
    .phase-badge.analysis { border-color: rgba(56, 189, 248, 0.6); color: #bae6fd; }
    .phase-badge.analysis .badge-dot { background: #38bdf8; box-shadow: 0 0 10px #38bdf8; }

    .analysis-chip {
      position: absolute;
      top: 1rem;
      right: 1rem;
      z-index: 4;
      display: inline-flex;
      align-items: center;
      gap: 0.45rem;
      padding: 0.34rem 0.68rem;
      border-radius: 8px;
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.62rem;
      color: #bae6fd;
      background: rgba(4, 15, 34, 0.82);
      border: 1px solid rgba(56, 189, 248, 0.38);
      opacity: 0;
      transform: translateY(-6px);
      pointer-events: none;
      transition: opacity 0.35s ease, transform 0.35s ease;
    }
    .analysis-chip.visible { opacity: 1; transform: translateY(0); }
    .scan-bars { display: inline-flex; align-items: flex-end; gap: 2px; height: 10px; }
    .scan-bars i { display: block; width: 2px; height: 10px; background: #00e5ff; animation: barPulse 0.85s ease-in-out infinite; }
    .scan-bars i:nth-child(2) { animation-delay: 0.18s; }
    .scan-bars i:nth-child(3) { animation-delay: 0.36s; }
    @keyframes barPulse { 0%, 100% { transform: scaleY(0.35); } 50% { transform: scaleY(1); } }

    .alert-overlay {
      position: absolute;
      top: 1rem;
      right: 1rem;
      z-index: 5;
      width: min(232px, calc(100% - 2rem));
      padding: 0.72rem 0.86rem;
      border-radius: 11px;
      background: rgba(14, 10, 22, 0.9);
      border: 1px solid rgba(255, 59, 92, 0.56);
      border-left: 3px solid #ff3b5c;
      box-shadow: 0 12px 32px rgba(0, 0, 0, 0.48);
      backdrop-filter: blur(10px);
      opacity: 0;
      transform: translateY(-8px) scale(0.97);
      pointer-events: none;
      transition: opacity 0.4s ease, transform 0.4s cubic-bezier(0.22, 1, 0.36, 1);
    }
    .alert-overlay.visible { opacity: 1; transform: translateY(0) scale(1); }
    .alert-head {
      display: flex;
      align-items: center;
      gap: 0.4rem;
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.64rem;
      letter-spacing: 0.1em;
      color: #fda4af;
      margin-bottom: 0.38rem;
    }
    .alert-dot { width: 6px; height: 6px; border-radius: 50%; background: #ff3b5c; box-shadow: 0 0 8px #ff3b5c; }
    .alert-overlay ul {
      margin: 0;
      padding: 0;
      list-style: none;
      display: grid;
      gap: 0.22rem;
      font-size: 0.72rem;
      color: #f1f5f9;
      line-height: 1.35;
    }
    .alert-overlay li::before { content: '› '; color: #fb7185; font-weight: 700; }

    .stage-footer {
      position: absolute;
      left: 1rem;
      right: 1rem;
      bottom: 0.85rem;
      z-index: 4;
      display: flex;
      flex-direction: column;
      gap: 0.35rem;
      pointer-events: none;
    }
    .phase-track {
      display: grid;
      grid-template-columns: repeat(5, 1fr);
      gap: 5px;
    }
    .seg {
      height: 3px;
      border-radius: 999px;
      background: rgba(148, 163, 184, 0.22);
      transition: background 0.35s ease;
    }
    .seg.done { background: rgba(56, 189, 248, 0.55); }
    .seg.active.monitoring { background: #00e5ff; }
    .seg.active.suspicious { background: #fb923c; }
    .seg.active.lateral, .seg.active.alert { background: #ff3b5c; }
    .seg.active.analysis { background: #38bdf8; }
    .footer-meta {
      display: flex;
      justify-content: space-between;
      align-items: center;
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.6rem;
      color: #64748b;
    }
    .phase-step { color: #94a3b8; }

    @media (max-width: 1024px) {
      .stage { height: 360px; max-width: 680px; margin: 0 auto; }
    }
    @media (max-width: 640px) {
      .stage { height: 290px; border-radius: 16px; }
      .analysis-chip { display: none; }
      .alert-overlay { top: 2.75rem; right: 0.75rem; width: min(200px, calc(100% - 1.5rem)); padding: 0.55rem 0.68rem; }
      .phase-badge { top: 0.75rem; left: 0.75rem; font-size: 0.6rem; padding: 0.3rem 0.62rem; }
    }
    @media (prefers-reduced-motion: reduce) {
      .loader-ring, .scan-bars i { animation: none; }
      .stage-canvas, .phase-badge, .analysis-chip, .alert-overlay { transition: none; }
    }
  `],
})
export class HeroNetworkAnimationComponent implements AfterViewInit, OnDestroy {
  @ViewChild('canvasHost') canvasHost?: ElementRef<HTMLElement>;

  readonly phases = PHASES;
  readonly reducedMotion = checkReducedMotion();

  loading = true;
  webglFallback = false;
  phase: HeroPhaseState = {
    id: 'monitoring',
    index: 0,
    label: 'NETWORK MONITORING',
    progress: 0,
  };

  private sceneHandle: HeroNetworkSceneHandle | null = null;
  private destroyed = false;

  constructor(private cdr: ChangeDetectorRef) {}

  ngAfterViewInit(): void {
    void this.initScene();
  }

  ngOnDestroy(): void {
    this.destroyed = true;
    this.sceneHandle?.dispose();
    this.sceneHandle = null;
  }

  private async initScene(): Promise<void> {
    const host = this.canvasHost?.nativeElement;
    if (!host) return;
    if (!checkWebGL()) {
      this.webglFallback = true;
      this.loading = false;
      this.phase = { id: 'lateral', index: 2, label: 'POSSIBLE LATERAL MOVEMENT', progress: 0.55 };
      this.cdr.detectChanges();
      return;
    }

    try {
      const mod = await import('../../shared/three/hero-network-scene');
      if (this.destroyed || !this.canvasHost?.nativeElement) return;
      this.sceneHandle = mod.mountHeroNetworkScene(this.canvasHost.nativeElement, {
        reducedMotion: this.reducedMotion,
        mobile: typeof window !== 'undefined' && window.innerWidth < 640,
        onPhaseChange: (next) => {
          if (this.destroyed) return;
          const labelChanged = next.index !== this.phase.index;
          this.phase = next;
          if (labelChanged) {
            this.cdr.detectChanges();
          }
        },
        onContextLost: () => {
          if (this.destroyed) return;
          this.webglFallback = true;
          this.loading = false;
          this.cdr.detectChanges();
        },
      });
      this.loading = false;
      this.cdr.detectChanges();
    } catch {
      if (this.destroyed) return;
      this.webglFallback = true;
      this.loading = false;
      this.cdr.detectChanges();
    }
  }
}
