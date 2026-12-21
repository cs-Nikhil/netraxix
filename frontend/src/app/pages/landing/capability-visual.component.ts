import { Component, Input } from '@angular/core';
import { CommonModule } from '@angular/common';

export type CapabilityKind = 'analytics' | 'alerts' | 'topology' | 'csv';

@Component({
  selector: 'app-capability-visual',
  standalone: true,
  imports: [CommonModule],
  template: `
    <div class="viz-stage" [ngClass]="'viz-' + kind" aria-hidden="true">
      <div class="viz-grid"></div>

      <ng-container [ngSwitch]="kind">
        <!-- 3D layered analytics timeline & risk rings -->
        <div *ngSwitchCase="'analytics'" class="scene-analytics">
          <div class="plane plane-back">
            <svg viewBox="0 0 220 96" class="wave-svg">
              <path class="wave-blue" d="M0,74 C28,72 42,50 68,52 C92,54 104,26 130,30 C156,34 176,18 220,24" />
              <path class="wave-red" d="M0,84 C40,83 80,82 118,80 C138,79 148,58 166,64 C184,70 198,66 220,72" />
            </svg>
          </div>
          <div class="plane plane-mid bars">
            <span class="bar b1"></span><span class="bar b2"></span><span class="bar b3"></span>
            <span class="bar b4"></span><span class="bar b5"></span><span class="bar b6"></span>
          </div>
          <div class="orb-ring"></div>
        </div>

        <!-- 3D radar scanner & stacked live alert cards -->
        <div *ngSwitchCase="'alerts'" class="scene-alerts">
          <div class="radar-disk">
            <div class="radar-sweep"></div>
            <span class="blip blip-1"></span>
            <span class="blip blip-2"></span>
            <span class="blip blip-3"></span>
          </div>
          <div class="alert-chip chip-1"><i></i><b>CRITICAL · 87</b></div>
          <div class="alert-chip chip-2"><i></i><b>HIGH · 62</b></div>
        </div>

        <!-- 3D orbiting directed host topology -->
        <div *ngSwitchCase="'topology'" class="scene-topology">
          <svg viewBox="0 0 220 112" class="topo-svg">
            <line x1="48" y1="74" x2="110" y2="54" class="link-normal" />
            <line x1="110" y1="54" x2="174" y2="34" class="link-normal" />
            <line x1="110" y1="54" x2="172" y2="82" class="link-normal" />
            <line x1="56" y1="30" x2="110" y2="54" class="link-normal" />
            <path d="M48,74 Q108,16 174,34" class="link-threat" />
            <circle cx="48" cy="74" r="6" class="node-threat" />
            <circle cx="56" cy="30" r="5" class="node-blue" />
            <circle cx="110" cy="54" r="8" class="node-cyan" />
            <circle cx="174" cy="34" r="6" class="node-threat-soft" />
            <circle cx="172" cy="82" r="5" class="node-blue" />
            <circle r="3" class="packet-red">
              <animateMotion dur="2.6s" repeatCount="indefinite" path="M48,74 Q108,16 174,34" />
            </circle>
            <circle r="2.5" class="packet-cyan">
              <animateMotion dur="3.1s" repeatCount="indefinite" path="M56,30 L110,54 L172,82" />
            </circle>
          </svg>
        </div>

        <!-- 3D multi-plane CSV ingestion & scoring stack -->
        <div *ngSwitchCase="'csv'" class="scene-csv">
          <div class="sheet sheet-1"><span></span><span></span><span></span></div>
          <div class="sheet sheet-2"><span></span><span></span><span></span></div>
          <div class="sheet sheet-3">
            <span class="row-ok"></span>
            <span class="row-warn"></span>
            <span class="row-crit"></span>
          </div>
          <div class="scan-beam"></div>
        </div>
      </ng-container>
    </div>
  `,
  styles: [`
    :host { display: block; }
    .viz-stage {
      position: relative;
      height: 118px;
      border-radius: 14px;
      overflow: hidden;
      background: radial-gradient(circle at 50% 0%, rgba(14, 165, 233, 0.16), rgba(3, 8, 22, 0.92));
      border: 1px solid rgba(56, 189, 248, 0.16);
      perspective: 720px;
      margin-bottom: 1.25rem;
    }
    .viz-grid {
      position: absolute;
      inset: 0;
      background-image:
        linear-gradient(rgba(56, 189, 248, 0.08) 1px, transparent 1px),
        linear-gradient(90deg, rgba(56, 189, 248, 0.08) 1px, transparent 1px);
      background-size: 22px 22px;
      transform: perspective(360px) rotateX(48deg) translateY(18px);
      opacity: 0.6;
    }
    /* Analytics */
    .scene-analytics { position: relative; width: 100%; height: 100%; transform-style: preserve-3d; }
    .plane-back { position: absolute; inset: 10px 14px 12px; transform: translateZ(-8px) rotateX(12deg); }
    .wave-svg { width: 100%; height: 100%; overflow: visible; }
    .wave-blue { fill: none; stroke: #00e5ff; stroke-width: 2.2; stroke-dasharray: 280; animation: drawLine 3.6s ease-in-out infinite alternate; filter: drop-shadow(0 0 6px rgba(0,229,255,0.65)); }
    .wave-red { fill: none; stroke: #ff3b5c; stroke-width: 2; stroke-dasharray: 260; animation: drawLine 4.2s ease-in-out infinite alternate-reverse; filter: drop-shadow(0 0 6px rgba(255,59,92,0.7)); }
    .bars { position: absolute; left: 18px; bottom: 14px; display: flex; align-items: flex-end; gap: 7px; height: 42px; transform: translateZ(18px) rotateY(-8deg); }
    .bar { width: 7px; border-radius: 3px 3px 0 0; background: linear-gradient(180deg, #00e5ff, #1d4ed8); animation: barPulse 2.4s ease-in-out infinite; }
    .b1 { height: 45%; } .b2 { height: 78%; animation-delay: .2s; } .b3 { height: 60%; animation-delay: .4s; }
    .b4 { height: 95%; background: linear-gradient(180deg, #ff7a29, #ff3b5c); animation-delay: .6s; }
    .b5 { height: 70%; animation-delay: .8s; } .b6 { height: 52%; animation-delay: 1s; }
    .orb-ring {
      position: absolute; right: 20px; top: 20px; width: 46px; height: 46px; border-radius: 50%;
      border: 4px solid rgba(56, 189, 248, 0.25);
      border-top-color: #00e5ff; border-right-color: #ff3b5c;
      transform: translateZ(22px) rotateX(24deg);
      animation: spinSlow 6s linear infinite;
    }
    /* Alerts */
    .scene-alerts { position: relative; width: 100%; height: 100%; display: flex; align-items: center; justify-content: flex-start; padding-left: 22px; }
    .radar-disk {
      position: relative; width: 82px; height: 82px; border-radius: 50%;
      border: 1px solid rgba(0, 229, 255, 0.45);
      background: radial-gradient(circle, rgba(0,229,255,0.12) 0%, transparent 70%);
      box-shadow: inset 0 0 18px rgba(0, 229, 255, 0.2);
      transform: rotateX(22deg) rotateY(10deg);
    }
    .radar-sweep {
      position: absolute; inset: 0; border-radius: 50%;
      background: conic-gradient(from 0deg, rgba(0,229,255,0.45), transparent 68deg);
      animation: spinSlow 3.4s linear infinite;
    }
    .blip { position: absolute; width: 7px; height: 7px; border-radius: 50%; background: #ff3b5c; box-shadow: 0 0 10px #ff3b5c; animation: blink 1.8s ease-in-out infinite; }
    .blip-1 { top: 22%; left: 62%; } .blip-2 { top: 58%; left: 32%; animation-delay: .5s; background: #ff7a29; } .blip-3 { top: 68%; left: 68%; animation-delay: 1s; }
    .alert-chip {
      position: absolute; right: 16px; display: flex; align-items: center; gap: 7px;
      padding: 6px 10px; border-radius: 8px; font-family: 'JetBrains Mono', monospace; font-size: 10px; letter-spacing: 0.04em;
      background: rgba(8, 17, 36, 0.88); border: 1px solid rgba(255, 59, 92, 0.42); color: #fecdd3;
      box-shadow: 0 8px 24px rgba(0,0,0,0.45);
      animation: floatY 3.2s ease-in-out infinite;
    }
    .alert-chip i { width: 6px; height: 6px; border-radius: 50%; background: #ff3b5c; box-shadow: 0 0 8px #ff3b5c; }
    .chip-1 { top: 24px; }
    .chip-2 { top: 62px; right: 28px; border-color: rgba(255, 122, 41, 0.45); color: #fed7aa; animation-delay: .8s; }
    .chip-2 i { background: #ff7a29; box-shadow: 0 0 8px #ff7a29; }
    /* Topology */
    .scene-topology { width: 100%; height: 100%; display: flex; align-items: center; justify-content: center; }
    .topo-svg { width: 100%; height: 100%; transform: rotateX(12deg); }
    .link-normal { stroke: rgba(56, 189, 248, 0.55); stroke-width: 1.6; }
    .link-threat { fill: none; stroke: #ff3b5c; stroke-width: 2; stroke-dasharray: 5 4; animation: dashMove 1.4s linear infinite; filter: drop-shadow(0 0 6px rgba(255,59,92,0.85)); }
    .node-blue { fill: #2563eb; stroke: #93c5fd; stroke-width: 1.2; }
    .node-cyan { fill: #00e5ff; stroke: #cffafe; stroke-width: 1.4; filter: drop-shadow(0 0 8px rgba(0,229,255,0.85)); }
    .node-threat { fill: #ff3b5c; stroke: #ffe4e6; stroke-width: 1.4; filter: drop-shadow(0 0 9px rgba(255,59,92,0.9)); }
    .node-threat-soft { fill: #ff7a29; stroke: #ffedd5; stroke-width: 1.2; }
    .packet-red { fill: #fda4af; filter: drop-shadow(0 0 6px #ff3b5c); }
    .packet-cyan { fill: #a5f3fc; filter: drop-shadow(0 0 6px #00e5ff); }
    /* CSV */
    .scene-csv { position: relative; width: 100%; height: 100%; display: flex; align-items: center; justify-content: center; transform-style: preserve-3d; }
    .sheet {
      position: absolute; width: 118px; height: 68px; border-radius: 10px;
      padding: 10px; box-sizing: border-box;
      display: flex; flex-direction: column; justify-content: space-between;
      background: rgba(10, 22, 46, 0.88);
      border: 1px solid rgba(56, 189, 248, 0.36);
      transform: rotateX(46deg) rotateZ(-22deg);
      transition: transform 0.4s ease;
    }
    .sheet span { display: block; height: 6px; border-radius: 3px; background: rgba(56, 189, 248, 0.25); }
    .sheet-1 { transform: translate(-22px, 14px) rotateX(46deg) rotateZ(-22deg); opacity: 0.45; }
    .sheet-2 { transform: translate(0px, 0px) rotateX(46deg) rotateZ(-22deg); opacity: 0.72; }
    .sheet-3 { transform: translate(22px, -14px) rotateX(46deg) rotateZ(-22deg); border-color: rgba(0, 229, 255, 0.6); box-shadow: 0 12px 26px rgba(0,0,0,0.45); }
    .sheet-3 .row-ok { background: linear-gradient(90deg, #10b981, rgba(16,185,129,0.25)); }
    .sheet-3 .row-warn { background: linear-gradient(90deg, #f59e0b, rgba(245,158,11,0.25)); width: 82%; }
    .sheet-3 .row-crit { background: linear-gradient(90deg, #ff3b5c, rgba(255,59,92,0.25)); width: 65%; }
    .scan-beam {
      position: absolute; width: 150px; height: 2px;
      background: linear-gradient(90deg, transparent, #00e5ff, transparent);
      box-shadow: 0 0 14px #00e5ff;
      animation: beamScan 2.8s ease-in-out infinite;
    }
    @keyframes spinSlow { to { transform: rotate(360deg); } }
    @keyframes drawLine { from { stroke-dashoffset: 60; } to { stroke-dashoffset: 0; } }
    @keyframes barPulse { 0%, 100% { transform: scaleY(0.88); } 50% { transform: scaleY(1.08); } }
    @keyframes blink { 0%, 100% { opacity: 0.45; transform: scale(0.9); } 50% { opacity: 1; transform: scale(1.25); } }
    @keyframes floatY { 0%, 100% { transform: translateY(0); } 50% { transform: translateY(-4px); } }
    @keyframes dashMove { to { stroke-dashoffset: -18; } }
    @keyframes beamScan { 0%, 100% { transform: translateY(-30px) rotate(-18deg); opacity: 0.2; } 50% { transform: translateY(30px) rotate(-18deg); opacity: 0.95; } }
    @media (prefers-reduced-motion: reduce) {
      .wave-blue, .wave-red, .bar, .orb-ring, .radar-sweep, .blip, .alert-chip, .link-threat, .scan-beam {
        animation: none !important;
      }
    }
  `]
})
export class CapabilityVisualComponent {
  @Input({ required: true }) kind: CapabilityKind = 'analytics';
}
