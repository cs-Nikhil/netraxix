import {
  AfterViewInit,
  Component,
  ElementRef,
  HostListener,
  OnDestroy,
  ViewChild,
  signal,
} from '@angular/core';
import { CommonModule } from '@angular/common';
import { RouterLink } from '@angular/router';
import { gsap } from 'gsap';
import { ScrollTrigger } from 'gsap/ScrollTrigger';
import {
  CapabilityKind,
  CapabilityVisualComponent,
} from './capability-visual.component';
import {
  ProductPreviewComponent,
  ProductPreviewItem,
} from './product-preview.component';
import { mountCyberCityScene } from '../../shared/three/cyber-city-scene';
import {
  ChallengeViewMode,
  mountLateralMovementScene,
} from '../../shared/three/lateral-movement-scene';
import {
  DisposableScene,
  isWebGLAvailable,
  prefersReducedMotion,
} from '../../shared/three/webgl-utils';

interface CapabilityCard {
  id: CapabilityKind;
  kicker: string;
  title: string;
  description: string;
  points: string[];
  accent: 'cyan' | 'red' | 'blue' | 'emerald';
}

interface PipelineStage {
  step: string;
  title: string;
  summary: string;
  module: string;
  details: string;
}

gsap.registerPlugin(ScrollTrigger);

@Component({
  selector: 'app-landing',
  standalone: true,
  imports: [CommonModule, RouterLink, CapabilityVisualComponent, ProductPreviewComponent],
  templateUrl: './landing.component.html',
  styleUrl: './landing.component.css',
})
export class LandingComponent implements AfterViewInit, OnDestroy {
  @ViewChild('landingRoot') landingRoot?: ElementRef<HTMLElement>;
  @ViewChild('heroCanvasHost') heroCanvasHost?: ElementRef<HTMLElement>;
  @ViewChild('challengeCanvasHost') challengeCanvasHost?: ElementRef<HTMLElement>;

  readonly navScrolled = signal(false);
  readonly mobileMenuOpen = signal(false);
  readonly webglFallback = signal(false);
  readonly challengeMode = signal<ChallengeViewMode>('both');
  readonly activeStageIndex = signal(0);
  readonly zoomedPreview = signal<ProductPreviewItem | null>(null);

  readonly heroStats = [
    { value: '100K+', label: 'Indexed Flow Records' },
    { value: '15 min', label: 'Rolling Feature Window' },
    { value: '3 Engines', label: 'ML · Baseline · Lateral' },
    { value: '0–100', label: 'Explainable Risk Score' },
  ];

  readonly capabilities: CapabilityCard[] = [
    {
      id: 'analytics',
      kicker: 'MODULE 01',
      title: 'Security Analytics Overview',
      description:
        'Executive and analyst visibility over network health, temporal event spikes, and risk distribution in one unified console.',
      accent: 'cyan',
      points: [
        'Total network events',
        'Normal events',
        'Detected anomalies',
        'Potential lateral movement alerts',
        'High and critical alerts',
        'Suspicious host statistics',
        'Event and alert timelines',
        'Risk-level distribution',
      ],
    },
    {
      id: 'alerts',
      kicker: 'MODULE 02',
      title: 'Live Security Alert Feed',
      description:
        'Paginated threat triage workspace built for fast filtering and forensic explanation of every flagged flow.',
      accent: 'red',
      points: [
        'Suspicious activity monitoring',
        'Risk scores and risk levels',
        'Alert types',
        'Source and destination IP addresses',
        'Date/time filtering',
        'Security alert investigation',
      ],
    },
    {
      id: 'topology',
      kicker: 'MODULE 03',
      title: 'Network Topology',
      description:
        'Force-directed host communication graph with focus + context highlighting designed to keep dense networks readable.',
      accent: 'blue',
      points: [
        'Directed east-west communication visualization',
        'Host-to-host connections',
        'Suspicious host identification',
        'Interactive host selection',
        'Communication neighborhood investigation',
        'Top connection analysis',
      ],
    },
    {
      id: 'csv',
      kicker: 'MODULE 04',
      title: 'CSV Network Traffic Analysis',
      description:
        'Isolated offline analysis workbench that scores uploaded traffic captures through the exact existing detection stack.',
      accent: 'emerald',
      points: [
        'Network-flow CSV uploads',
        'Historical baseline analysis',
        'Behavioral anomaly detection',
        'Analysis through existing detection engines',
        'Security analysis without modifying production collections',
      ],
    },
  ];

  readonly pipelineStages: PipelineStage[] = [
    {
      step: '01',
      title: 'Network Flow Data',
      summary: 'Receive network-flow records.',
      module: 'preprocessing.py',
      details:
        'Validates IP addresses, ports, protocols, timestamps, and numeric fields while removing malformed or duplicate flows.',
    },
    {
      step: '02',
      title: 'Behavioral Analysis',
      summary: 'Analyze communication patterns and traffic characteristics.',
      module: 'src/feature_engineering.py · src/baseline.py',
      details:
        'Computes 15-minute rolling behavioral windows and per-host Median/MAD baselines covering destinations, ports, bytes, and frequency.',
    },
    {
      step: '03',
      title: 'Anomaly Detection',
      summary: 'Identify unusual network behavior using the existing ML detection engine.',
      module: 'src/anomaly_detector.py',
      details:
        'Applies the trained Isolation Forest model across 10 engineered behavioral features to flag structural traffic outliers.',
    },
    {
      step: '04',
      title: 'Lateral Movement Scoring',
      summary: 'Analyze suspicious internal communication patterns.',
      module: 'src/lateral_movement.py',
      details:
        'Evaluates East-West pivots, new internal destinations, administrative ports, destination diversity, and connection bursts.',
    },
    {
      step: '05',
      title: 'Security Alerts',
      summary: 'Generate risk-based alerts for investigation.',
      module: 'src/risk_scoring.py · src/alert_manager.py',
      details:
        'Combines ML, baseline deviation, and lateral movement signals into a 0–100 risk score with LOW–CRITICAL triage levels and reasons.',
    },
  ];

  readonly previews: ProductPreviewItem[] = [
    {
      id: 'dashboard',
      tabLabel: 'Analytics Dashboard',
      title: 'Security Analytics & System Overview',
      route: '/dashboard',
      image: '/previews/dashboard.png',
      caption:
        'Live KPI counters, synchronized hourly/daily Event & Alert Timelines, risk-level distribution, and top suspicious hosts.',
      highlights: ['100,000 events indexed', 'Synchronized alert timeline', 'Risk-level breakdown'],
    },
    {
      id: 'alerts',
      tabLabel: 'Live Alert Feed',
      title: 'Live Security Alert Feed',
      route: '/alerts',
      image: '/previews/alerts.png',
      caption:
        'Filterable alert triage table backed by MongoDB with source IP, risk level, alert type, date range filters, and inspection modals.',
      highlights: ['1,294 persisted alerts', 'Multi-criteria filtering', 'Forensic alert modal'],
    },
    {
      id: 'network',
      tabLabel: 'Network Topology',
      title: 'Host Communication Graph',
      route: '/network',
      image: '/previews/network.png',
      caption:
        'Force-directed East-West topology showing suspicious hosts, curved directed edges, zoom-dependent detail, and neighborhood focus.',
      highlights: ['50 hosts · 158 flows sample', 'Focus + context selection', 'Top connections mode'],
    },
    {
      id: 'csv',
      tabLabel: 'CSV Analysis',
      title: 'Isolated CSV Traffic Workbench',
      route: '/csv-analysis',
      image: '/previews/csv-analysis.png',
      caption:
        'Upload new network-flow CSVs and run them through the existing ML, baseline, and lateral movement engines without modifying MongoDB.',
      highlights: ['Historical or file-only baselines', 'Up to 100 MB / 500k rows', 'Zero production mutation'],
    },
  ];

  private heroScene: DisposableScene | null = null;
  private challengeScene: DisposableScene | null = null;
  private gsapCtx: gsap.Context | null = null;
  private previewTimer: number | null = null;

  get activeStage(): PipelineStage {
    return this.pipelineStages[this.activeStageIndex()];
  }

  @HostListener('window:scroll')
  onWindowScroll(): void {
    this.navScrolled.set(window.scrollY > 36);
  }

  @HostListener('document:keydown.escape')
  onEscape(): void {
    if (this.zoomedPreview()) {
      this.zoomedPreview.set(null);
    }
    if (this.mobileMenuOpen()) {
      this.mobileMenuOpen.set(false);
    }
  }

  ngAfterViewInit(): void {
    const reduced = prefersReducedMotion();
    const webgl = isWebGLAvailable();

    if (!webgl) {
      this.webglFallback.set(true);
    } else {
      if (this.heroCanvasHost?.nativeElement) {
        try {
          this.heroScene = mountCyberCityScene(this.heroCanvasHost.nativeElement, {
            reducedMotion: reduced,
          });
        } catch {
          this.webglFallback.set(true);
        }
      }
      if (this.challengeCanvasHost?.nativeElement) {
        try {
          this.challengeScene = mountLateralMovementScene(this.challengeCanvasHost.nativeElement, {
            reducedMotion: reduced,
          });
        } catch {
          // Leave challenge fallback gradient visible
        }
      }
    }

    if (!reduced && this.landingRoot?.nativeElement) {
      this.gsapCtx = gsap.context(() => {
        // Hero entrance choreography
        gsap.from('.hero-reveal', {
          y: 28,
          opacity: 0,
          duration: 0.85,
          stagger: 0.1,
          ease: 'power3.out',
          clearProps: 'transform,opacity',
        });

        // Scroll-coupled camera dolly into the 3D digital city
        ScrollTrigger.create({
          trigger: '#hero',
          start: 'top top',
          end: 'bottom top',
          scrub: 0.6,
          onUpdate: self => {
            this.heroScene?.setScrollProgress?.(self.progress);
          },
        });

        // Reveal sections & staggered cards
        gsap.utils.toArray<HTMLElement>('.scroll-reveal').forEach(section => {
          gsap.from(section, {
            y: 36,
            opacity: 0,
            duration: 0.8,
            ease: 'power2.out',
            clearProps: 'transform,opacity',
            scrollTrigger: {
              trigger: section,
              start: 'top 84%',
              once: true,
            },
          });
        });

        gsap.from('.cap-card', {
          y: 38,
          opacity: 0,
          duration: 0.7,
          stagger: 0.1,
          ease: 'power2.out',
          clearProps: 'transform,opacity',
          scrollTrigger: {
            trigger: '.cap-grid',
            start: 'top 82%',
            once: true,
          },
        });

        gsap.from('.pipe-node', {
          y: 26,
          opacity: 0,
          duration: 0.6,
          stagger: 0.09,
          ease: 'power2.out',
          clearProps: 'transform,opacity',
          scrollTrigger: {
            trigger: '.pipeline-track',
            start: 'top 84%',
            once: true,
          },
        });
      }, this.landingRoot.nativeElement);
    }

    // Gentle auto-advance highlight on pipeline stages when reduced motion is off
    if (!reduced) {
      this.previewTimer = window.setInterval(() => {
        if (!document.hidden) {
          this.activeStageIndex.update(i => (i + 1) % this.pipelineStages.length);
        }
      }, 4200);
    }
  }

  ngOnDestroy(): void {
    if (this.previewTimer !== null) {
      window.clearInterval(this.previewTimer);
      this.previewTimer = null;
    }
    this.gsapCtx?.revert();
    this.gsapCtx = null;
    this.heroScene?.dispose();
    this.heroScene = null;
    this.challengeScene?.dispose();
    this.challengeScene = null;
  }

  scrollToSection(sectionId: string): void {
    this.mobileMenuOpen.set(false);
    const el = document.getElementById(sectionId);
    el?.scrollIntoView({ behavior: prefersReducedMotion() ? 'auto' : 'smooth', block: 'start' });
  }

  setChallengeMode(mode: ChallengeViewMode): void {
    this.challengeMode.set(mode);
    this.challengeScene?.setMode?.(mode);
  }

  selectPipelineStage(index: number): void {
    this.activeStageIndex.set(index);
    if (this.previewTimer !== null) {
      window.clearInterval(this.previewTimer);
      this.previewTimer = null;
    }
  }

  openPreviewZoom(preview: ProductPreviewItem): void {
    this.zoomedPreview.set(preview);
  }

  closePreviewZoom(): void {
    this.zoomedPreview.set(null);
  }

  onCardTilt(event: PointerEvent): void {
    if (prefersReducedMotion()) return;
    const card = event.currentTarget as HTMLElement | null;
    if (!card) return;
    const rect = card.getBoundingClientRect();
    const px = (event.clientX - rect.left) / rect.width;
    const py = (event.clientY - rect.top) / rect.height;
    const rotY = (px - 0.5) * 10;
    const rotX = (0.5 - py) * 9;
    card.style.setProperty('--rx', `${rotX.toFixed(2)}deg`);
    card.style.setProperty('--ry', `${rotY.toFixed(2)}deg`);
    card.style.setProperty('--mx', `${(px * 100).toFixed(1)}%`);
    card.style.setProperty('--my', `${(py * 100).toFixed(1)}%`);
  }

  resetCardTilt(event: PointerEvent): void {
    const card = event.currentTarget as HTMLElement | null;
    if (!card) return;
    card.style.setProperty('--rx', '0deg');
    card.style.setProperty('--ry', '0deg');
  }
}
