import { Component, EventEmitter, HostListener, Input, Output, signal } from '@angular/core';
import { CommonModule } from '@angular/common';
import { prefersReducedMotion } from '../../shared/three/webgl-utils';

export interface ProductPreviewItem {
  id: string;
  tabLabel: string;
  title: string;
  route: string;
  image: string;
  caption: string;
  highlights: string[];
}

@Component({
  selector: 'app-product-preview',
  standalone: true,
  imports: [CommonModule],
  template: `
    <div class="preview-tabs scroll-reveal" role="tablist" aria-label="Product preview views">
      <button
        *ngFor="let item of previews"
        type="button"
        [class.active]="activePreviewId() === item.id"
        (click)="activePreviewId.set(item.id)"
        role="tab"
        [attr.aria-selected]="activePreviewId() === item.id"
      >
        {{ item.tabLabel }}
      </button>
    </div>

    <div
      class="preview-stage scroll-reveal"
      (pointermove)="onTilt($event)"
      (pointerleave)="resetTilt($event)"
    >
      <div class="browser-mockup">
        <div class="browser-chrome">
          <div class="dots"><i></i><i></i><i></i></div>
          <div class="address-bar">{{ activePreview.route }}</div>
          <button type="button" class="expand-btn" (click)="zoom.emit(activePreview)">Expand</button>
        </div>
        <div class="browser-screen" (click)="zoom.emit(activePreview)">
          <img [src]="activePreview.image" [alt]="activePreview.title + ' screenshot'" loading="lazy" />
        </div>
      </div>
      <div class="preview-meta">
        <div>
          <h3>{{ activePreview.title }}</h3>
          <p>{{ activePreview.caption }}</p>
        </div>
        <div class="chip-row">
          <span *ngFor="let h of activePreview.highlights">{{ h }}</span>
        </div>
      </div>
    </div>

    <div class="preview-thumbs scroll-reveal">
      <button
        *ngFor="let item of previews"
        type="button"
        class="thumb-card"
        [class.active]="activePreviewId() === item.id"
        (click)="activePreviewId.set(item.id)"
      >
        <img [src]="item.image" [alt]="item.tabLabel + ' preview thumbnail'" loading="lazy" />
        <span>{{ item.tabLabel }}</span>
      </button>
    </div>
  `,
  styles: [`
    :host { display: block; }
    .preview-tabs { display: flex; flex-wrap: wrap; justify-content: center; gap: 0.65rem; margin-bottom: 2rem; }
    .preview-tabs button { padding: 0.62rem 1.15rem; border-radius: 999px; border: 1px solid rgba(56, 189, 248, 0.22); background: rgba(7, 17, 36, 0.75); color: #94a3b8; font: inherit; font-size: 0.86rem; font-weight: 600; cursor: pointer; transition: all 0.2s ease; }
    .preview-tabs button.active, .preview-tabs button:hover { color: #f8fafc; border-color: #00e5ff; background: rgba(0, 229, 255, 0.14); }
    .preview-stage { perspective: 1400px; margin-bottom: 1.4rem; }
    .browser-mockup { border-radius: 18px; overflow: hidden; border: 1px solid rgba(0, 229, 255, 0.3); background: #060f20; box-shadow: 0 32px 90px rgba(0, 0, 0, 0.65), 0 0 48px rgba(0, 229, 255, 0.09); transform: rotateX(var(--rx, 0deg)) rotateY(var(--ry, 0deg)); transition: transform 0.22s ease; }
    .browser-chrome { display: flex; align-items: center; justify-content: space-between; gap: 1rem; padding: 0.75rem 1rem; background: #0a1428; border-bottom: 1px solid rgba(56, 189, 248, 0.16); }
    .dots { display: flex; gap: 6px; }
    .dots i { width: 10px; height: 10px; border-radius: 50%; background: #334155; }
    .dots i:first-child { background: #ff5f57; } .dots i:nth-child(2) { background: #febc2e; } .dots i:nth-child(3) { background: #28c840; }
    .address-bar { font-family: 'JetBrains Mono', monospace; font-size: 0.74rem; color: #94a3b8; padding: 0.3rem 1.2rem; border-radius: 6px; background: rgba(2, 6, 17, 0.8); }
    .expand-btn { border: 1px solid rgba(56, 189, 248, 0.28); background: rgba(0, 229, 255, 0.08); color: #67e8f9; border-radius: 7px; padding: 0.28rem 0.7rem; font-size: 0.74rem; font-weight: 600; cursor: pointer; }
    .browser-screen { cursor: zoom-in; background: #071022; }
    .browser-screen img { display: block; width: 100%; height: auto; }
    .preview-meta { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 1rem; margin-top: 1.25rem; }
    .preview-meta h3 { margin: 0 0 0.25rem; font-family: 'Space Grotesk', sans-serif; color: #f8fafc; }
    .preview-meta p { margin: 0; color: #94a3b8; font-size: 0.9rem; max-width: 64ch; }
    .chip-row { display: flex; flex-wrap: wrap; gap: 0.5rem; }
    .chip-row span { font-family: 'JetBrains Mono', monospace; font-size: 0.7rem; color: #67e8f9; padding: 0.32rem 0.68rem; border-radius: 999px; border: 1px solid rgba(0, 229, 255, 0.28); background: rgba(0, 229, 255, 0.08); }
    .preview-thumbs { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 0.9rem; margin-top: 1.5rem; }
    .thumb-card { padding: 0.5rem; border-radius: 12px; border: 1px solid rgba(56, 189, 248, 0.16); background: rgba(6, 14, 30, 0.8); color: #94a3b8; font: inherit; font-size: 0.78rem; cursor: pointer; text-align: left; transition: all 0.2s ease; }
    .thumb-card img { display: block; width: 100%; height: 84px; object-fit: cover; object-position: top; border-radius: 7px; margin-bottom: 0.45rem; }
    .thumb-card.active, .thumb-card:hover { border-color: #00e5ff; color: #f8fafc; }
    @media (max-width: 820px) { .preview-thumbs { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
    @media (max-width: 560px) { .preview-thumbs { grid-template-columns: 1fr; } }
    @media (prefers-reduced-motion: reduce) { .browser-mockup { transform: none !important; } }
  `]
})
export class ProductPreviewComponent {
  @Input({ required: true }) previews: ProductPreviewItem[] = [];
  @Output() zoom = new EventEmitter<ProductPreviewItem>();
  readonly activePreviewId = signal('dashboard');

  get activePreview(): ProductPreviewItem {
    return this.previews.find(item => item.id === this.activePreviewId()) || this.previews[0];
  }

  onTilt(event: PointerEvent): void {
    if (prefersReducedMotion()) return;
    const host = event.currentTarget as HTMLElement | null;
    if (!host) return;
    const rect = host.getBoundingClientRect();
    const px = (event.clientX - rect.left) / rect.width;
    const py = (event.clientY - rect.top) / rect.height;
    host.style.setProperty('--rx', `${((0.5 - py) * 6).toFixed(2)}deg`);
    host.style.setProperty('--ry', `${((px - 0.5) * 7).toFixed(2)}deg`);
  }

  resetTilt(event: PointerEvent): void {
    const host = event.currentTarget as HTMLElement | null;
    if (!host) return;
    host.style.setProperty('--rx', '0deg');
    host.style.setProperty('--ry', '0deg');
  }

  @HostListener('window:blur')
  onBlur(): void {}
}
