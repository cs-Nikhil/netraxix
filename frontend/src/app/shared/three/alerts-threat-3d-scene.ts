import * as THREE from 'three';
import { createGlowSpriteTexture, DisposableScene, getClampedPixelRatio } from './webgl-utils';

export interface ThreatArcInput {
  sourceIp: string;
  destIp: string;
  riskLevel: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  riskScore: number;
}

export interface AlertsThreatSceneHandle extends DisposableScene {
  setAlerts(alerts: ThreatArcInput[]): void;
}

const RISK_HEX: Record<string, number> = {
  CRITICAL: 0xff3b5c,
  HIGH: 0xff6b81,
  MEDIUM: 0xfbbf24,
  LOW: 0x34d399,
};

function hashIp(ip: string): number {
  let h = 2166136261;
  for (let i = 0; i < ip.length; i++) {
    h ^= ip.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

function ipToSpherePoint(ip: string, radius: number, bandOffset = 0): THREE.Vector3 {
  const h1 = hashIp(ip);
  const h2 = hashIp(ip + '#y');
  const theta = ((h1 % 3600) / 3600) * Math.PI * 2;
  const u = ((h2 % 1000) / 1000) * 1.4 - 0.7 + bandOffset;
  const phi = Math.acos(Math.max(-0.85, Math.min(0.85, u)));
  return new THREE.Vector3(
    radius * Math.sin(phi) * Math.cos(theta),
    radius * Math.cos(phi) * 0.72,
    radius * Math.sin(phi) * Math.sin(theta)
  );
}

export function mountAlertsThreat3DScene(
  container: HTMLElement,
  initialAlerts: ThreatArcInput[],
  options?: { reducedMotion?: boolean }
): AlertsThreatSceneHandle {
  const reducedMotion = Boolean(options?.reducedMotion);
  const width = Math.max(240, container.clientWidth);
  const height = Math.max(160, container.clientHeight);

  const renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true, powerPreference: 'high-performance' });
  renderer.setPixelRatio(getClampedPixelRatio(1.75));
  renderer.setSize(width, height);
  renderer.outputColorSpace = THREE.SRGBColorSpace;
  renderer.toneMapping = THREE.ACESFilmicToneMapping;
  renderer.toneMappingExposure = 1.25;
  container.innerHTML = '';
  container.appendChild(renderer.domElement);

  const scene = new THREE.Scene();
  const camera = new THREE.PerspectiveCamera(42, width / height, 0.5, 200);
  camera.position.set(0, 7.5, 26);
  camera.lookAt(0, 0, 0);

  // Subtle ambient + cool rim light
  scene.add(new THREE.AmbientLight(0xdbeafe, 1.3));
  const keyLight = new THREE.DirectionalLight(0x38bdf8, 1.6);
  keyLight.position.set(16, 18, 20);
  scene.add(keyLight);

  const rootGroup = new THREE.Group();
  rootGroup.position.set(6.5, -0.4, 0);
  scene.add(rootGroup);

  const persistentDisposables: Array<{ dispose(): void }> = [];

  // Luminous 3D wireframe tactical globe
  const globeGeo = new THREE.SphereGeometry(8.2, 28, 18);
  const globeWire = new THREE.WireframeGeometry(globeGeo);
  const globeMat = new THREE.LineBasicMaterial({
    color: 0x38bdf8,
    transparent: true,
    opacity: 0.17,
    depthWrite: false,
  });
  const globeMesh = new THREE.LineSegments(globeWire, globeMat);
  rootGroup.add(globeMesh);

  // Inner core glow sphere
  const coreGeo = new THREE.SphereGeometry(7.95, 24, 24);
  const coreMat = new THREE.MeshBasicMaterial({
    color: 0x0a1c38,
    transparent: true,
    opacity: 0.48,
    depthWrite: false,
  });
  rootGroup.add(new THREE.Mesh(coreGeo, coreMat));

  // Tilted orbital rings
  const ringGeo1 = new THREE.RingGeometry(10.2, 10.32, 72);
  const ringMat1 = new THREE.MeshBasicMaterial({
    color: 0x2dd4bf,
    side: THREE.DoubleSide,
    transparent: true,
    opacity: 0.34,
    depthWrite: false,
  });
  const ring1 = new THREE.Mesh(ringGeo1, ringMat1);
  ring1.rotation.x = Math.PI * 0.46;
  ring1.rotation.y = 0.25;
  rootGroup.add(ring1);

  const ringGeo2 = new THREE.RingGeometry(11.6, 11.7, 72);
  const ringMat2 = new THREE.MeshBasicMaterial({
    color: 0xff5f7e,
    side: THREE.DoubleSide,
    transparent: true,
    opacity: 0.22,
    depthWrite: false,
  });
  const ring2 = new THREE.Mesh(ringGeo2, ringMat2);
  ring2.rotation.x = Math.PI * 0.56;
  ring2.rotation.y = -0.35;
  rootGroup.add(ring2);

  const glowTex = createGlowSpriteTexture();
  persistentDisposables.push(globeGeo, globeWire, globeMat, coreGeo, coreMat, ringGeo1, ringMat1, ringGeo2, ringMat2, glowTex);

  // Dynamic alert group rebuilt strictly from real loaded MongoDB alerts
  const arcsGroup = new THREE.Group();
  rootGroup.add(arcsGroup);
  let dynamicDisposables: Array<{ dispose(): void }> = [];
  let activeBeads: Array<{ curve: THREE.QuadraticBezierCurve3; t: number; speed: number }> = [];
  let beadGeo: THREE.BufferGeometry | null = null;
  const nodeGeo = new THREE.SphereGeometry(0.28, 12, 12);
  persistentDisposables.push(nodeGeo);

  function clearArcs(): void {
    while (arcsGroup.children.length > 0) {
      arcsGroup.remove(arcsGroup.children[0]);
    }
    for (const d of dynamicDisposables) d.dispose();
    dynamicDisposables = [];
    activeBeads = [];
    beadGeo = null;
  }

  function buildArcs(alerts: ThreatArcInput[]): void {
    clearArcs();
    const seenNodes = new Map<string, number>();
    const sample = alerts.slice(0, 28);
    if (sample.length === 0) return;

    const beadPos: number[] = [];
    const beadColors: number[] = [];

    sample.forEach((alert, idx) => {
      const src = ipToSpherePoint(alert.sourceIp, 8.35, 0.12);
      const dst = ipToSpherePoint(alert.destIp, 8.35, -0.12);
      if (src.distanceTo(dst) < 1.2) {
        dst.negate();
      }
      const hex = RISK_HEX[alert.riskLevel] ?? 0x38bdf8;
      const color = new THREE.Color(hex);

      const mid = src.clone().add(dst).multiplyScalar(0.5);
      const arcHeight = 10.6 + Math.min(4.2, src.distanceTo(dst) * 0.28);
      if (mid.lengthSq() < 0.01) mid.set(0, 1, 0);
      mid.normalize().multiplyScalar(arcHeight);

      const curve = new THREE.QuadraticBezierCurve3(src, mid, dst);
      const lineGeo = new THREE.BufferGeometry().setFromPoints(curve.getPoints(26));
      const lineMat = new THREE.LineBasicMaterial({
        color,
        transparent: true,
        opacity: alert.riskLevel === 'CRITICAL' ? 0.92 : alert.riskLevel === 'HIGH' ? 0.78 : 0.56,
        depthWrite: false,
      });
      arcsGroup.add(new THREE.Line(lineGeo, lineMat));
      dynamicDisposables.push(lineGeo, lineMat);

      if (!seenNodes.has(alert.sourceIp) || (seenNodes.get(alert.sourceIp)! < alert.riskScore)) {
        seenNodes.set(alert.sourceIp, alert.riskScore);
        const m = new THREE.MeshBasicMaterial({ color });
        const s = new THREE.Mesh(nodeGeo, m);
        s.position.copy(src);
        arcsGroup.add(s);
        dynamicDisposables.push(m);
      }
      if (!seenNodes.has(alert.destIp)) {
        seenNodes.set(alert.destIp, 0);
        const m = new THREE.MeshBasicMaterial({ color: 0x38f2d8 });
        const d = new THREE.Mesh(nodeGeo, m);
        d.position.copy(dst);
        d.scale.setScalar(0.82);
        arcsGroup.add(d);
        dynamicDisposables.push(m);
      }

      if (!reducedMotion) {
        activeBeads.push({
          curve,
          t: (idx * 0.23) % 1,
          speed: alert.riskLevel === 'CRITICAL' ? 0.42 : alert.riskLevel === 'HIGH' ? 0.32 : 0.22,
        });
        beadPos.push(src.x, src.y, src.z);
        beadColors.push(color.r, color.g, color.b);
      }
    });

    if (activeBeads.length > 0) {
      beadGeo = new THREE.BufferGeometry();
      beadGeo.setAttribute('position', new THREE.Float32BufferAttribute(beadPos, 3));
      beadGeo.setAttribute('color', new THREE.Float32BufferAttribute(beadColors, 3));
      const beadMat = new THREE.PointsMaterial({
        size: 1.05,
        map: glowTex,
        vertexColors: true,
        transparent: true,
        opacity: 1.0,
        depthWrite: false,
        blending: THREE.AdditiveBlending,
      });
      arcsGroup.add(new THREE.Points(beadGeo, beadMat));
      dynamicDisposables.push(beadGeo, beadMat);
    }
  }

  buildArcs(initialAlerts);

  // Subtle pointer parallax
  let targetRotX = 0.14;
  let targetRotY = 0;
  const onPointerMove = (evt: PointerEvent) => {
    if (reducedMotion) return;
    const rect = container.getBoundingClientRect();
    const nx = ((evt.clientX - rect.left) / Math.max(1, rect.width)) * 2 - 1;
    const ny = ((evt.clientY - rect.top) / Math.max(1, rect.height)) * 2 - 1;
    targetRotX = 0.14 + ny * 0.18;
    targetRotY = nx * 0.35;
  };
  container.addEventListener('pointermove', onPointerMove);

  const resizeObserver = new ResizeObserver(() => {
    const w = Math.max(240, container.clientWidth);
    const h = Math.max(160, container.clientHeight);
    camera.aspect = w / h;
    camera.updateProjectionMatrix();
    renderer.setSize(w, h);
    rootGroup.position.x = w < 720 ? 0 : 6.5;
  });
  resizeObserver.observe(container);
  rootGroup.position.x = width < 720 ? 0 : 6.5;

  let rafId = 0;
  let disposed = false;
  let last = performance.now();
  const tempPos = new THREE.Vector3();

  const animate = (now: number) => {
    if (disposed) return;
    rafId = requestAnimationFrame(animate);
    const dt = Math.min(0.05, (now - last) / 1000);
    last = now;

    if (!reducedMotion) {
      rootGroup.rotation.y += dt * 0.14;
      rootGroup.rotation.x += (targetRotX - rootGroup.rotation.x) * 0.05;
      ring1.rotation.z += dt * 0.25;
      ring2.rotation.z -= dt * 0.18;
      arcsGroup.rotation.y += (targetRotY * 0.25 - arcsGroup.rotation.y) * 0.04;

      if (beadGeo && activeBeads.length > 0) {
        const attr = beadGeo.getAttribute('position') as THREE.BufferAttribute;
        for (let i = 0; i < activeBeads.length; i++) {
          const b = activeBeads[i];
          b.t = (b.t + dt * b.speed) % 1;
          b.curve.getPointAt(b.t, tempPos);
          attr.setXYZ(i, tempPos.x, tempPos.y, tempPos.z);
        }
        attr.needsUpdate = true;
      }
    }

    renderer.render(scene, camera);
  };
  rafId = requestAnimationFrame(animate);

  return {
    setAlerts(alerts: ThreatArcInput[]): void {
      buildArcs(alerts);
    },
    dispose(): void {
      disposed = true;
      cancelAnimationFrame(rafId);
      resizeObserver.disconnect();
      container.removeEventListener('pointermove', onPointerMove);
      clearArcs();
      for (const d of persistentDisposables) d.dispose();
      renderer.dispose();
      container.innerHTML = '';
    },
  };
}
