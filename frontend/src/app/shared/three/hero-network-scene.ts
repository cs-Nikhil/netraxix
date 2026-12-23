import * as THREE from 'three';
import { createGlowSpriteTexture, DisposableScene, getClampedPixelRatio } from './webgl-utils';

export type HeroPhaseId = 'monitoring' | 'suspicious' | 'lateral' | 'analysis' | 'alert';

export interface HeroPhaseState {
  id: HeroPhaseId;
  index: number;
  label: string;
  progress: number;
}

export interface HeroNetworkSceneOptions {
  reducedMotion?: boolean;
  mobile?: boolean;
  onPhaseChange?: (state: HeroPhaseState) => void;
  onContextLost?: () => void;
}

export interface HeroNetworkSceneHandle extends DisposableScene {
  setPhaseTime?(seconds: number): void;
}

const LOOP_DURATION = 12.0;
const FLOOR_Y = -1.35;

const COLORS = {
  cyan: new THREE.Color(0x00e5ff),
  blue: new THREE.Color(0x38bdf8),
  cobalt: new THREE.Color(0x0ea5e9),
  teal: new THREE.Color(0x2dd4bf),
  orange: new THREE.Color(0xfb923c),
  red: new THREE.Color(0xff3b5c),
  darkSteel: 0x0b1628,
  midSteel: 0x16263f,
};

interface DeviceDef {
  pos: [number, number, number];
  kind: 'hub' | 'server' | 'switch' | 'endpoint';
  yaw?: number;
}

const FULL_DEVICES: DeviceDef[] = [
  { pos: [0, FLOOR_Y, 0], kind: 'hub' },                                // 0: Central enterprise vault
  { pos: [-2.15, FLOOR_Y, -1.75], kind: 'server', yaw: 0.52 },          // 1: Server Rack A
  { pos: [2.25, FLOOR_Y, -1.55], kind: 'server', yaw: -0.5 },           // 2: Server Rack B
  { pos: [0.4, FLOOR_Y, 2.05], kind: 'server', yaw: 0.12 },             // 3: Server Rack C (DB/Core)
  { pos: [-3.15, FLOOR_Y, 0.35], kind: 'switch', yaw: 0.85 },           // 4: West Switch
  { pos: [3.2, FLOOR_Y, 0.55], kind: 'switch', yaw: -0.82 },            // 5: East Switch
  { pos: [-0.25, FLOOR_Y, -3.15], kind: 'switch', yaw: 0.05 },          // 6: North Switch
  { pos: [-4.55, FLOOR_Y, 2.25], kind: 'endpoint', yaw: 0.72 },         // 7: Compromised workstation
  { pos: [-4.55, FLOOR_Y, -1.55], kind: 'endpoint', yaw: 1.0 },         // 8: Endpoint NW
  { pos: [-2.25, FLOOR_Y, 3.4], kind: 'endpoint', yaw: 0.42 },          // 9: Endpoint SW (hop 1)
  { pos: [2.35, FLOOR_Y, 3.15], kind: 'endpoint', yaw: -0.45 },         // 10: Endpoint SE
  { pos: [4.65, FLOOR_Y, 2.05], kind: 'endpoint', yaw: -0.78 },         // 11: Endpoint E
  { pos: [4.3, FLOOR_Y, -1.95], kind: 'endpoint', yaw: -1.05 },         // 12: Endpoint NE
  { pos: [-1.95, FLOOR_Y, -3.85], kind: 'endpoint', yaw: 0.28 },        // 13: Endpoint NNW
  { pos: [2.0, FLOOR_Y, -3.75], kind: 'endpoint', yaw: -0.28 },         // 14: Endpoint NNE
];

const MOBILE_DEVICES: DeviceDef[] = [
  { pos: [0, FLOOR_Y, 0], kind: 'hub' },                                // 0
  { pos: [-2.05, FLOOR_Y, -1.55], kind: 'server', yaw: 0.52 },          // 1
  { pos: [2.1, FLOOR_Y, -1.35], kind: 'server', yaw: -0.5 },            // 2
  { pos: [0.35, FLOOR_Y, 1.95], kind: 'server', yaw: 0.1 },             // 3
  { pos: [-3.1, FLOOR_Y, 0.3], kind: 'switch', yaw: 0.85 },             // 4
  { pos: [3.1, FLOOR_Y, 0.45], kind: 'switch', yaw: -0.82 },            // 5
  { pos: [-4.15, FLOOR_Y, 2.15], kind: 'endpoint', yaw: 0.7 },          // 6: Compromised source
  { pos: [-4.0, FLOOR_Y, -1.65], kind: 'endpoint', yaw: 1.0 },          // 7
  { pos: [-2.05, FLOOR_Y, 3.15], kind: 'endpoint', yaw: 0.38 },         // 8: Hop 1
  { pos: [3.95, FLOOR_Y, 1.95], kind: 'endpoint', yaw: -0.75 },         // 9
  { pos: [3.75, FLOOR_Y, -1.9], kind: 'endpoint', yaw: -1.05 },         // 10
];

const FULL_NORMAL_EDGES: Array<[number, number]> = [
  [0, 1], [0, 2], [0, 3], [0, 4], [0, 5], [0, 6],
  [1, 6], [2, 6], [1, 4], [2, 5], [3, 4], [3, 5],
  [4, 7], [4, 8], [4, 9], [5, 10], [5, 11], [5, 12],
  [6, 13], [6, 14], [3, 9], [3, 10],
];

const MOBILE_NORMAL_EDGES: Array<[number, number]> = [
  [0, 1], [0, 2], [0, 3], [0, 4], [0, 5],
  [1, 4], [2, 5], [3, 4], [3, 5],
  [4, 6], [4, 7], [4, 8], [5, 9], [5, 10], [3, 8],
];

const FULL_THREAT_EDGES: Array<[number, number]> = [
  [7, 9],  // Scene 2: compromised workstation -> neighbor workstation
  [7, 1],  // Scene 2: unexpected link -> internal server A
  [9, 3],  // Scene 3: east-west hop -> internal server C
  [1, 0],  // Scene 3: pivot -> enterprise core
  [1, 2],  // Scene 3: server-to-server lateral move
  [3, 5],  // Scene 3: pivot -> east switch
  [5, 11], // Scene 3: lateral reach -> east endpoint
];

const MOBILE_THREAT_EDGES: Array<[number, number]> = [
  [6, 8], [6, 1], [8, 3], [1, 0], [1, 2], [3, 5],
];

function smoothstep(edge0: number, edge1: number, x: number): number {
  const t = Math.max(0, Math.min(1, (x - edge0) / (edge1 - edge0)));
  return t * t * (3 - 2 * t);
}

function getPhaseInfo(t: number): { id: HeroPhaseId; index: number; label: string } {
  if (t < 3.0) return { id: 'monitoring', index: 0, label: 'NETWORK MONITORING' };
  if (t < 5.0) return { id: 'suspicious', index: 1, label: 'UNUSUAL ACTIVITY DETECTED' };
  if (t < 8.0) return { id: 'lateral', index: 2, label: 'POSSIBLE LATERAL MOVEMENT' };
  if (t < 10.0) return { id: 'analysis', index: 3, label: 'BEHAVIORAL THREAT ANALYSIS' };
  return { id: 'alert', index: 4, label: 'SECURITY ALERT GENERATED' };
}

/* ---------- Lightweight Procedural PBR Canvas Textures ---------- */

function createDatacenterFloorTexture(): THREE.CanvasTexture {
  const size = 512;
  const c = document.createElement('canvas');
  c.width = size;
  c.height = size;
  const ctx = c.getContext('2d')!;
  const half = size / 2;

  // Deep radial slate base fading to transparent edge
  const bg = ctx.createRadialGradient(half, half, 18, half, half, half);
  bg.addColorStop(0.0, 'rgba(18, 44, 78, 0.92)');
  bg.addColorStop(0.45, 'rgba(10, 24, 48, 0.85)');
  bg.addColorStop(0.82, 'rgba(5, 13, 28, 0.55)');
  bg.addColorStop(1.0, 'rgba(2, 6, 17, 0.0)');
  ctx.fillStyle = bg;
  ctx.fillRect(0, 0, size, size);

  // Raised floor tile grid
  ctx.save();
  ctx.beginPath();
  ctx.arc(half, half, half * 0.94, 0, Math.PI * 2);
  ctx.clip();

  ctx.strokeStyle = 'rgba(56, 189, 248, 0.14)';
  ctx.lineWidth = 1;
  const step = 32;
  for (let i = 0; i <= size; i += step) {
    ctx.beginPath();
    ctx.moveTo(i, 0);
    ctx.lineTo(i, size);
    ctx.stroke();
    ctx.beginPath();
    ctx.moveTo(0, i);
    ctx.lineTo(size, i);
    ctx.stroke();
  }

  // Subtle concentric telemetry rings & tick marks
  ctx.strokeStyle = 'rgba(0, 229, 255, 0.24)';
  ctx.lineWidth = 1.4;
  [82, 148, 206, 236].forEach((r, idx) => {
    ctx.beginPath();
    if (idx === 1) ctx.setLineDash([8, 6]);
    else ctx.setLineDash([]);
    ctx.arc(half, half, r, 0, Math.PI * 2);
    ctx.stroke();
  });
  ctx.setLineDash([]);

  // Compass ticks on outer ring
  ctx.strokeStyle = 'rgba(125, 211, 252, 0.28)';
  for (let i = 0; i < 48; i++) {
    const a = (i / 48) * Math.PI * 2;
    const r0 = i % 4 === 0 ? 226 : 231;
    ctx.beginPath();
    ctx.moveTo(half + Math.cos(a) * r0, half + Math.sin(a) * r0);
    ctx.lineTo(half + Math.cos(a) * 238, half + Math.sin(a) * 238);
    ctx.stroke();
  }

  // Subtle diagonal data-bus trace lines
  ctx.strokeStyle = 'rgba(56, 189, 248, 0.08)';
  ctx.lineWidth = 1;
  for (let i = 0; i < 8; i++) {
    const a = (i / 8) * Math.PI * 2;
    ctx.beginPath();
    ctx.moveTo(half + Math.cos(a) * 44, half + Math.sin(a) * 44);
    ctx.lineTo(half + Math.cos(a) * 224, half + Math.sin(a) * 224);
    ctx.stroke();
  }
  ctx.restore();

  const tex = new THREE.CanvasTexture(c);
  tex.colorSpace = THREE.SRGBColorSpace;
  tex.needsUpdate = true;
  return tex;
}

function createServerRackTexture(ledColor = '#38e4ff', accent = '#0ea5e9'): THREE.CanvasTexture {
  const c = document.createElement('canvas');
  c.width = 128;
  c.height = 256;
  const ctx = c.getContext('2d')!;

  ctx.fillStyle = '#071120';
  ctx.fillRect(0, 0, 128, 256);

  // Outer bezel frame
  ctx.strokeStyle = 'rgba(125, 211, 252, 0.28)';
  ctx.lineWidth = 3;
  ctx.strokeRect(4, 4, 120, 248);

  // 8 horizontal 1U server blades
  for (let i = 0; i < 8; i++) {
    const y = 14 + i * 29;
    ctx.fillStyle = '#101f36';
    ctx.fillRect(10, y, 108, 23);
    ctx.strokeStyle = 'rgba(56, 189, 248, 0.18)';
    ctx.lineWidth = 1;
    ctx.strokeRect(10, y, 108, 23);

    // Perforated vent slots
    ctx.fillStyle = '#050c17';
    for (let x = 16; x < 76; x += 6) {
      ctx.fillRect(x, y + 6, 3, 11);
    }

    // Status LED indicators
    ctx.fillStyle = i % 3 === 0 ? accent : ledColor;
    ctx.fillRect(88, y + 8, 5, 5);
    ctx.fillStyle = i % 2 === 0 ? '#2dd4bf' : ledColor;
    ctx.fillRect(97, y + 8, 5, 5);
    ctx.fillStyle = 'rgba(148, 163, 184, 0.5)';
    ctx.fillRect(106, y + 8, 5, 5);
  }

  const tex = new THREE.CanvasTexture(c);
  tex.colorSpace = THREE.SRGBColorSpace;
  tex.needsUpdate = true;
  return tex;
}

function createSwitchFrontTexture(): THREE.CanvasTexture {
  const c = document.createElement('canvas');
  c.width = 160;
  c.height = 48;
  const ctx = c.getContext('2d')!;
  ctx.fillStyle = '#091526';
  ctx.fillRect(0, 0, 160, 48);
  ctx.strokeStyle = 'rgba(45, 212, 191, 0.35)';
  ctx.lineWidth = 2;
  ctx.strokeRect(2, 2, 156, 44);

  // Port matrix (2 rows x 10 RJ45/SFP jacks)
  for (let row = 0; row < 2; row++) {
    for (let col = 0; col < 10; col++) {
      const x = 12 + col * 13;
      const y = 10 + row * 16;
      ctx.fillStyle = '#030912';
      ctx.fillRect(x, y, 9, 10);
      ctx.fillStyle = (row + col) % 3 === 0 ? '#00e5ff' : '#2dd4bf';
      ctx.fillRect(x + 2, y - 3, 4, 2);
    }
  }

  const tex = new THREE.CanvasTexture(c);
  tex.colorSpace = THREE.SRGBColorSpace;
  tex.needsUpdate = true;
  return tex;
}

function createMonitorScreenTexture(tint = '#38bdf8'): THREE.CanvasTexture {
  const c = document.createElement('canvas');
  c.width = 128;
  c.height = 80;
  const ctx = c.getContext('2d')!;
  const grad = ctx.createLinearGradient(0, 0, 128, 80);
  grad.addColorStop(0, '#041226');
  grad.addColorStop(1, '#092242');
  ctx.fillStyle = grad;
  ctx.fillRect(0, 0, 128, 80);

  // Header bar
  ctx.fillStyle = tint;
  ctx.globalAlpha = 0.25;
  ctx.fillRect(0, 0, 128, 12);
  ctx.globalAlpha = 1;

  // Mini telemetry bars / UI rows
  const rows = [52, 74, 42, 92, 64];
  rows.forEach((w, i) => {
    ctx.fillStyle = i === 3 ? tint : 'rgba(226, 232, 240, 0.55)';
    ctx.fillRect(10, 22 + i * 10, w * 0.72, 4);
  });

  // Mini right-side spark block
  ctx.strokeStyle = tint;
  ctx.lineWidth = 2;
  ctx.beginPath();
  ctx.moveTo(86, 62);
  ctx.lineTo(95, 50);
  ctx.lineTo(103, 56);
  ctx.lineTo(112, 34);
  ctx.lineTo(120, 44);
  ctx.stroke();

  const tex = new THREE.CanvasTexture(c);
  tex.colorSpace = THREE.SRGBColorSpace;
  tex.needsUpdate = true;
  return tex;
}

function createContactShadowTexture(): THREE.CanvasTexture {
  const size = 64;
  const c = document.createElement('canvas');
  c.width = size;
  c.height = size;
  const ctx = c.getContext('2d')!;
  const g = ctx.createRadialGradient(32, 32, 2, 32, 32, 30);
  g.addColorStop(0, 'rgba(0, 0, 0, 0.72)');
  g.addColorStop(0.55, 'rgba(0, 0, 0, 0.28)');
  g.addColorStop(1, 'rgba(0, 0, 0, 0)');
  ctx.fillStyle = g;
  ctx.fillRect(0, 0, size, size);
  const tex = new THREE.CanvasTexture(c);
  tex.needsUpdate = true;
  return tex;
}

function createBeamTexture(): THREE.CanvasTexture {
  const c = document.createElement('canvas');
  c.width = 64;
  c.height = 128;
  const ctx = c.getContext('2d')!;
  const g = ctx.createLinearGradient(0, 128, 0, 0);
  g.addColorStop(0, 'rgba(0, 229, 255, 0.48)');
  g.addColorStop(0.45, 'rgba(56, 189, 248, 0.14)');
  g.addColorStop(1, 'rgba(56, 189, 248, 0.0)');
  ctx.fillStyle = g;
  ctx.fillRect(0, 0, 64, 128);
  const tex = new THREE.CanvasTexture(c);
  tex.needsUpdate = true;
  return tex;
}

export function mountHeroNetworkScene(
  container: HTMLElement,
  options: HeroNetworkSceneOptions = {}
): HeroNetworkSceneHandle {
  const reducedMotion = Boolean(options.reducedMotion);
  const isMobile = Boolean(options.mobile) || container.clientWidth < 640;

  const devices = isMobile ? MOBILE_DEVICES : FULL_DEVICES;
  const normalEdges = isMobile ? MOBILE_NORMAL_EDGES : FULL_NORMAL_EDGES;
  const threatEdges = isMobile ? MOBILE_THREAT_EDGES : FULL_THREAT_EDGES;
  const suspiciousIdx = isMobile ? 6 : 7;
  const firstTargets = new Set(isMobile ? [8, 1] : [9, 1]);
  const affectedIndices = new Set(isMobile ? [8, 1, 3, 2, 5] : [9, 1, 3, 2, 5, 11]);

  const width = Math.max(240, container.clientWidth);
  const height = Math.max(220, container.clientHeight);

  const renderer = new THREE.WebGLRenderer({
    antialias: !isMobile,
    alpha: true,
    powerPreference: 'high-performance',
  });
  renderer.setPixelRatio(getClampedPixelRatio(isMobile ? 1.25 : 1.75));
  renderer.setSize(width, height);
  renderer.outputColorSpace = THREE.SRGBColorSpace;
  renderer.toneMapping = THREE.ACESFilmicToneMapping;
  renderer.toneMappingExposure = 1.24;
  container.innerHTML = '';
  container.appendChild(renderer.domElement);

  const onLost = (evt: Event) => {
    evt.preventDefault();
    options.onContextLost?.();
  };
  renderer.domElement.addEventListener('webglcontextlost', onLost, false);

  const scene = new THREE.Scene();
  scene.fog = new THREE.FogExp2(0x040d1e, 0.022);

  const camera = new THREE.PerspectiveCamera(38, width / height, 0.5, 120);
  const baseCamPos = new THREE.Vector3(0.2, isMobile ? 5.9 : 5.15, isMobile ? 15.2 : 12.6);
  const baseLookAt = new THREE.Vector3(0, isMobile ? -0.95 : -0.98, 0.05);
  camera.position.copy(baseCamPos);
  camera.lookAt(baseLookAt);

  // Studio 3-point + hemisphere + dynamic reactive point lights
  scene.add(new THREE.HemisphereLight(0x8bd8ff, 0x0b1a33, 1.55));
  const keyLight = new THREE.DirectionalLight(0xe0f2fe, 2.1);
  keyLight.position.set(10, 16, 12);
  scene.add(keyLight);
  const backRim = new THREE.DirectionalLight(0x38bdf8, 1.35);
  backRim.position.set(-12, 8, -10);
  scene.add(backRim);

  const coreLight = new THREE.PointLight(0x00e5ff, 3.8, 12, 1.8);
  coreLight.position.set(0, 1.1, 0);
  scene.add(coreLight);

  const threatLight = new THREE.PointLight(0xff3b5c, 0, 9.5, 1.7);
  threatLight.position.set(devices[suspiciousIdx].pos[0], FLOOR_Y + 1.15, devices[suspiciousIdx].pos[2]);
  scene.add(threatLight);

  const root = new THREE.Group();
  scene.add(root);

  const disposables: Array<{ dispose(): void }> = [];

  // Shared procedural textures
  const glowTex = createGlowSpriteTexture();
  const floorTex = createDatacenterFloorTexture();
  const rackTex = createServerRackTexture('#38e4ff', '#0ea5e9');
  const switchTex = createSwitchFrontTexture();
  const monitorTex = createMonitorScreenTexture('#38bdf8');
  const shadowTex = createContactShadowTexture();
  const beamTex = createBeamTexture();
  disposables.push(glowTex, floorTex, rackTex, switchTex, monitorTex, shadowTex, beamTex);

  // --- Grounded Raised Datacenter Floor ---
  const floorGeo = new THREE.CircleGeometry(6.3, 72);
  const floorMat = new THREE.MeshStandardMaterial({
    map: floorTex,
    transparent: true,
    metalness: 0.72,
    roughness: 0.34,
    depthWrite: true,
  });
  const floorMesh = new THREE.Mesh(floorGeo, floorMat);
  floorMesh.rotation.x = -Math.PI / 2;
  floorMesh.position.y = FLOOR_Y;
  root.add(floorMesh);

  // Outer beveled titanium trim ring
  const trimGeo = new THREE.TorusGeometry(5.85, 0.045, 10, 84);
  const trimMat = new THREE.MeshStandardMaterial({
    color: 0x1e3a5f,
    emissive: 0x0ea5e9,
    emissiveIntensity: 0.42,
    metalness: 0.85,
    roughness: 0.25,
  });
  const trimRing = new THREE.Mesh(trimGeo, trimMat);
  trimRing.rotation.x = Math.PI / 2;
  trimRing.position.y = FLOOR_Y + 0.02;
  root.add(trimRing);
  disposables.push(floorGeo, floorMat, trimGeo, trimMat);

  // Subtle far ambient depth dust (atmospheric, never distracts)
  if (!isMobile) {
    const dustCount = 54;
    const dustPos = new Float32Array(dustCount * 3);
    for (let i = 0; i < dustCount; i++) {
      const a = (i * 2.3999) % (Math.PI * 2);
      const r = 6.5 + (i % 7) * 0.9;
      dustPos[i * 3] = Math.cos(a) * r;
      dustPos[i * 3 + 1] = FLOOR_Y + 0.8 + ((i * 1.37) % 5.2);
      dustPos[i * 3 + 2] = Math.sin(a) * r - 1.5;
    }
    const dustGeo = new THREE.BufferGeometry();
    dustGeo.setAttribute('position', new THREE.BufferAttribute(dustPos, 3));
    const dustMat = new THREE.PointsMaterial({
      size: 0.08,
      color: 0x7dd3fc,
      transparent: true,
      opacity: 0.32,
      depthWrite: false,
    });
    root.add(new THREE.Points(dustGeo, dustMat));
    disposables.push(dustGeo, dustMat);
  }

  // --- Shared Hardware Materials & Contact Shadow Decal ---
  const chassisMat = new THREE.MeshStandardMaterial({
    color: COLORS.darkSteel,
    metalness: 0.78,
    roughness: 0.28,
  });
  const brushedMat = new THREE.MeshStandardMaterial({
    color: COLORS.midSteel,
    metalness: 0.82,
    roughness: 0.22,
  });
  const shadowGeo = new THREE.PlaneGeometry(1.5, 1.5);
  const shadowMat = new THREE.MeshBasicMaterial({
    map: shadowTex,
    transparent: true,
    opacity: 0.72,
    depthWrite: false,
  });
  disposables.push(chassisMat, brushedMat, shadowGeo, shadowMat);

  function addContactShadow(x: number, z: number, scale: number): void {
    const s = new THREE.Mesh(shadowGeo, shadowMat);
    s.rotation.x = -Math.PI / 2;
    s.position.set(x, FLOOR_Y + 0.008, z);
    s.scale.setScalar(scale);
    root.add(s);
  }

  // Cable anchor points (elevated slightly above device ports)
  const anchors: THREE.Vector3[] = devices.map((d) => {
    const y = d.kind === 'hub' ? FLOOR_Y + 1.15 : d.kind === 'server' ? FLOOR_Y + 0.72 : d.kind === 'switch' ? FLOOR_Y + 0.34 : FLOOR_Y + 0.42;
    return new THREE.Vector3(d.pos[0], y, d.pos[2]);
  });

  // --- Build Central Enterprise Data Center Vault (idx 0) ---
  const coreGroup = new THREE.Group();
  coreGroup.position.set(0, FLOOR_Y, 0);
  root.add(coreGroup);
  addContactShadow(0, 0, 2.35);

  const daisGeo = new THREE.CylinderGeometry(1.38, 1.56, 0.22, 8);
  const dais = new THREE.Mesh(daisGeo, chassisMat);
  dais.position.y = 0.11;
  coreGroup.add(dais);

  const daisGlowGeo = new THREE.TorusGeometry(1.34, 0.028, 8, 8);
  const daisGlowMat = new THREE.MeshBasicMaterial({ color: 0x00e5ff, transparent: true, opacity: 0.85 });
  const daisGlow = new THREE.Mesh(daisGlowGeo, daisGlowMat);
  daisGlow.rotation.x = Math.PI / 2;
  daisGlow.position.y = 0.22;
  coreGroup.add(daisGlow);

  // 3 stacked illuminated core blade chassis inside vault
  const vaultSlabGeo = new THREE.BoxGeometry(1.22, 0.36, 1.22);
  const vaultFrontMat = new THREE.MeshStandardMaterial({
    map: rackTex,
    emissive: 0x0ea5e9,
    emissiveMap: rackTex,
    emissiveIntensity: 0.75,
    metalness: 0.55,
    roughness: 0.28,
  });
  const vaultMats = [vaultFrontMat, vaultFrontMat, brushedMat, chassisMat, vaultFrontMat, vaultFrontMat];
  [0.45, 0.88, 1.31].forEach((y) => {
    const slab = new THREE.Mesh(vaultSlabGeo, vaultMats);
    slab.position.y = y;
    coreGroup.add(slab);
  });

  // 4 corner titanium support columns
  const pillarGeo = new THREE.BoxGeometry(0.11, 1.78, 0.11);
  [[-0.68, -0.68], [0.68, -0.68], [-0.68, 0.68], [0.68, 0.68]].forEach(([px, pz]) => {
    const pillar = new THREE.Mesh(pillarGeo, brushedMat);
    pillar.position.set(px, 1.05, pz);
    coreGroup.add(pillar);
  });

  // Vault cap crown with luminous rim silhouette
  const capGeo = new THREE.CylinderGeometry(0.95, 1.18, 0.18, 8);
  const cap = new THREE.Mesh(capGeo, chassisMat);
  cap.position.y = 1.98;
  cap.rotation.y = Math.PI / 8;
  coreGroup.add(cap);

  const capRimGeo = new THREE.EdgesGeometry(capGeo);
  const capRimMat = new THREE.LineBasicMaterial({ color: 0x38bdf8, transparent: true, opacity: 0.78 });
  const capRim = new THREE.LineSegments(capRimGeo, capRimMat);
  capRim.position.copy(cap.position);
  capRim.rotation.copy(cap.rotation);
  coreGroup.add(capRim);

  const capCoreGeo = new THREE.TorusGeometry(0.54, 0.024, 8, 24);
  const capCoreMat = new THREE.MeshBasicMaterial({ color: 0x00e5ff, transparent: true, opacity: 0.85 });
  const capCore = new THREE.Mesh(capCoreGeo, capCoreMat);
  capCore.rotation.x = Math.PI / 2;
  capCore.position.y = 2.08;
  coreGroup.add(capCore);

  // Translucent holographic enclosure glass + soft vertical core beam
  const shellGeo = new THREE.CylinderGeometry(1.38, 1.38, 1.75, 24, 1, true);
  const shellMat = new THREE.MeshBasicMaterial({
    color: 0x00e5ff,
    transparent: true,
    opacity: 0.08,
    side: THREE.DoubleSide,
    depthWrite: false,
  });
  const coreShell = new THREE.Mesh(shellGeo, shellMat);
  coreShell.position.y = 1.08;
  coreGroup.add(coreShell);

  const beamGeo = new THREE.CylinderGeometry(0.55, 1.35, 3.2, 24, 1, true);
  const beamMat = new THREE.MeshBasicMaterial({
    map: beamTex,
    color: 0x38bdf8,
    transparent: true,
    opacity: 0.25,
    side: THREE.DoubleSide,
    blending: THREE.AdditiveBlending,
    depthWrite: false,
  });
  const coreBeam = new THREE.Mesh(beamGeo, beamMat);
  coreBeam.position.y = 1.65;
  coreGroup.add(coreBeam);

  // Segmented precision analysis gyroscope rings (activate crisply during Scene 4)
  const gyroGeo1 = new THREE.TorusGeometry(1.76, 0.032, 10, 72, Math.PI * 1.45);
  const gyroMat1 = new THREE.MeshBasicMaterial({ color: 0x00e5ff, transparent: true, opacity: 0.34, depthWrite: false });
  const gyro1 = new THREE.Mesh(gyroGeo1, gyroMat1);
  gyro1.position.y = 1.15;
  gyro1.rotation.x = Math.PI * 0.42;
  coreGroup.add(gyro1);

  const gyroGeo2 = new THREE.TorusGeometry(2.08, 0.024, 10, 72, Math.PI * 1.2);
  const gyroMat2 = new THREE.MeshBasicMaterial({ color: 0x38bdf8, transparent: true, opacity: 0.2, depthWrite: false });
  const gyro2 = new THREE.Mesh(gyroGeo2, gyroMat2);
  gyro2.position.y = 1.15;
  gyro2.rotation.x = -Math.PI * 0.3;
  gyro2.rotation.y = Math.PI * 0.22;
  coreGroup.add(gyro2);

  // Vertical scanning ring sweeping up and down the enterprise vault in Scene 4
  const scanRingGeo = new THREE.TorusGeometry(1.48, 0.035, 10, 48);
  const scanRingMat = new THREE.MeshBasicMaterial({ color: 0x00e5ff, transparent: true, opacity: 0, depthWrite: false });
  const vaultScanRing = new THREE.Mesh(scanRingGeo, scanRingMat);
  vaultScanRing.rotation.x = Math.PI / 2;
  vaultScanRing.position.y = 0.35;
  coreGroup.add(vaultScanRing);

  disposables.push(
    daisGeo, daisGlowGeo, daisGlowMat, vaultSlabGeo, vaultFrontMat, pillarGeo,
    capGeo, capRimGeo, capRimMat, capCoreGeo, capCoreMat, shellGeo, shellMat,
    beamGeo, beamMat, gyroGeo1, gyroMat1, gyroGeo2, gyroMat2,
    scanRingGeo, scanRingMat
  );

  // --- Shared Compound Hardware Geometries ---
  const serverBaseGeo = new THREE.BoxGeometry(0.92, 0.08, 0.92);
  const serverBodyGeo = new THREE.BoxGeometry(0.68, 1.28, 0.62);
  const serverLedStripGeo = new THREE.BoxGeometry(0.64, 0.06, 0.64);
  const switchBaseGeo = new THREE.BoxGeometry(1.08, 0.06, 0.72);
  const switchBodyGeo = new THREE.BoxGeometry(0.96, 0.26, 0.56);
  const switchStripGeo = new THREE.BoxGeometry(0.88, 0.045, 0.05);
  const deskPadGeo = new THREE.CylinderGeometry(0.56, 0.62, 0.05, 24);
  const deskRimGeo = new THREE.TorusGeometry(0.58, 0.02, 8, 28);
  const laptopBaseGeo = new THREE.BoxGeometry(0.64, 0.05, 0.44);
  const screenBezelGeo = new THREE.BoxGeometry(0.64, 0.44, 0.045);
  const screenFaceGeo = new THREE.PlaneGeometry(0.56, 0.36);
  disposables.push(
    serverBaseGeo, serverBodyGeo, serverLedStripGeo,
    switchBaseGeo, switchBodyGeo, switchStripGeo,
    deskPadGeo, deskRimGeo, laptopBaseGeo, screenBezelGeo, screenFaceGeo
  );

  // Track dynamic indicator materials per device for phase coloring
  const indicatorMats: Array<THREE.MeshStandardMaterial | THREE.MeshBasicMaterial | null> = [];
  const screenMats: Array<THREE.MeshBasicMaterial | null> = [];
  const haloMats: Array<THREE.SpriteMaterial | null> = [];
  const haloSprites: Array<THREE.Sprite | null> = [];

  devices.forEach((d, idx) => {
    if (d.kind === 'hub') {
      indicatorMats.push(daisGlowMat);
      screenMats.push(null);
      haloMats.push(null);
      haloSprites.push(null);
      return;
    }

    const g = new THREE.Group();
    g.position.set(d.pos[0], d.pos[1], d.pos[2]);
    g.rotation.y = d.yaw || 0;
    root.add(g);

    const baseColor = d.kind === 'server' ? 0x0ea5e9 : d.kind === 'switch' ? 0x2dd4bf : 0x38bdf8;
    const indMat = new THREE.MeshStandardMaterial({
      color: 0x07182d,
      emissive: baseColor,
      emissiveIntensity: 1.1,
      metalness: 0.4,
      roughness: 0.25,
    });
    disposables.push(indMat);

    let scMat: THREE.MeshBasicMaterial | null = null;
    if (d.kind === 'server') {
      addContactShadow(d.pos[0], d.pos[2], 1.15);
      const pad = new THREE.Mesh(serverBaseGeo, chassisMat);
      pad.position.y = 0.04;
      g.add(pad);

      const frontMat = new THREE.MeshStandardMaterial({
        map: rackTex,
        emissive: 0x0ea5e9,
        emissiveMap: rackTex,
        emissiveIntensity: 0.65,
        metalness: 0.5,
        roughness: 0.3,
      });
      disposables.push(frontMat);
      const body = new THREE.Mesh(serverBodyGeo, [brushedMat, brushedMat, chassisMat, chassisMat, frontMat, brushedMat]);
      body.position.y = 0.72;
      g.add(body);

      const crown = new THREE.Mesh(serverLedStripGeo, indMat);
      crown.position.y = 1.38;
      g.add(crown);
    } else if (d.kind === 'switch') {
      addContactShadow(d.pos[0], d.pos[2], 1.05);
      const pad = new THREE.Mesh(switchBaseGeo, chassisMat);
      pad.position.y = 0.03;
      g.add(pad);

      const frontMat = new THREE.MeshStandardMaterial({
        map: switchTex,
        emissive: 0x2dd4bf,
        emissiveMap: switchTex,
        emissiveIntensity: 0.75,
        metalness: 0.5,
        roughness: 0.25,
      });
      disposables.push(frontMat);
      const body = new THREE.Mesh(switchBodyGeo, [brushedMat, brushedMat, brushedMat, chassisMat, frontMat, brushedMat]);
      body.position.y = 0.2;
      g.add(body);

      const strip = new THREE.Mesh(switchStripGeo, indMat);
      strip.position.set(0, 0.35, 0.22);
      g.add(strip);
    } else {
      // Realistic miniature 3D workstation / laptop sitting on illuminated circular pad
      addContactShadow(d.pos[0], d.pos[2], 0.96);
      const pad = new THREE.Mesh(deskPadGeo, chassisMat);
      pad.position.y = 0.025;
      g.add(pad);

      const rim = new THREE.Mesh(deskRimGeo, indMat);
      rim.rotation.x = Math.PI / 2;
      rim.position.y = 0.055;
      g.add(rim);

      const base = new THREE.Mesh(laptopBaseGeo, brushedMat);
      base.position.set(0, 0.095, 0.12);
      g.add(base);

      const screenGroup = new THREE.Group();
      screenGroup.position.set(0, 0.12, -0.09);
      screenGroup.rotation.x = -0.22;
      g.add(screenGroup);

      const bezel = new THREE.Mesh(screenBezelGeo, chassisMat);
      bezel.position.y = 0.22;
      screenGroup.add(bezel);

      scMat = new THREE.MeshBasicMaterial({
        map: monitorTex,
        color: 0x8be2ff,
        transparent: true,
        opacity: 0.98,
      });
      disposables.push(scMat);
      const face = new THREE.Mesh(screenFaceGeo, scMat);
      face.position.set(0, 0.22, 0.026);
      screenGroup.add(face);
    }

    const hMat = new THREE.SpriteMaterial({
      map: glowTex,
      color: baseColor,
      transparent: true,
      opacity: idx === suspiciousIdx ? 0.42 : 0.24,
      depthWrite: false,
      blending: THREE.AdditiveBlending,
    });
    const halo = new THREE.Sprite(hMat);
    halo.position.set(d.pos[0], d.pos[1] + (d.kind === 'server' ? 1.15 : 0.48), d.pos[2]);
    halo.scale.setScalar(d.kind === 'server' ? 1.5 : d.kind === 'switch' ? 1.15 : 1.05);
    root.add(halo);

    indicatorMats.push(indMat);
    screenMats.push(scMat);
    haloMats.push(hMat);
    haloSprites.push(halo);
    disposables.push(hMat);
  });

  // Dedicated Alert Lock Beacon & Expanding Shockwave Ring around Compromised Device
  const suspectPos = devices[suspiciousIdx].pos;
  const suspectRingGeo = new THREE.RingGeometry(0.62, 0.72, 40);
  const suspectRingMat = new THREE.MeshBasicMaterial({
    color: 0xff3b5c,
    side: THREE.DoubleSide,
    transparent: true,
    opacity: 0,
    depthWrite: false,
  });
  const suspectRing = new THREE.Mesh(suspectRingGeo, suspectRingMat);
  suspectRing.rotation.x = -Math.PI / 2;
  suspectRing.position.set(suspectPos[0], FLOOR_Y + 0.04, suspectPos[2]);
  root.add(suspectRing);

  const lockBeamGeo = new THREE.CylinderGeometry(0.06, 0.48, 2.55, 20, 1, true);
  const lockBeamMat = new THREE.MeshBasicMaterial({
    map: beamTex,
    color: 0xff3b5c,
    transparent: true,
    opacity: 0,
    side: THREE.DoubleSide,
    blending: THREE.AdditiveBlending,
    depthWrite: false,
  });
  const lockBeam = new THREE.Mesh(lockBeamGeo, lockBeamMat);
  lockBeam.position.set(suspectPos[0], FLOOR_Y + 1.3, suspectPos[2]);
  root.add(lockBeam);
  disposables.push(suspectRingGeo, suspectRingMat, lockBeamGeo, lockBeamMat);

  // Expanding network scan wave across floor
  const scanWaveGeo = new THREE.RingGeometry(0.9, 1.08, 72);
  const scanWaveMat = new THREE.MeshBasicMaterial({
    color: 0x00e5ff,
    side: THREE.DoubleSide,
    transparent: true,
    opacity: 0,
    depthWrite: false,
  });
  const scanWave = new THREE.Mesh(scanWaveGeo, scanWaveMat);
  scanWave.rotation.x = -Math.PI / 2;
  scanWave.position.y = FLOOR_Y + 0.035;
  root.add(scanWave);
  disposables.push(scanWaveGeo, scanWaveMat);

  // --- Thick 3D Glass Fiber Conduits (Normal Baseline Traffic) ---
  const normalCurves: THREE.QuadraticBezierCurve3[] = [];
  const normTubeMat = new THREE.MeshStandardMaterial({
    color: 0x0f3b66,
    emissive: 0x0ea5e9,
    emissiveIntensity: 0.55,
    metalness: 0.4,
    roughness: 0.25,
    transparent: true,
    opacity: 0.62,
  });
  disposables.push(normTubeMat);

  normalEdges.forEach(([a, b]) => {
    const va = anchors[a];
    const vb = anchors[b];
    const mid = va.clone().add(vb).multiplyScalar(0.5);
    mid.y = FLOOR_Y + 0.08 + Math.min(0.22, va.distanceTo(vb) * 0.03);
    const curve = new THREE.QuadraticBezierCurve3(va, mid, vb);
    normalCurves.push(curve);
    const tubeGeo = new THREE.TubeGeometry(curve, isMobile ? 14 : 20, 0.022, 6, false);
    root.add(new THREE.Mesh(tubeGeo, normTubeMat));
    disposables.push(tubeGeo);
  });

  // --- Elevated 3D Lateral Movement Plasma Conduits (Scenes 2–5) ---
  const threatCurves: THREE.QuadraticBezierCurve3[] = [];
  const threatTubeMats: THREE.MeshBasicMaterial[] = [];

  threatEdges.forEach(([a, b], idx) => {
    const va = anchors[a];
    const vb = anchors[b];
    const mid = va.clone().add(vb).multiplyScalar(0.5);
    mid.y = FLOOR_Y + 1.45 + (idx % 2) * 0.28 + va.distanceTo(vb) * 0.14;
    const curve = new THREE.QuadraticBezierCurve3(va, mid, vb);
    threatCurves.push(curve);
    const tubeGeo = new THREE.TubeGeometry(curve, isMobile ? 18 : 26, 0.034, 8, false);
    const mat = new THREE.MeshBasicMaterial({
      color: 0xff5a3c,
      transparent: true,
      opacity: 0,
      depthWrite: false,
    });
    root.add(new THREE.Mesh(tubeGeo, mat));
    threatTubeMats.push(mat);
    disposables.push(tubeGeo, mat);
  });

  // --- Glowing Data Packets (Normal Cyan Beads) ---
  const normalPacketCount = isMobile ? 22 : 42;
  const normPacketPos = new Float32Array(normalPacketCount * 3);
  const normPacketState = Array.from({ length: normalPacketCount }, (_, i) => ({
    edgeIdx: i % normalCurves.length,
    t: (i * 0.21) % 1,
    speed: 0.24 + (i % 5) * 0.055,
    dir: i % 2 === 0 ? 1 : -1,
  }));
  const normPacketGeo = new THREE.BufferGeometry();
  const normPacketAttr = new THREE.BufferAttribute(normPacketPos, 3);
  normPacketGeo.setAttribute('position', normPacketAttr);
  const normPacketMat = new THREE.PointsMaterial({
    size: isMobile ? 0.34 : 0.38,
    map: glowTex,
    color: 0x5eeeff,
    transparent: true,
    opacity: 0.95,
    depthWrite: false,
    blending: THREE.AdditiveBlending,
  });
  root.add(new THREE.Points(normPacketGeo, normPacketMat));
  disposables.push(normPacketGeo, normPacketMat);

  // --- Directional Arrow-Cone Pulses Along Lateral Movement Arcs ---
  const arrowGeo = new THREE.ConeGeometry(0.12, 0.34, 10);
  arrowGeo.rotateX(Math.PI / 2); // align +Z with lookAt tangent
  const arrowMat = new THREE.MeshBasicMaterial({
    color: 0xffd166,
    transparent: true,
    opacity: 0,
    depthWrite: false,
  });
  const arrowCount = threatCurves.length * (isMobile ? 1 : 2);
  const arrowMeshes: THREE.Mesh[] = [];
  const arrowState: Array<{ edgeIdx: number; t: number; speed: number }> = [];
  for (let i = 0; i < arrowCount; i++) {
    const m = new THREE.Mesh(arrowGeo, arrowMat);
    m.visible = false;
    root.add(m);
    arrowMeshes.push(m);
    arrowState.push({
      edgeIdx: i % threatCurves.length,
      t: Math.floor(i / threatCurves.length) * 0.5,
      speed: 0.62,
    });
  }
  disposables.push(arrowGeo, arrowMat);

  // Pre-allocated scratch math objects (zero allocations per frame)
  const tmpColor = new THREE.Color();
  const tmpVec = new THREE.Vector3();
  const tmpTarget = new THREE.Vector3();
  const desiredCamPos = new THREE.Vector3();
  const desiredLook = new THREE.Vector3();

  // Desktop subtle pointer parallax
  let pointerX = 0;
  let pointerY = 0;
  const onPointerMove = (evt: PointerEvent) => {
    if (reducedMotion || isMobile) return;
    const rect = container.getBoundingClientRect();
    pointerX = ((evt.clientX - rect.left) / Math.max(1, rect.width)) * 2 - 1;
    pointerY = ((evt.clientY - rect.top) / Math.max(1, rect.height)) * 2 - 1;
  };
  container.addEventListener('pointermove', onPointerMove);

  const resizeObserver = new ResizeObserver(() => {
    const w = Math.max(240, container.clientWidth);
    const h = Math.max(220, container.clientHeight);
    camera.aspect = w / h;
    camera.updateProjectionMatrix();
    renderer.setSize(w, h);
  });
  resizeObserver.observe(container);

  let tabHidden = typeof document !== 'undefined' ? document.hidden : false;
  const onVisibility = () => {
    tabHidden = document.hidden;
    if (!tabHidden) lastNow = performance.now();
  };
  document.addEventListener('visibilitychange', onVisibility);

  let cycleTime = reducedMotion ? 6.6 : 0;
  let lastNow = performance.now();
  let lastPhaseIdx = -1;
  let lastProgressEmit = -1;
  let rafId = 0;
  let disposed = false;

  function applySceneState(t: number, dt: number): void {
    const resetFade = t > 11.3 ? 1.0 - smoothstep(11.3, 12.0, t) : 1.0;
    const susIn = smoothstep(3.0, 3.85, t) * resetFade;
    const latIn = smoothstep(5.0, 6.0, t) * resetFade;
    const anaIn = smoothstep(8.0, 8.75, t) * (1.0 - smoothstep(10.8, 11.75, t));
    const alertIn = smoothstep(10.0, 10.6, t) * resetFade;

    // Normal conduits dim slightly during lateral/analysis so threat arcs pop cleanly
    normTubeMat.opacity = 0.62 - latIn * 0.24;
    normTubeMat.emissiveIntensity = 0.55 - latIn * 0.2;

    // Dynamic lighting response
    coreLight.intensity = 3.6 + anaIn * 3.2;
    coreLight.color.copy(COLORS.cyan).lerp(COLORS.red, alertIn * 0.25);
    threatLight.intensity = susIn * (3.2 + 0.9 * Math.sin(t * 7.5));
    threatLight.color.copy(COLORS.orange).lerp(COLORS.red, latIn * 0.8 + alertIn * 0.2);

    // Threat elevated fiber arcs reveal hop by hop
    threatTubeMats.forEach((mat, idx) => {
      if (idx < 2) {
        const hopIn = smoothstep(3.05 + idx * 0.35, 3.7 + idx * 0.35, t) * resetFade;
        mat.opacity = hopIn * 0.92;
        tmpColor.copy(COLORS.orange).lerp(COLORS.red, latIn * 0.85);
        mat.color.copy(tmpColor);
      } else {
        const hopDelay = 5.0 + (idx - 2) * 0.3;
        const hopIn = smoothstep(hopDelay, hopDelay + 0.55, t) * resetFade;
        mat.opacity = hopIn * (0.88 + anaIn * 0.12);
        tmpColor.copy(COLORS.red).lerp(COLORS.orange, 0.2 * (1 - anaIn));
        mat.color.copy(tmpColor);
      }
    });

    // Core vault materials
    daisGlowMat.color.copy(COLORS.cyan).lerp(COLORS.red, alertIn * 0.55);
    capRimMat.color.copy(COLORS.blue).lerp(COLORS.cyan, anaIn).lerp(COLORS.red, alertIn * 0.45);
    capCoreMat.color.copy(COLORS.cyan).lerp(COLORS.red, alertIn * 0.55);
    vaultFrontMat.emissive.copy(COLORS.cobalt).lerp(COLORS.cyan, anaIn * 0.7).lerp(COLORS.red, alertIn * 0.3);
    vaultFrontMat.emissiveIntensity = 0.72 + anaIn * 0.65;
    beamMat.opacity = 0.22 + anaIn * 0.26;
    beamMat.color.copy(COLORS.blue).lerp(COLORS.cyan, anaIn).lerp(COLORS.red, alertIn * 0.35);
    shellMat.opacity = 0.07 + anaIn * 0.1;

    // Device status lights, monitor screens & halos
    devices.forEach((d, idx) => {
      if (d.kind === 'hub') return;
      const ind = indicatorMats[idx];
      const sc = screenMats[idx];
      const hMat = haloMats[idx];
      const halo = haloSprites[idx];
      if (!ind || !hMat || !halo) return;

      const base = d.kind === 'server' ? COLORS.cobalt : d.kind === 'switch' ? COLORS.teal : COLORS.blue;

      if (idx === suspiciousIdx) {
        const pulse = 0.5 + 0.5 * Math.sin(t * 7.5);
        tmpColor.copy(base).lerp(COLORS.orange, susIn).lerp(COLORS.red, latIn * 0.85 + alertIn * 0.15);
        if (ind instanceof THREE.MeshStandardMaterial) {
          ind.emissive.copy(tmpColor);
          ind.emissiveIntensity = 1.05 + susIn * (0.85 + pulse * 0.55);
        }
        if (sc) sc.color.copy(COLORS.blue).lerp(COLORS.orange, susIn).lerp(COLORS.red, latIn * 0.9);
        hMat.color.copy(tmpColor);
        hMat.opacity = 0.3 + susIn * (0.42 + pulse * 0.2);
        halo.scale.setScalar(1.05 + susIn * (0.55 + pulse * 0.25));
      } else if (firstTargets.has(idx)) {
        tmpColor.copy(base).lerp(COLORS.orange, susIn * 0.85).lerp(COLORS.red, latIn * 0.65);
        if (ind instanceof THREE.MeshStandardMaterial) {
          ind.emissive.copy(tmpColor);
          ind.emissiveIntensity = 1.0 + susIn * 0.6;
        }
        if (sc) sc.color.copy(COLORS.blue).lerp(COLORS.orange, susIn * 0.9).lerp(COLORS.red, latIn * 0.55);
        hMat.color.copy(tmpColor);
        hMat.opacity = 0.24 + susIn * 0.34;
      } else if (affectedIndices.has(idx)) {
        tmpColor.copy(base).lerp(COLORS.red, latIn * 0.82);
        if (ind instanceof THREE.MeshStandardMaterial) {
          ind.emissive.copy(tmpColor);
          ind.emissiveIntensity = 1.0 + latIn * 0.65;
        }
        if (sc) sc.color.copy(COLORS.blue).lerp(COLORS.red, latIn * 0.8);
        hMat.color.copy(tmpColor);
        hMat.opacity = 0.22 + latIn * 0.3;
      } else {
        if (ind instanceof THREE.MeshStandardMaterial) {
          ind.emissive.copy(base);
          ind.emissiveIntensity = 0.95;
        }
        if (sc) sc.color.setHex(0x8be2ff);
        hMat.color.copy(base);
        hMat.opacity = 0.2;
      }
    });

    // Compromised node floor shockwave + vertical lock beam
    const rp = (t * 1.15) % 1;
    suspectRing.scale.setScalar(1.0 + rp * 1.5);
    suspectRingMat.opacity = susIn * (1 - rp) * 0.82;
    suspectRingMat.color.copy(latIn > 0.35 ? COLORS.red : COLORS.orange);
    lockBeamMat.opacity = (susIn * 0.16 + alertIn * 0.38) * resetFade;
    lockBeamMat.color.copy(latIn > 0.35 ? COLORS.red : COLORS.orange);

    // Expanding datacenter radar sweep wave
    if (t < 3.0) {
      const p = (t / 3.0) % 1;
      scanWave.scale.setScalar(1.3 + p * 4.5);
      scanWaveMat.color.copy(COLORS.cyan);
      scanWaveMat.opacity = (1 - p) * 0.28;
    } else if (t >= 5.0 && t < 8.3) {
      const p = ((t - 5.0) / 1.65) % 1;
      scanWave.scale.setScalar(1.1 + p * 5.0);
      scanWaveMat.color.copy(COLORS.red).lerp(COLORS.orange, 0.28);
      scanWaveMat.opacity = (1 - p) * 0.45 * resetFade;
    } else if (t >= 8.0 && t < 10.4) {
      const p = ((t - 8.0) / 1.2) % 1;
      scanWave.scale.setScalar(1.0 + p * 3.8);
      scanWaveMat.color.copy(COLORS.cyan);
      scanWaveMat.opacity = (1 - p) * 0.5;
    } else {
      scanWaveMat.opacity = 0;
    }

    // Core gyroscope & vertical laser scan ring (Scene 4 focus)
    gyroMat1.opacity = 0.28 + anaIn * 0.68 + alertIn * 0.22;
    gyroMat2.opacity = 0.16 + anaIn * 0.56;
    gyroMat1.color.copy(COLORS.cyan).lerp(COLORS.orange, alertIn * 0.45);
    scanRingMat.opacity = anaIn * 0.88;
    vaultScanRing.position.y = 0.32 + (0.5 + 0.5 * Math.sin(t * 4.8)) * 1.55;
    if (!reducedMotion) {
      const mult = 1 + anaIn * 3.2;
      gyro1.rotation.z += dt * 0.55 * mult;
      gyro2.rotation.y -= dt * 0.44 * mult;
      gyro2.rotation.z += dt * 0.24 * mult;
    }

    // Advance normal cyan packets along grounded fiber cables
    for (let i = 0; i < normalPacketCount; i++) {
      const p = normPacketState[i];
      if (!reducedMotion) {
        p.t += dt * p.speed * p.dir;
        if (p.t > 1) p.t -= 1;
        if (p.t < 0) p.t += 1;
      }
      normalCurves[p.edgeIdx].getPointAt(p.t, tmpVec);
      normPacketPos[i * 3] = tmpVec.x;
      normPacketPos[i * 3 + 1] = tmpVec.y;
      normPacketPos[i * 3 + 2] = tmpVec.z;
    }
    normPacketAttr.needsUpdate = true;

    // Advance directional chevron cones along elevated threat conduits
    const showArrows = Math.max(susIn, latIn) * resetFade;
    arrowMat.opacity = showArrows;
    arrowMat.color.setHex(0xffd166).lerp(COLORS.orange, latIn * 0.35);
    const activeEdges = t < 5.0 ? 2 : threatCurves.length;
    for (let i = 0; i < arrowMeshes.length; i++) {
      const st = arrowState[i];
      const m = arrowMeshes[i];
      if (!reducedMotion) {
        st.t = (st.t + dt * st.speed) % 1;
      }
      const isVisible = showArrows > 0.08 && st.edgeIdx < activeEdges;
      m.visible = isVisible;
      if (isVisible) {
        const curve = threatCurves[st.edgeIdx];
        curve.getPointAt(st.t, tmpVec);
        const ahead = Math.min(0.999, st.t + 0.025);
        curve.getPointAt(ahead, tmpTarget);
        m.position.copy(tmpVec);
        m.lookAt(tmpTarget);
      }
    }

    // Smooth cinematic camera choreography per scene + pointer parallax
    if (!reducedMotion) {
      const baseAngle = Math.sin(t * ((Math.PI * 2) / LOOP_DURATION)) * 0.16;
      const focusSus = susIn * (1 - latIn * 0.65);
      const focusCore = anaIn;

      desiredCamPos.set(
        baseCamPos.x - focusSus * 1.15 + Math.sin(baseAngle) * 1.2 + pointerX * 0.65,
        baseCamPos.y + latIn * 0.7 - focusCore * 0.35 - pointerY * 0.35,
        baseCamPos.z - focusCore * 1.5 - focusSus * 0.75 + latIn * 0.5
      );
      desiredLook.set(
        baseLookAt.x - focusSus * 0.85,
        baseLookAt.y + focusCore * 0.25,
        baseLookAt.z + focusSus * 0.45
      );
      camera.position.lerp(desiredCamPos, 0.055);
      camera.lookAt(desiredLook);
    } else {
      camera.position.set(-0.4, 5.4, isMobile ? 15.2 : 12.8);
      camera.lookAt(0, isMobile ? -0.9 : -0.95, 0.1);
    }

    const phase = getPhaseInfo(t);
    const progress = t / LOOP_DURATION;
    if (phase.index !== lastPhaseIdx || Math.abs(progress - lastProgressEmit) > 0.015) {
      lastPhaseIdx = phase.index;
      lastProgressEmit = progress;
      options.onPhaseChange?.({ ...phase, progress });
    }
  }

  applySceneState(cycleTime, 0);
  renderer.render(scene, camera);

  const animate = (now: number) => {
    if (disposed) return;
    rafId = requestAnimationFrame(animate);
    if (tabHidden) return;

    const dt = Math.min(0.05, (now - lastNow) / 1000);
    lastNow = now;
    if (!reducedMotion) {
      cycleTime = (cycleTime + dt) % LOOP_DURATION;
    }
    applySceneState(cycleTime, dt);
    renderer.render(scene, camera);
  };

  if (!reducedMotion) {
    rafId = requestAnimationFrame(animate);
  }

  return {
    setPhaseTime(seconds: number): void {
      cycleTime = ((seconds % LOOP_DURATION) + LOOP_DURATION) % LOOP_DURATION;
      applySceneState(cycleTime, 0);
      renderer.render(scene, camera);
    },
    dispose(): void {
      disposed = true;
      cancelAnimationFrame(rafId);
      resizeObserver.disconnect();
      document.removeEventListener('visibilitychange', onVisibility);
      container.removeEventListener('pointermove', onPointerMove);
      renderer.domElement.removeEventListener('webglcontextlost', onLost);
      for (const d of disposables) d.dispose();
      renderer.dispose();
      container.innerHTML = '';
    },
  };
}
