import * as THREE from 'three';
import { OrbitControls } from 'three/examples/jsm/controls/OrbitControls.js';
import {
  DisposableScene,
  createGlowSpriteTexture,
  getClampedPixelRatio,
} from './webgl-utils';

export type TopologyHostRole = 'hub' | 'suspicious' | 'internal' | 'external';
export type TopologyLabelMode = 'smart' | 'all' | 'off';

export interface TopologyNodeData {
  id: string;
  role: TopologyHostRole;
  isSuspicious: boolean;
  isInternal: boolean;
  isSource: boolean;
  degree: number;
  inbound: number;
  outbound: number;
  totalFlows: number;
  suspiciousFlows: number;
  riskScore: number;
  riskLevel: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  ports: number[];
  protocols: string[];
  baselineSource?: string;
  baselineConfidence?: string;
  newDestinationCount?: number;
  reasons?: string[];
  partners: Array<{ ip: string; direction: 'in' | 'out' | 'both'; flows: number; suspicious: number; riskLevel: string }>;
}

export interface TopologyEdgeData {
  id: string;
  source: string;
  target: string;
  flows: number;
  suspiciousFlows: number;
  riskScore: number;
  riskLevel: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  isSuspicious: boolean;
  isInternal: boolean;
  ports: number[];
  protocols: string[];
}

export interface TopologyHoverInfo {
  node: TopologyNodeData;
  x: number;
  y: number;
}

export interface TopologySceneHandle extends DisposableScene {
  updateSelection(selectedId: string | null): void;
  setLabelMode(mode: TopologyLabelMode): void;
  setAutoRotate(enabled: boolean): void;
  fitGraph(): void;
  resetView(): void;
  focusNode(nodeId: string): void;
}

interface NodeVisual {
  data: TopologyNodeData;
  pos: THREE.Vector3;
  radius: number;
  mesh: THREE.Mesh;
  material: THREE.MeshStandardMaterial;
  haloRing: THREE.Mesh;
  haloMat: THREE.MeshBasicMaterial;
  labelSprite: THREE.Sprite;
  labelMat: THREE.SpriteMaterial;
  baseColor: THREE.Color;
  isHighDegree: boolean;
}

interface EdgeVisual {
  data: TopologyEdgeData;
  curve: THREE.QuadraticBezierCurve3;
  line: THREE.Line;
  lineMat: THREE.LineBasicMaterial;
  arrow: THREE.Mesh;
  arrowMat: THREE.MeshBasicMaterial;
  baseColor: THREE.Color;
  baseOpacity: number;
  pulseT: number;
  pulseSpeed: number;
  showPulse: boolean;
}

const ROLE_COLORS: Record<TopologyHostRole, number> = {
  hub: 0x38f2d8,        // Vibrant teal/cyan core servers & high-degree hubs
  suspicious: 0xff5f7e, // Bright coral/red suspicious hosts
  internal: 0x4cc9ff,   // Luminous electric blue normal internal hosts
  external: 0x4ade80,   // Bright mint green external endpoints
};

function makeSeededRandom(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state * 1664525 + 1013904223) >>> 0;
    return state / 0xffffffff;
  };
}

function hashString(str: string): number {
  let h = 2166136261;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

function createLabelSprite(text: string, accentHex: string): { sprite: THREE.Sprite; material: THREE.SpriteMaterial; texture: THREE.CanvasTexture } {
  const canvas = document.createElement('canvas');
  const ctx = canvas.getContext('2d')!;
  const font = '600 22px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace';
  ctx.font = font;
  const padX = 14;
  const metrics = ctx.measureText(text);
  canvas.width = Math.ceil(metrics.width + padX * 2);
  canvas.height = 38;

  ctx.font = font;
  ctx.fillStyle = 'rgba(5, 12, 24, 0.86)';
  ctx.strokeStyle = accentHex;
  ctx.lineWidth = 2;
  const r = 8;
  ctx.beginPath();
  ctx.moveTo(r, 1);
  ctx.lineTo(canvas.width - r, 1);
  ctx.quadraticCurveTo(canvas.width - 1, 1, canvas.width - 1, r);
  ctx.lineTo(canvas.width - 1, canvas.height - r);
  ctx.quadraticCurveTo(canvas.width - 1, canvas.height - 1, canvas.width - r, canvas.height - 1);
  ctx.lineTo(r, canvas.height - 1);
  ctx.quadraticCurveTo(1, canvas.height - 1, 1, canvas.height - r);
  ctx.lineTo(1, r);
  ctx.quadraticCurveTo(1, 1, r, 1);
  ctx.closePath();
  ctx.fill();
  ctx.stroke();

  ctx.fillStyle = '#ffffff';
  ctx.textAlign = 'center';
  ctx.textBaseline = 'middle';
  ctx.fillText(text, canvas.width / 2, canvas.height / 2 + 1);

  const texture = new THREE.CanvasTexture(canvas);
  texture.minFilter = THREE.LinearFilter;
  texture.magFilter = THREE.LinearFilter;
  const material = new THREE.SpriteMaterial({
    map: texture,
    transparent: true,
    depthTest: false,
    depthWrite: false,
  });
  const sprite = new THREE.Sprite(material);
  const aspect = canvas.width / canvas.height;
  sprite.scale.set(aspect * 1.9, 1.9, 1);
  sprite.renderOrder = 20;
  return { sprite, material, texture };
}

function compute3DForceLayout(nodes: TopologyNodeData[], edges: TopologyEdgeData[]): Map<string, THREE.Vector3> {
  const positions = new Map<string, THREE.Vector3>();
  const velocities = new Map<string, THREE.Vector3>();
  const n = nodes.length;
  if (n === 0) return positions;

  // Deterministic initial placement on role-based concentric 3D shells
  nodes.forEach((node, idx) => {
    const rng = makeSeededRandom(hashString(node.id) + idx * 97);
    const phi = Math.acos(1 - (2 * (idx + 0.5)) / Math.max(1, n));
    const theta = Math.PI * (1 + Math.sqrt(5)) * idx + (rng() - 0.5) * 0.4;
    let baseRadius = 18;
    if (node.role === 'hub') baseRadius = 5.5 + rng() * 4.0;
    else if (node.role === 'suspicious') baseRadius = 16.0 + rng() * 7.5;
    else if (node.role === 'internal') baseRadius = 19.0 + rng() * 6.5;
    else baseRadius = 28.0 + rng() * 8.0;

    positions.set(
      node.id,
      new THREE.Vector3(
        baseRadius * Math.sin(phi) * Math.cos(theta),
        baseRadius * Math.cos(phi) * 0.65,
        baseRadius * Math.sin(phi) * Math.sin(theta)
      )
    );
    velocities.set(node.id, new THREE.Vector3());
  });

  if (n === 1) {
    positions.get(nodes[0].id)!.set(0, 0, 0);
    return positions;
  }

  // Build index lookup for fast simulation
  const posArr = nodes.map(nd => positions.get(nd.id)!);
  const velArr = nodes.map(nd => velocities.get(nd.id)!);
  const idToIdx = new Map(nodes.map((nd, i) => [nd.id, i]));
  const edgePairs: Array<[number, number, number]> = [];
  for (const e of edges) {
    const si = idToIdx.get(e.source);
    const ti = idToIdx.get(e.target);
    if (si !== undefined && ti !== undefined && si !== ti) {
      edgePairs.push([si, ti, e.isSuspicious ? 13.5 : 16.5]);
    }
  }

  const delta = new THREE.Vector3();
  const iterations = Math.min(220, Math.max(100, Math.floor(3800 / Math.sqrt(n))));
  const repulsion = n > 80 ? 220 : 280;
  const damping = 0.82;
  const maxStep = 2.2;

  for (let iter = 0; iter < iterations; iter++) {
    const cooling = 1 - iter / iterations;

    // Pairwise 3D Coulomb repulsion
    for (let i = 0; i < n; i++) {
      for (let j = i + 1; j < n; j++) {
        delta.subVectors(posArr[i], posArr[j]);
        const distSq = Math.max(delta.lengthSq(), 0.35);
        const dist = Math.sqrt(distSq);
        const force = (repulsion / distSq) * (0.55 + 0.45 * cooling);
        delta.multiplyScalar(force / dist);
        velArr[i].add(delta);
        velArr[j].sub(delta);
      }
    }

    // Spring attraction along edges
    for (const [si, ti, restLen] of edgePairs) {
      delta.subVectors(posArr[ti], posArr[si]);
      const dist = Math.max(delta.length(), 0.1);
      const force = (dist - restLen) * 0.032;
      delta.multiplyScalar(force / dist);
      velArr[si].add(delta);
      velArr[ti].sub(delta);
    }

    // Gentle role-shell radial gravity keeps core hubs centered and external endpoints outer
    for (let i = 0; i < n; i++) {
      const node = nodes[i];
      const p = posArr[i];
      const r = Math.max(p.length(), 0.01);
      const targetR = node.role === 'hub' ? 6.5 : node.role === 'suspicious' ? 19.5 : node.role === 'internal' ? 21.5 : 30.0;
      const radialPull = (targetR - r) * 0.018;
      velArr[i].addScaledVector(p, radialPull / r);
      // Slight vertical flattening gives a cinematic SOC tactical overview perspective
      velArr[i].y -= p.y * 0.012;

      velArr[i].multiplyScalar(damping);
      const speed = velArr[i].length();
      if (speed > maxStep) {
        velArr[i].multiplyScalar(maxStep / speed);
      }
      p.add(velArr[i]);
    }
  }

  // Re-center whole network around origin
  const centroid = new THREE.Vector3();
  for (const p of posArr) centroid.add(p);
  centroid.divideScalar(n);
  for (const p of posArr) p.sub(centroid);

  return positions;
}

export function mountCsvTopology3DScene(
  container: HTMLElement,
  nodes: TopologyNodeData[],
  edges: TopologyEdgeData[],
  callbacks: {
    onSelect: (nodeId: string | null) => void;
    onHover: (info: TopologyHoverInfo | null) => void;
    reducedMotion?: boolean;
  }
): TopologySceneHandle {
  const width = Math.max(300, container.clientWidth);
  const height = Math.max(300, container.clientHeight);
  const reducedMotion = Boolean(callbacks.reducedMotion);

  const renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true, powerPreference: 'high-performance' });
  renderer.setPixelRatio(getClampedPixelRatio(1.75));
  renderer.setSize(width, height);
  renderer.outputColorSpace = THREE.SRGBColorSpace;
  renderer.toneMapping = THREE.ACESFilmicToneMapping;
  renderer.toneMappingExposure = 1.25;
  container.innerHTML = '';
  container.appendChild(renderer.domElement);

  const scene = new THREE.Scene();
  // Very light atmospheric fog so nodes/edges stay bright across all zoom distances
  scene.fog = new THREE.FogExp2(0x0a162b, 0.0028);

  const camera = new THREE.PerspectiveCamera(46, width / height, 0.5, 450);
  const defaultCameraPos = new THREE.Vector3(0, 26, 62);
  camera.position.copy(defaultCameraPos);

  const controls = new OrbitControls(camera, renderer.domElement);
  controls.enableDamping = true;
  controls.dampingFactor = 0.07;
  controls.minDistance = 8;
  controls.maxDistance = 180;
  controls.autoRotate = false;
  controls.autoRotateSpeed = 0.55;
  controls.target.set(0, 0, 0);

  // High-clarity SOC lighting rig (even illumination from all orbit angles)
  const ambientLight = new THREE.AmbientLight(0xdbeafe, 1.45);
  scene.add(ambientLight);
  const hemiLight = new THREE.HemisphereLight(0xe0f2fe, 0x1e3a5f, 0.9);
  scene.add(hemiLight);
  const keyLight = new THREE.DirectionalLight(0xffffff, 2.2);
  keyLight.position.set(36, 48, 42);
  scene.add(keyLight);
  const rimLight = new THREE.DirectionalLight(0x5eead4, 1.35);
  rimLight.position.set(-40, 12, -32);
  scene.add(rimLight);
  const alertLight = new THREE.PointLight(0xff6b8a, 1.4, 120);
  alertLight.position.set(0, 12, 0);
  scene.add(alertLight);

  // Static subtle tactical floor grid for spatial depth reference (no animation, no floating bubbles)
  const grid = new THREE.GridHelper(110, 22, 0x2b507d, 0x162d4d);
  grid.position.y = -24;
  (grid.material as THREE.Material).transparent = true;
  (grid.material as THREE.Material).opacity = 0.45;
  scene.add(grid);

  const layout = compute3DForceLayout(nodes, edges);
  const maxDegree = Math.max(1, ...nodes.map(nd => nd.degree));
  const maxFlows = Math.max(1, ...edges.map(e => e.flows));

  const disposables: Array<{ dispose(): void }> = [];
  const nodeVisuals = new Map<string, NodeVisual>();
  const pickTargets: THREE.Mesh[] = [];
  const adjacency = new Map<string, Set<string>>();
  for (const nd of nodes) adjacency.set(nd.id, new Set());

  const sphereGeo = new THREE.SphereGeometry(1, 24, 24);
  const ringGeo = new THREE.RingGeometry(1.22, 1.48, 32);
  const coneGeo = new THREE.ConeGeometry(0.32, 0.92, 10);
  coneGeo.rotateX(Math.PI / 2); // Align cone tip along +Z so lookAt() points toward target
  disposables.push(sphereGeo, ringGeo, coneGeo);

  // Build host node spheres
  const highDegreeCutoff = Math.max(3, Math.floor(maxDegree * 0.55));
  for (const nd of nodes) {
    const pos = layout.get(nd.id) || new THREE.Vector3();
    const degreeRatio = nd.degree / maxDegree;
    const radius = nd.role === 'hub' ? 1.5 + degreeRatio * 1.1 : 0.82 + degreeRatio * 0.88;
    const hex = nd.riskLevel === 'CRITICAL' ? 0xff3b5c : ROLE_COLORS[nd.role];
    const baseColor = new THREE.Color(hex);

    const material = new THREE.MeshStandardMaterial({
      color: baseColor,
      emissive: baseColor,
      emissiveIntensity: nd.role === 'hub' ? 0.62 : nd.isSuspicious ? 0.68 : 0.52,
      roughness: 0.2,
      metalness: 0.12,
      transparent: true,
      opacity: 1.0,
    });
    const mesh = new THREE.Mesh(sphereGeo, material);
    mesh.position.copy(pos);
    mesh.scale.setScalar(radius);
    mesh.userData['nodeId'] = nd.id;
    scene.add(mesh);
    pickTargets.push(mesh);

    const haloMat = new THREE.MeshBasicMaterial({
      color: baseColor,
      side: THREE.DoubleSide,
      transparent: true,
      opacity: 0.0,
      depthWrite: false,
    });
    const haloRing = new THREE.Mesh(ringGeo, haloMat);
    haloRing.position.copy(pos);
    haloRing.scale.setScalar(radius * 1.15);
    scene.add(haloRing);

    const accentHex = nd.isSuspicious ? '#fb7185' : nd.role === 'hub' ? '#2dd4bf' : '#38bdf8';
    const { sprite: labelSprite, material: labelMat, texture } = createLabelSprite(nd.id, accentHex);
    labelSprite.position.set(pos.x, pos.y + radius + 1.35, pos.z);
    scene.add(labelSprite);
    disposables.push(material, haloMat, labelMat, texture);

    nodeVisuals.set(nd.id, {
      data: nd,
      pos,
      radius,
      mesh,
      material,
      haloRing,
      haloMat,
      labelSprite,
      labelMat,
      baseColor,
      isHighDegree: nd.role === 'hub' || nd.degree >= highDegreeCutoff,
    });
  }

  // Build curved directed edges + arrowhead cones
  const edgeVisuals: EdgeVisual[] = [];
  const edgeKeySet = new Set(edges.map(e => `${e.source}->${e.target}`));
  const pulsePositions: number[] = [];
  const pulseColors: number[] = [];

  edges.forEach((e, idx) => {
    const src = nodeVisuals.get(e.source);
    const dst = nodeVisuals.get(e.target);
    if (!src || !dst) return;

    adjacency.get(e.source)?.add(e.target);
    adjacency.get(e.target)?.add(e.source);

    const dir = new THREE.Vector3().subVectors(dst.pos, src.pos);
    const len = Math.max(dir.length(), 0.01);
    const hasReverse = edgeKeySet.has(`${e.target}->${e.source}`);
    // Subtle perpendicular curvature separates opposing A->B and B->A edges clearly
    const perp = new THREE.Vector3().crossVectors(dir, new THREE.Vector3(0, 1, 0));
    if (perp.lengthSq() < 0.01) perp.set(1, 0, 0);
    perp.normalize();
    const curveOffset = hasReverse ? Math.min(4.2, len * 0.18) : Math.min(2.2, len * 0.09);
    const mid = new THREE.Vector3()
      .addVectors(src.pos, dst.pos)
      .multiplyScalar(0.5)
      .addScaledVector(perp, curveOffset)
      .add(new THREE.Vector3(0, hasReverse ? 0.6 : 0.25, 0));

    const curve = new THREE.QuadraticBezierCurve3(src.pos, mid, dst.pos);
    const points = curve.getPoints(18);
    const lineGeo = new THREE.BufferGeometry().setFromPoints(points);

    const flowRatio = e.flows / maxFlows;
    const baseHex = e.isSuspicious ? 0xff5f7e : e.isInternal ? 0x4cc9ff : 0x38f2d8;
    const baseColor = new THREE.Color(baseHex);
    const baseOpacity = e.isSuspicious
      ? 0.62 + flowRatio * 0.30
      : 0.30 + flowRatio * 0.28;

    const lineMat = new THREE.LineBasicMaterial({
      color: baseColor,
      transparent: true,
      opacity: baseOpacity,
      depthWrite: false,
    });
    const line = new THREE.Line(lineGeo, lineMat);
    scene.add(line);

    // Position arrowhead cone right outside destination sphere surface
    const tipT = Math.max(0.25, 1 - (dst.radius + 0.52) / len);
    const tipPos = curve.getPointAt(tipT);
    const aheadPos = curve.getPointAt(Math.min(1, tipT + 0.04));
    const arrowMat = new THREE.MeshBasicMaterial({
      color: baseColor,
      transparent: true,
      opacity: Math.min(1.0, baseOpacity + 0.28),
      depthWrite: false,
    });
    const arrow = new THREE.Mesh(coneGeo, arrowMat);
    arrow.position.copy(tipPos);
    arrow.lookAt(aheadPos);
    scene.add(arrow);
    disposables.push(lineGeo, lineMat, arrowMat);

    // Directional flow pulse strictly bound to suspicious/high-traffic edges (zero random bubbles)
    const showPulse = !reducedMotion && (e.isSuspicious || flowRatio >= 0.45) && edgeVisuals.length < 180;
    if (showPulse) {
      pulsePositions.push(src.pos.x, src.pos.y, src.pos.z);
      pulseColors.push(baseColor.r, baseColor.g, baseColor.b);
    }

    edgeVisuals.push({
      data: e,
      curve,
      line,
      lineMat,
      arrow,
      arrowMat,
      baseColor,
      baseOpacity,
      pulseT: (idx * 0.17) % 1,
      pulseSpeed: e.isSuspicious ? 0.24 : 0.14,
      showPulse,
    });
  });

  // Single Points draw call for directional flow beads along active edges
  let pulseGeo: THREE.BufferGeometry | null = null;
  let pulsePoints: THREE.Points | null = null;
  let pulseTex: THREE.CanvasTexture | null = null;
  const activePulseEdges = edgeVisuals.filter(ev => ev.showPulse);
  if (activePulseEdges.length > 0) {
    pulseGeo = new THREE.BufferGeometry();
    pulseGeo.setAttribute('position', new THREE.Float32BufferAttribute(pulsePositions, 3));
    pulseGeo.setAttribute('color', new THREE.Float32BufferAttribute(pulseColors, 3));
    pulseTex = createGlowSpriteTexture();
    const pulseMat = new THREE.PointsMaterial({
      size: 1.45,
      map: pulseTex,
      vertexColors: true,
      transparent: true,
      opacity: 1.0,
      depthWrite: false,
      blending: THREE.AdditiveBlending,
    });
    pulsePoints = new THREE.Points(pulseGeo, pulseMat);
    scene.add(pulsePoints);
    disposables.push(pulseGeo, pulseMat, pulseTex);
  }

  // Fit camera bounds neatly to graph extent
  const box = new THREE.Box3();
  for (const nv of nodeVisuals.values()) box.expandByPoint(nv.pos);
  const sphere = new THREE.Sphere();
  if (!box.isEmpty()) {
    box.getBoundingSphere(sphere);
  } else {
    sphere.set(new THREE.Vector3(), 25);
  }
  const fitDistance = Math.max(26, Math.min(130, (sphere.radius / Math.sin(THREE.MathUtils.degToRad(camera.fov * 0.5))) * 1.15));
  defaultCameraPos.set(0, fitDistance * 0.36, fitDistance * 0.95);
  camera.position.copy(defaultCameraPos);
  controls.update();

  // State for Focus + Context interaction & smooth camera fly-to
  let selectedId: string | null = null;
  let hoveredId: string | null = null;
  let labelMode: TopologyLabelMode = 'smart';
  let animTargetPos: THREE.Vector3 | null = null;
  let animTargetLook: THREE.Vector3 | null = null;

  function applyHighlightState(): void {
    const focusId = selectedId ?? hoveredId;
    const neighbors = focusId ? adjacency.get(focusId) ?? new Set<string>() : null;

    for (const [id, nv] of nodeVisuals.entries()) {
      const isFocused = id === focusId;
      const isNeighbor = neighbors ? neighbors.has(id) : false;

      if (!focusId) {
        nv.material.opacity = 1.0;
        nv.material.emissiveIntensity = nv.data.role === 'hub' ? 0.62 : nv.data.isSuspicious ? 0.68 : 0.52;
        nv.haloMat.opacity = 0.0;
      } else if (isFocused) {
        nv.material.opacity = 1.0;
        nv.material.emissiveIntensity = 1.2;
        nv.haloMat.opacity = 0.98;
      } else if (isNeighbor) {
        nv.material.opacity = 1.0;
        nv.material.emissiveIntensity = 0.78;
        nv.haloMat.opacity = 0.45;
      } else {
        nv.material.opacity = 0.22;
        nv.material.emissiveIntensity = 0.08;
        nv.haloMat.opacity = 0.0;
      }

      // Label visibility policy (never cluttering the viewport with overlapping IPs)
      let showLabel = false;
      if (labelMode === 'all') {
        showLabel = !focusId || isFocused || isNeighbor;
      } else if (labelMode === 'smart') {
        showLabel = focusId ? isFocused || isNeighbor : nv.isHighDegree || (nodes.length <= 28 && nv.data.isSuspicious);
      }
      nv.labelSprite.visible = showLabel;
      nv.labelMat.opacity = isFocused ? 1.0 : isNeighbor ? 0.98 : 0.92;
    }

    for (const ev of edgeVisuals) {
      if (!focusId) {
        ev.lineMat.opacity = ev.baseOpacity;
        ev.arrowMat.opacity = Math.min(1.0, ev.baseOpacity + 0.28);
      } else {
        const connected = ev.data.source === focusId || ev.data.target === focusId;
        ev.lineMat.opacity = connected ? 1.0 : 0.07;
        ev.arrowMat.opacity = connected ? 1.0 : 0.07;
      }
    }
  }

  applyHighlightState();

  function flyTo(targetLook: THREE.Vector3, targetPos: THREE.Vector3): void {
    animTargetLook = targetLook.clone();
    animTargetPos = targetPos.clone();
  }

  // Pointer hover + click raycasting (distinguish click from orbit drag!)
  const raycaster = new THREE.Raycaster();
  const pointer = new THREE.Vector2();
  let pointerDownX = 0;
  let pointerDownY = 0;

  function pickNode(clientX: number, clientY: number): NodeVisual | null {
    const rect = renderer.domElement.getBoundingClientRect();
    pointer.x = ((clientX - rect.left) / rect.width) * 2 - 1;
    pointer.y = -((clientY - rect.top) / rect.height) * 2 + 1;
    raycaster.setFromCamera(pointer, camera);
    const hits = raycaster.intersectObjects(pickTargets, false);
    if (!hits.length) return null;
    const id = hits[0].object.userData['nodeId'] as string;
    return nodeVisuals.get(id) ?? null;
  }

  const onPointerMove = (evt: PointerEvent) => {
    const hit = pickNode(evt.clientX, evt.clientY);
    const nextHoverId = hit ? hit.data.id : null;
    renderer.domElement.style.cursor = hit ? 'pointer' : 'grab';
    if (nextHoverId !== hoveredId) {
      hoveredId = nextHoverId;
      applyHighlightState();
    }
    if (hit) {
      const rect = renderer.domElement.getBoundingClientRect();
      callbacks.onHover({
        node: hit.data,
        x: evt.clientX - rect.left,
        y: evt.clientY - rect.top,
      });
    } else {
      callbacks.onHover(null);
    }
  };

  const onPointerDown = (evt: PointerEvent) => {
    pointerDownX = evt.clientX;
    pointerDownY = evt.clientY;
    animTargetPos = null;
    animTargetLook = null;
  };

  const onPointerUp = (evt: PointerEvent) => {
    const moved = Math.hypot(evt.clientX - pointerDownX, evt.clientY - pointerDownY);
    if (moved > 5) return; // User was orbiting/panning, not clicking a node
    const hit = pickNode(evt.clientX, evt.clientY);
    const nextId = hit ? hit.data.id : null;
    selectedId = nextId;
    applyHighlightState();
    callbacks.onSelect(nextId);
  };

  const onPointerLeave = () => {
    if (hoveredId !== null) {
      hoveredId = null;
      applyHighlightState();
    }
    callbacks.onHover(null);
  };

  renderer.domElement.addEventListener('pointermove', onPointerMove);
  renderer.domElement.addEventListener('pointerdown', onPointerDown);
  renderer.domElement.addEventListener('pointerup', onPointerUp);
  renderer.domElement.addEventListener('pointerleave', onPointerLeave);

  const resizeObserver = new ResizeObserver(() => {
    const w = Math.max(300, container.clientWidth);
    const h = Math.max(300, container.clientHeight);
    camera.aspect = w / h;
    camera.updateProjectionMatrix();
    renderer.setSize(w, h);
  });
  resizeObserver.observe(container);

  // Render loop
  let rafId = 0;
  let disposed = false;
  let lastTime = performance.now();
  const tempPos = new THREE.Vector3();

  const animate = (now: number) => {
    if (disposed) return;
    rafId = requestAnimationFrame(animate);
    const dt = Math.min(0.05, (now - lastTime) / 1000);
    lastTime = now;

    if (animTargetPos && animTargetLook) {
      camera.position.lerp(animTargetPos, 0.12);
      controls.target.lerp(animTargetLook, 0.12);
      if (camera.position.distanceTo(animTargetPos) < 0.2 && controls.target.distanceTo(animTargetLook) < 0.2) {
        animTargetPos = null;
        animTargetLook = null;
      }
    }

    // Billboard selection rings gently toward camera
    for (const nv of nodeVisuals.values()) {
      if (nv.haloMat.opacity > 0.01) {
        nv.haloRing.lookAt(camera.position);
      }
    }

    // Advance directional flow beads along their exact edge curves
    if (pulseGeo && activePulseEdges.length > 0) {
      const posAttr = pulseGeo.getAttribute('position') as THREE.BufferAttribute;
      const focusId = selectedId ?? hoveredId;
      for (let i = 0; i < activePulseEdges.length; i++) {
        const ev = activePulseEdges[i];
        ev.pulseT = (ev.pulseT + dt * ev.pulseSpeed) % 1;
        const hiddenByFocus = focusId && ev.data.source !== focusId && ev.data.target !== focusId;
        if (hiddenByFocus) {
          posAttr.setXYZ(i, 9999, 9999, 9999);
        } else {
          ev.curve.getPointAt(ev.pulseT, tempPos);
          posAttr.setXYZ(i, tempPos.x, tempPos.y, tempPos.z);
        }
      }
      posAttr.needsUpdate = true;
    }

    controls.update();
    renderer.render(scene, camera);
  };
  rafId = requestAnimationFrame(animate);

  return {
    updateSelection(nextId: string | null): void {
      selectedId = nextId;
      applyHighlightState();
    },
    setLabelMode(mode: TopologyLabelMode): void {
      labelMode = mode;
      applyHighlightState();
    },
    setAutoRotate(enabled: boolean): void {
      controls.autoRotate = enabled && !reducedMotion;
    },
    fitGraph(): void {
      flyTo(new THREE.Vector3(0, 0, 0), defaultCameraPos);
    },
    resetView(): void {
      selectedId = null;
      applyHighlightState();
      flyTo(new THREE.Vector3(0, 0, 0), defaultCameraPos);
    },
    focusNode(nodeId: string): void {
      const nv = nodeVisuals.get(nodeId);
      if (!nv) return;
      const dir = camera.position.clone().sub(controls.target).normalize();
      if (dir.lengthSq() < 0.01) dir.set(0, 0.35, 0.94);
      const offset = dir.multiplyScalar(Math.max(14, nv.radius * 10));
      flyTo(nv.pos, nv.pos.clone().add(offset));
    },
    dispose(): void {
      disposed = true;
      cancelAnimationFrame(rafId);
      resizeObserver.disconnect();
      renderer.domElement.removeEventListener('pointermove', onPointerMove);
      renderer.domElement.removeEventListener('pointerdown', onPointerDown);
      renderer.domElement.removeEventListener('pointerup', onPointerUp);
      renderer.domElement.removeEventListener('pointerleave', onPointerLeave);
      controls.dispose();
      for (const item of disposables) item.dispose();
      renderer.dispose();
      container.innerHTML = '';
    },
  };
}
