import * as THREE from 'three';
import { DisposableScene, createGlowSpriteTexture, getClampedPixelRatio } from './webgl-utils';

interface FlowArc {
  curve: THREE.QuadraticBezierCurve3;
  suspicious: boolean;
  speed: number;
  phase: number;
  particleIndex: number;
}

/**
 * Procedural 3D cybersecurity digital city with glowing fiber grid,
 * elevated telemetry nodes, normal electric-blue flows, and crimson
 * lateral-movement threat vectors.
 */
export function mountCyberCityScene(
  container: HTMLElement,
  options: { reducedMotion?: boolean } = {}
): DisposableScene {
  const reducedMotion = Boolean(options.reducedMotion);
  const width = container.clientWidth || window.innerWidth;
  const height = container.clientHeight || window.innerHeight;
  const isCompact = width < 768;

  const scene = new THREE.Scene();
  scene.background = new THREE.Color(0x020611);
  scene.fog = new THREE.FogExp2(0x030a1c, 0.0155);

  const aspect = width / height;
  const baseRadius = aspect < 0.8 ? 58 : 44;
  const camera = new THREE.PerspectiveCamera(48, aspect, 0.1, 220);
  camera.position.set(0, 19, baseRadius);
  camera.lookAt(0, 5, -4);

  const renderer = new THREE.WebGLRenderer({
    antialias: !isCompact,
    powerPreference: 'high-performance',
    alpha: false,
  });
  renderer.setPixelRatio(getClampedPixelRatio(isCompact ? 1.25 : 1.75));
  renderer.setSize(width, height);
  renderer.toneMapping = THREE.ACESFilmicToneMapping;
  renderer.toneMappingExposure = 1.15;
  renderer.domElement.setAttribute('aria-hidden', 'true');
  renderer.domElement.style.display = 'block';
  renderer.domElement.style.width = '100%';
  renderer.domElement.style.height = '100%';
  container.appendChild(renderer.domElement);

  // Lighting
  const ambient = new THREE.AmbientLight(0x1e3a6e, 1.5);
  scene.add(ambient);

  const hemi = new THREE.HemisphereLight(0x38bdf8, 0x050814, 1.35);
  scene.add(hemi);

  const cyanLight = new THREE.PointLight(0x00e5ff, 125, 110, 1.35);
  cyanLight.position.set(-18, 22, 16);
  scene.add(cyanLight);

  const blueLight = new THREE.PointLight(0x2563eb, 130, 120, 1.35);
  blueLight.position.set(24, 18, -12);
  scene.add(blueLight);

  const threatLight = new THREE.PointLight(0xff3355, 85, 70, 1.45);
  threatLight.position.set(6, 10, 4);
  scene.add(threatLight);

  const glowTexture = createGlowSpriteTexture();

  const world = new THREE.Group();
  scene.add(world);

  // Deterministic PRNG so the skyline composition is curated and consistent.
  let seed = 133742;
  const rand = (): number => {
    seed = (seed * 1664525 + 1013904223) >>> 0;
    return seed / 4294967296;
  };

  // Floor plane + glowing digital city grid
  const floorGeo = new THREE.PlaneGeometry(180, 180);
  const floorMat = new THREE.MeshStandardMaterial({
    color: 0x030816,
    metalness: 0.78,
    roughness: 0.35,
  });
  const floor = new THREE.Mesh(floorGeo, floorMat);
  floor.rotation.x = -Math.PI / 2;
  floor.position.y = -0.15;
  world.add(floor);

  const gridMain = new THREE.GridHelper(130, 52, 0x0ea5e9, 0x0b2242);
  (gridMain.material as THREE.Material).transparent = true;
  (gridMain.material as THREE.Material).opacity = 0.32;
  world.add(gridMain);

  // Radar horizon rings on the ground plane
  const radarRings: THREE.Mesh[] = [];
  for (let i = 0; i < 3; i++) {
    const ringGeo = new THREE.RingGeometry(11 + i * 9, 11.18 + i * 9, 96);
    const ringMat = new THREE.MeshBasicMaterial({
      color: i === 1 ? 0x00e5ff : 0x1d4ed8,
      transparent: true,
      opacity: 0.24 - i * 0.05,
      side: THREE.DoubleSide,
    });
    const ring = new THREE.Mesh(ringGeo, ringMat);
    ring.rotation.x = -Math.PI / 2;
    ring.position.y = 0.04;
    world.add(ring);
    radarRings.push(ring);
  }

  // Procedural futuristic skyscrapers via InstancedMesh (low draw calls)
  const buildingCount = isCompact ? 115 : 220;
  const buildingGeo = new THREE.BoxGeometry(1, 1, 1);
  const buildingMat = new THREE.MeshStandardMaterial({
    color: 0x08162e,
    emissive: 0x051c38,
    emissiveIntensity: 0.65,
    metalness: 0.85,
    roughness: 0.22,
  });
  const buildings = new THREE.InstancedMesh(buildingGeo, buildingMat, buildingCount);

  const edgeLinesPos: number[] = [];
  const capPositions: THREE.Vector3[] = [];
  const dummy = new THREE.Object3D();

  const windowStripGeo = new THREE.PlaneGeometry(1, 1);
  const windowStripMat = new THREE.MeshBasicMaterial({
    color: 0x00d9ff,
    transparent: true,
    opacity: 0.45,
    side: THREE.DoubleSide,
  });
  const stripMatrices: THREE.Matrix4[] = [];

  for (let i = 0; i < buildingCount; i++) {
    // Arrange around avenues leaving a dramatic central viewing corridor
    const ringRadius = 4 + Math.pow(rand(), 0.72) * 38;
    const angle = rand() * Math.PI * 2;
    let x = Math.cos(angle) * ringRadius;
    let z = Math.sin(angle) * ringRadius - 4;

    // Snap loosely to city blocks
    x = Math.round(x / 2.2) * 2.2;
    z = Math.round(z / 2.2) * 2.2;

    const distFromCenter = Math.hypot(x, z + 4);
    const w = 1.0 + rand() * 1.9;
    const d = 1.0 + rand() * 1.9;
    const centerBias = Math.max(0.18, 1 - distFromCenter / 42);
    const h = 1.8 + Math.pow(rand(), 1.3) * 18 * centerBias + (rand() > 0.92 ? 7.5 : 0);

    dummy.position.set(x, h / 2, z);
    dummy.scale.set(w, h, d);
    dummy.rotation.set(0, 0, 0);
    dummy.updateMatrix();
    buildings.setMatrixAt(i, dummy.matrix);

    const top = new THREE.Vector3(x, h + 0.12, z);
    capPositions.push(top);

    // Subtle glowing wireframe outline for prominent towers
    if (h > 5.5 && edgeLinesPos.length < 28000) {
      const hw = w / 2;
      const hd = d / 2;
      const corners = [
        [x - hw, 0, z - hd], [x + hw, 0, z - hd],
        [x + hw, 0, z + hd], [x - hw, 0, z + hd],
      ];
      for (let c = 0; c < 4; c++) {
        const [x0, , z0] = corners[c];
        const [x1, , z1] = corners[(c + 1) % 4];
        edgeLinesPos.push(x0, 0, z0, x0, h, z0);
        edgeLinesPos.push(x0, h, z0, x1, h, z1);
      }
      // Illuminated horizontal floor band
      if (rand() > 0.45) {
        const bandY = h * (0.45 + rand() * 0.42);
        dummy.position.set(x, bandY, z + hd + 0.02);
        dummy.scale.set(w * 0.78, 0.08, 1);
        dummy.updateMatrix();
        stripMatrices.push(dummy.matrix.clone());
      }
    }
  }
  buildings.instanceMatrix.needsUpdate = true;
  world.add(buildings);

  const edgeGeo = new THREE.BufferGeometry();
  edgeGeo.setAttribute('position', new THREE.Float32BufferAttribute(edgeLinesPos, 3));
  const edgeMat = new THREE.LineBasicMaterial({
    color: 0x38bdf8,
    transparent: true,
    opacity: 0.36,
  });
  world.add(new THREE.LineSegments(edgeGeo, edgeMat));

  let stripsMesh: THREE.InstancedMesh | null = null;
  if (stripMatrices.length > 0) {
    stripsMesh = new THREE.InstancedMesh(windowStripGeo, windowStripMat, stripMatrices.length);
    stripMatrices.forEach((m, idx) => stripsMesh!.setMatrixAt(idx, m));
    stripsMesh.instanceMatrix.needsUpdate = true;
    world.add(stripsMesh);
  }

  // Elevated network nodes floating above rooftops
  const nodePositions: THREE.Vector3[] = [];
  const nodeColors: number[] = [];
  const suspiciousNodeIndices = new Set<number>();

  const targetNodeCount = Math.min(capPositions.length, isCompact ? 110 : 185);
  const picked = capPositions.slice(0, targetNodeCount);
  picked.forEach((pos, idx) => {
    const elevated = pos.clone();
    elevated.y += 1.4 + rand() * 4.5;
    nodePositions.push(elevated);

    const isThreat = idx % 17 === 4 || idx % 29 === 11;
    if (isThreat) {
      suspiciousNodeIndices.add(idx);
      const col = new THREE.Color(idx % 2 === 0 ? 0xff3b5c : 0xff7a29);
      nodeColors.push(col.r, col.g, col.b);
    } else {
      const col = new THREE.Color(idx % 3 === 0 ? 0x00e5ff : 0x3b82f6);
      nodeColors.push(col.r, col.g, col.b);
    }
  });

  // Add floating satellite infrastructure ring nodes high above the city
  const cloudNodeCount = isCompact ? 26 : 46;
  for (let i = 0; i < cloudNodeCount; i++) {
    const a = (i / cloudNodeCount) * Math.PI * 2 + rand() * 0.2;
    const r = 10 + rand() * 20;
    const y = 14 + rand() * 10;
    nodePositions.push(new THREE.Vector3(Math.cos(a) * r, y, Math.sin(a) * r - 4));
    const col = new THREE.Color(i % 9 === 0 ? 0xff4d6d : 0x38bdf8);
    nodeColors.push(col.r, col.g, col.b);
  }

  const nodesGeo = new THREE.BufferGeometry();
  const nodePosFlat = new Float32Array(nodePositions.length * 3);
  nodePositions.forEach((p, idx) => {
    nodePosFlat[idx * 3] = p.x;
    nodePosFlat[idx * 3 + 1] = p.y;
    nodePosFlat[idx * 3 + 2] = p.z;
  });
  nodesGeo.setAttribute('position', new THREE.BufferAttribute(nodePosFlat, 3));
  nodesGeo.setAttribute('color', new THREE.Float32BufferAttribute(nodeColors, 3));

  const nodesMat = new THREE.PointsMaterial({
    size: 1.45,
    map: glowTexture,
    alphaTest: 0.01,
    vertexColors: true,
    transparent: true,
    opacity: 0.96,
    blending: THREE.AdditiveBlending,
    depthWrite: false,
  });
  const nodesPoints = new THREE.Points(nodesGeo, nodesMat);
  world.add(nodesPoints);

  // Subtle glowing beacon spheres for key threat nodes
  const beaconMeshes: THREE.Mesh[] = [];
  const beaconGeo = new THREE.SphereGeometry(0.32, 16, 16);
  const beaconMat = new THREE.MeshBasicMaterial({
    color: 0xff3b5c,
    transparent: true,
    opacity: 0.95,
  });
  const haloGeo = new THREE.RingGeometry(0.55, 0.76, 28);
  const haloMat = new THREE.MeshBasicMaterial({
    color: 0xff3b5c,
    transparent: true,
    opacity: 0.55,
    side: THREE.DoubleSide,
  });

  suspiciousNodeIndices.forEach(idx => {
    if (beaconMeshes.length >= 10) return;
    const beacon = new THREE.Mesh(beaconGeo, beaconMat);
    beacon.position.copy(nodePositions[idx]);
    world.add(beacon);

    const halo = new THREE.Mesh(haloGeo, haloMat);
    halo.position.copy(nodePositions[idx]);
    halo.rotation.x = -Math.PI / 2;
    world.add(halo);
    beaconMeshes.push(halo);
  });

  // Curved communication arcs (blue normal + red suspicious lateral movement)
  const normalCurveVertices: number[] = [];
  const threatCurveVertices: number[] = [];
  const flowArcs: FlowArc[] = [];
  const arcCount = isCompact ? 70 : 120;

  for (let i = 0; i < arcCount; i++) {
    const aIdx = Math.floor(rand() * nodePositions.length);
    let bIdx = Math.floor(rand() * nodePositions.length);
    if (aIdx === bIdx) {
      bIdx = (bIdx + 1) % nodePositions.length;
    }
    const pA = nodePositions[aIdx];
    const pB = nodePositions[bIdx];
    const dist = pA.distanceTo(pB);
    if (dist < 3.5 || dist > 32) {
      continue;
    }

    const mid = new THREE.Vector3().addVectors(pA, pB).multiplyScalar(0.5);
    mid.y += Math.min(11, dist * 0.34 + 1.5);

    const curve = new THREE.QuadraticBezierCurve3(pA, mid, pB);
    const isSuspicious =
      (suspiciousNodeIndices.has(aIdx) || suspiciousNodeIndices.has(bIdx)) &&
      flowArcs.filter(arc => arc.suspicious).length < (isCompact ? 12 : 20);

    const pts = curve.getPoints(20);
    const target = isSuspicious ? threatCurveVertices : normalCurveVertices;
    for (let s = 0; s < pts.length - 1; s++) {
      target.push(pts[s].x, pts[s].y, pts[s].z, pts[s + 1].x, pts[s + 1].y, pts[s + 1].z);
    }

    flowArcs.push({
      curve,
      suspicious: isSuspicious,
      speed: isSuspicious ? 0.36 + rand() * 0.25 : 0.14 + rand() * 0.18,
      phase: rand(),
      particleIndex: flowArcs.length,
    });
  }

  const normalArcGeo = new THREE.BufferGeometry();
  normalArcGeo.setAttribute('position', new THREE.Float32BufferAttribute(normalCurveVertices, 3));
  const normalArcMat = new THREE.LineBasicMaterial({
    color: 0x0ea5e9,
    transparent: true,
    opacity: 0.28,
    blending: THREE.AdditiveBlending,
  });
  world.add(new THREE.LineSegments(normalArcGeo, normalArcMat));

  const threatArcGeo = new THREE.BufferGeometry();
  threatArcGeo.setAttribute('position', new THREE.Float32BufferAttribute(threatCurveVertices, 3));
  const threatArcMat = new THREE.LineBasicMaterial({
    color: 0xff3b5c,
    transparent: true,
    opacity: 0.78,
    blending: THREE.AdditiveBlending,
  });
  world.add(new THREE.LineSegments(threatArcGeo, threatArcMat));

  // Animated data packets flowing along every arc
  const packetPositions = new Float32Array(flowArcs.length * 3);
  const packetColors = new Float32Array(flowArcs.length * 3);
  const cyanCol = new THREE.Color(0x67e8f9);
  const redCol = new THREE.Color(0xff526c);

  flowArcs.forEach((arc, idx) => {
    const pos = arc.curve.getPoint(arc.phase);
    packetPositions[idx * 3] = pos.x;
    packetPositions[idx * 3 + 1] = pos.y;
    packetPositions[idx * 3 + 2] = pos.z;
    const c = arc.suspicious ? redCol : cyanCol;
    packetColors[idx * 3] = c.r;
    packetColors[idx * 3 + 1] = c.g;
    packetColors[idx * 3 + 2] = c.b;
  });

  const packetsGeo = new THREE.BufferGeometry();
  const packetPosAttr = new THREE.BufferAttribute(packetPositions, 3);
  packetsGeo.setAttribute('position', packetPosAttr);
  packetsGeo.setAttribute('color', new THREE.BufferAttribute(packetColors, 3));
  const packetsMat = new THREE.PointsMaterial({
    size: 1.85,
    map: glowTexture,
    alphaTest: 0.01,
    vertexColors: true,
    transparent: true,
    opacity: 0.98,
    blending: THREE.AdditiveBlending,
    depthWrite: false,
  });
  world.add(new THREE.Points(packetsGeo, packetsMat));

  // Atmospheric ambient dust particles
  const dustCount = isCompact ? 180 : 340;
  const dustPos = new Float32Array(dustCount * 3);
  for (let i = 0; i < dustCount; i++) {
    dustPos[i * 3] = (rand() - 0.5) * 90;
    dustPos[i * 3 + 1] = 1 + rand() * 34;
    dustPos[i * 3 + 2] = (rand() - 0.5) * 90;
  }
  const dustGeo = new THREE.BufferGeometry();
  dustGeo.setAttribute('position', new THREE.BufferAttribute(dustPos, 3));
  const dustMat = new THREE.PointsMaterial({
    color: 0x38bdf8,
    size: 0.55,
    map: glowTexture,
    alphaTest: 0.01,
    transparent: true,
    opacity: 0.42,
    blending: THREE.AdditiveBlending,
    depthWrite: false,
  });
  const dustPoints = new THREE.Points(dustGeo, dustMat);
  world.add(dustPoints);

  // Interaction & scroll state
  let pointerX = 0;
  let pointerY = 0;
  let smoothPointerX = 0;
  let smoothPointerY = 0;
  let scrollProgress = 0;
  let isVisible = true;
  let disposed = false;
  let rafId = 0;
  const tempPoint = new THREE.Vector3();

  const onPointerMove = (event: PointerEvent): void => {
    const rect = container.getBoundingClientRect();
    if (!rect.width || !rect.height) return;
    pointerX = ((event.clientX - rect.left) / rect.width - 0.5) * 2;
    pointerY = ((event.clientY - rect.top) / rect.height - 0.5) * 2;
  };
  window.addEventListener('pointermove', onPointerMove, { passive: true });

  const onResize = (): void => {
    if (disposed) return;
    const w = container.clientWidth || window.innerWidth;
    const h = container.clientHeight || window.innerHeight;
    if (!w || !h) return;
    camera.aspect = w / h;
    camera.updateProjectionMatrix();
    renderer.setSize(w, h);
  };
  window.addEventListener('resize', onResize, { passive: true });

  let observer: IntersectionObserver | null = null;
  if (typeof IntersectionObserver !== 'undefined') {
    observer = new IntersectionObserver(
      entries => {
        isVisible = entries.some(entry => entry.isIntersecting);
      },
      { threshold: 0.02 }
    );
    observer.observe(container);
  }

  const clock = new THREE.Clock();

  const renderFrame = (elapsed: number, dt: number): void => {
    smoothPointerX += (pointerX - smoothPointerX) * 0.04;
    smoothPointerY += (pointerY - smoothPointerY) * 0.04;

    const orbitAngle = (reducedMotion ? 0.25 : elapsed * 0.045) + smoothPointerX * 0.28 + scrollProgress * 0.55;
    const currentBaseRadius = camera.aspect < 0.8 ? 58 : 43;
    const radius = currentBaseRadius - scrollProgress * 15;
    const camY = 18.5 - scrollProgress * 6.5 - smoothPointerY * 3.2;

    camera.position.set(
      Math.sin(orbitAngle) * radius,
      Math.max(8, camY),
      Math.cos(orbitAngle) * radius
    );
    camera.lookAt(smoothPointerX * 2.5, 4.8 + scrollProgress * 1.4, -4);

    if (!reducedMotion) {
      // Advance packets along Bezier paths
      for (let i = 0; i < flowArcs.length; i++) {
        const arc = flowArcs[i];
        arc.phase = (arc.phase + dt * arc.speed) % 1;
        arc.curve.getPoint(arc.phase, tempPoint);
        packetPositions[i * 3] = tempPoint.x;
        packetPositions[i * 3 + 1] = tempPoint.y;
        packetPositions[i * 3 + 2] = tempPoint.z;
      }
      packetPosAttr.needsUpdate = true;

      threatArcMat.opacity = 0.58 + Math.sin(elapsed * 2.8) * 0.25;
      threatLight.intensity = 60 + Math.sin(elapsed * 2.4) * 24;
      dustPoints.rotation.y = elapsed * 0.015;

      radarRings.forEach((ring, i) => {
        const pulse = 1 + Math.sin(elapsed * 0.8 + i * 1.4) * 0.04;
        ring.scale.set(pulse, pulse, 1);
      });
      beaconMeshes.forEach((halo, i) => {
        const s = 1 + ((elapsed * 0.9 + i * 0.37) % 1) * 1.9;
        halo.scale.set(s, s, 1);
      });
    }

    renderer.render(scene, camera);
  };

  // Render initial frame immediately
  renderFrame(0, 0.016);

  if (!reducedMotion) {
    const animate = (): void => {
      if (disposed) return;
      rafId = requestAnimationFrame(animate);
      if (!isVisible || document.hidden) return;
      const dt = Math.min(clock.getDelta(), 0.05);
      renderFrame(clock.elapsedTime, dt);
    };
    rafId = requestAnimationFrame(animate);
  }

  return {
    setScrollProgress(progress: number): void {
      scrollProgress = Math.max(0, Math.min(1, progress));
      if (reducedMotion) {
        renderFrame(0, 0);
      }
    },
    dispose(): void {
      disposed = true;
      if (rafId) cancelAnimationFrame(rafId);
      observer?.disconnect();
      window.removeEventListener('pointermove', onPointerMove);
      window.removeEventListener('resize', onResize);
      scene.traverse(obj => {
        if (obj instanceof THREE.Mesh || obj instanceof THREE.LineSegments || obj instanceof THREE.Points) {
          obj.geometry?.dispose();
          if (Array.isArray(obj.material)) {
            obj.material.forEach(mat => mat.dispose());
          } else {
            obj.material?.dispose();
          }
        }
      });
      glowTexture.dispose();
      renderer.dispose();
      renderer.domElement.remove();
    },
  };
}
