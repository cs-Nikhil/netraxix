import * as THREE from 'three';
import { DisposableScene, getClampedPixelRatio } from './webgl-utils';

export type ChallengeViewMode = 'both' | 'normal' | 'lateral';

interface LinkSpec {
  curve: THREE.QuadraticBezierCurve3;
  isThreat: boolean;
  line: THREE.Line;
  speed: number;
  phase: number;
}

/**
 * Interactive 3D enterprise network demonstrating normal east-west/north-south
 * communication in blue versus anomalous lateral-movement pivoting in crimson.
 */
export function mountLateralMovementScene(
  container: HTMLElement,
  options: { reducedMotion?: boolean } = {}
): DisposableScene {
  const reducedMotion = Boolean(options.reducedMotion);
  const width = container.clientWidth || 640;
  const height = container.clientHeight || 420;

  const scene = new THREE.Scene();
  scene.background = new THREE.Color(0x040b18);

  const camera = new THREE.PerspectiveCamera(42, width / height, 0.1, 100);
  camera.position.set(0, 10.5, 19.5);
  camera.lookAt(0, 0.2, 0);

  const renderer = new THREE.WebGLRenderer({ antialias: true, alpha: false, powerPreference: 'default' });
  renderer.setPixelRatio(getClampedPixelRatio(1.6));
  renderer.setSize(width, height);
  renderer.domElement.setAttribute('aria-hidden', 'true');
  renderer.domElement.style.display = 'block';
  renderer.domElement.style.width = '100%';
  renderer.domElement.style.height = '100%';
  container.appendChild(renderer.domElement);

  scene.add(new THREE.AmbientLight(0x1e3a5f, 1.5));
  const keyLight = new THREE.PointLight(0x00e5ff, 50, 50, 1.4);
  keyLight.position.set(-10, 12, 10);
  scene.add(keyLight);

  const dangerLight = new THREE.PointLight(0xff3b5c, 42, 35, 1.5);
  dangerLight.position.set(4, 5, 4);
  scene.add(dangerLight);

  const group = new THREE.Group();
  scene.add(group);

  // Subtle holographic floor grid & rings
  const grid = new THREE.GridHelper(28, 28, 0x0ea5e9, 0x0c1f3d);
  (grid.material as THREE.Material).transparent = true;
  (grid.material as THREE.Material).opacity = 0.28;
  grid.position.y = -1.6;
  group.add(grid);

  const innerRing = new THREE.Mesh(
    new THREE.RingGeometry(4.0, 4.12, 64),
    new THREE.MeshBasicMaterial({ color: 0x00e5ff, transparent: true, opacity: 0.35, side: THREE.DoubleSide })
  );
  innerRing.rotation.x = -Math.PI / 2;
  innerRing.position.y = -1.55;
  group.add(innerRing);

  const outerRing = new THREE.Mesh(
    new THREE.RingGeometry(7.3, 7.42, 72),
    new THREE.MeshBasicMaterial({ color: 0x2563eb, transparent: true, opacity: 0.28, side: THREE.DoubleSide })
  );
  outerRing.rotation.x = -Math.PI / 2;
  outerRing.position.y = -1.55;
  group.add(outerRing);

  // Node topology: 1 core server, 5 inner servers, 10 workstations
  const nodePositions: THREE.Vector3[] = [];
  const nodeRoles: ('core' | 'server' | 'workstation' | 'compromised')[] = [];

  // 0: Core Domain/DB
  nodePositions.push(new THREE.Vector3(0, 1.4, 0));
  nodeRoles.push('core');

  // 1..5: Internal Servers
  for (let i = 0; i < 5; i++) {
    const a = (i / 5) * Math.PI * 2 - Math.PI / 2;
    nodePositions.push(new THREE.Vector3(Math.cos(a) * 4.05, 0.35, Math.sin(a) * 4.05));
    nodeRoles.push('server');
  }

  // 6..15: Workstations (index 6 is patient zero, index 9 & 11 pivot targets)
  for (let i = 0; i < 10; i++) {
    const a = (i / 10) * Math.PI * 2;
    nodePositions.push(new THREE.Vector3(Math.cos(a) * 7.35, -0.35 + (i % 2) * 0.4, Math.sin(a) * 7.35));
    nodeRoles.push(i === 0 ? 'compromised' : 'workstation');
  }

  // Create stylized 3D host meshes + pedestals
  const threatHalos: THREE.Mesh[] = [];
  const stalkMat = new THREE.LineBasicMaterial({ color: 0x1e3a8a, transparent: true, opacity: 0.4 });
  const roleColors: Record<string, number> = {
    core: 0x00e5ff,
    server: 0x38bdf8,
    workstation: 0x2563eb,
    compromised: 0xff3b5c,
  };

  nodePositions.forEach((pos, idx) => {
    const role = nodeRoles[idx];
    const isPivotTarget = idx === 6 || idx === 7 || idx === 8 || idx === 2 || idx === 1;
    const size = role === 'core' ? 0.68 : role === 'server' ? 0.44 : 0.34;
    const geo = role === 'core'
      ? new THREE.OctahedronGeometry(size, 0)
      : role === 'server'
        ? new THREE.BoxGeometry(size * 1.4, size * 1.9, size * 1.4)
        : new THREE.SphereGeometry(size, 18, 18);

    const mat = new THREE.MeshStandardMaterial({
      color: roleColors[role],
      emissive: role === 'compromised' ? 0xff1e42 : roleColors[role],
      emissiveIntensity: role === 'core' || role === 'compromised' ? 0.9 : 0.55,
      metalness: 0.65,
      roughness: 0.25,
    });
    const mesh = new THREE.Mesh(geo, mat);
    mesh.position.copy(pos);
    group.add(mesh);

    // Vertical tether down to grid plane
    const tetherGeo = new THREE.BufferGeometry().setFromPoints([
      new THREE.Vector3(pos.x, -1.55, pos.z),
      pos,
    ]);
    group.add(new THREE.Line(tetherGeo, stalkMat));

    if (isPivotTarget) {
      const halo = new THREE.Mesh(
        new THREE.RingGeometry(size * 1.35, size * 1.68, 32),
        new THREE.MeshBasicMaterial({
          color: idx === 6 ? 0xff3b5c : 0xff7a29,
          transparent: true,
          opacity: idx === 6 ? 0.85 : 0.45,
          side: THREE.DoubleSide,
        })
      );
      halo.rotation.x = -Math.PI / 2;
      halo.position.set(pos.x, -1.5, pos.z);
      group.add(halo);
      threatHalos.push(halo);
    }
  });

  // Links
  const normalPairs: [number, number][] = [
    [1, 0], [2, 0], [3, 0], [4, 0], [5, 0],
    [7, 1], [8, 2], [9, 2], [10, 3], [11, 3],
    [12, 4], [13, 4], [14, 5], [15, 5], [6, 1],
  ];
  const threatPairs: [number, number][] = [
    [6, 7],
    [7, 8],
    [6, 2],
    [8, 2],
    [2, 1],
    [2, 0],
  ];

  const links: LinkSpec[] = [];
  const addLink = (a: number, b: number, isThreat: boolean): void => {
    const start = nodePositions[a];
    const end = nodePositions[b];
    const mid = new THREE.Vector3().addVectors(start, end).multiplyScalar(0.5);
    mid.y += isThreat ? 2.4 : 1.0;
    const curve = new THREE.QuadraticBezierCurve3(start, mid, end);
    const geo = new THREE.BufferGeometry().setFromPoints(curve.getPoints(28));
    const mat = new THREE.LineBasicMaterial({
      color: isThreat ? 0xff3b5c : 0x38bdf8,
      transparent: true,
      opacity: isThreat ? 0.92 : 0.42,
      blending: THREE.AdditiveBlending,
    });
    const line = new THREE.Line(geo, mat);
    group.add(line);
    links.push({
      curve,
      isThreat,
      line,
      speed: isThreat ? 0.48 : 0.22,
      phase: (a * 0.19 + b * 0.13) % 1,
    });
  };

  normalPairs.forEach(([a, b]) => addLink(a, b, false));
  threatPairs.forEach(([a, b]) => addLink(a, b, true));

  // Travelling packets (spheres for crispness)
  const packetMeshes = links.map(link => {
    const mesh = new THREE.Mesh(
      new THREE.SphereGeometry(link.isThreat ? 0.18 : 0.12, 12, 12),
      new THREE.MeshBasicMaterial({
        color: link.isThreat ? 0xff8a65 : 0x67e8f9,
        transparent: true,
        opacity: 0.95,
      })
    );
    mesh.position.copy(link.curve.getPoint(link.phase));
    group.add(mesh);
    return mesh;
  });

  let viewMode: ChallengeViewMode = 'both';
  let pointerX = 0;
  let pointerY = 0;
  let isVisible = true;
  let disposed = false;
  let rafId = 0;

  const applyMode = (): void => {
    links.forEach((link, idx) => {
      const mat = link.line.material as THREE.LineBasicMaterial;
      const packet = packetMeshes[idx];
      if (viewMode === 'normal') {
        mat.opacity = link.isThreat ? 0.04 : 0.72;
        packet.visible = !link.isThreat;
      } else if (viewMode === 'lateral') {
        mat.opacity = link.isThreat ? 0.98 : 0.1;
        packet.visible = link.isThreat;
      } else {
        mat.opacity = link.isThreat ? 0.92 : 0.4;
        packet.visible = true;
      }
    });
    threatHalos.forEach(halo => {
      halo.visible = viewMode !== 'normal';
    });
  };
  applyMode();

  const onPointerMove = (e: PointerEvent): void => {
    const rect = container.getBoundingClientRect();
    if (!rect.width || !rect.height) return;
    pointerX = ((e.clientX - rect.left) / rect.width - 0.5) * 2;
    pointerY = ((e.clientY - rect.top) / rect.height - 0.5) * 2;
  };
  container.addEventListener('pointermove', onPointerMove, { passive: true });

  const onResize = (): void => {
    if (disposed) return;
    const w = container.clientWidth;
    const h = container.clientHeight;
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
      { threshold: 0.05 }
    );
    observer.observe(container);
  }

  const clock = new THREE.Clock();
  const render = (elapsed: number, dt: number): void => {
    group.rotation.y = (reducedMotion ? 0.4 : elapsed * 0.16) + pointerX * 0.35;
    camera.position.y = 10.2 - pointerY * 1.4;
    camera.lookAt(0, 0.2, 0);

    if (!reducedMotion) {
      links.forEach((link, idx) => {
        link.phase = (link.phase + dt * link.speed) % 1;
        packetMeshes[idx].position.copy(link.curve.getPoint(link.phase));
      });
      threatHalos.forEach((halo, idx) => {
        const s = 1 + Math.sin(elapsed * 2.8 + idx) * 0.18;
        halo.scale.set(s, s, 1);
      });
      dangerLight.intensity = viewMode === 'normal' ? 6 : 36 + Math.sin(elapsed * 3.1) * 14;
    }

    renderer.render(scene, camera);
  };

  render(0, 0.016);

  if (!reducedMotion) {
    const animate = (): void => {
      if (disposed) return;
      rafId = requestAnimationFrame(animate);
      if (!isVisible || document.hidden) return;
      render(clock.elapsedTime, Math.min(clock.getDelta(), 0.05));
    };
    rafId = requestAnimationFrame(animate);
  }

  return {
    setMode(mode: string): void {
      if (mode === 'both' || mode === 'normal' || mode === 'lateral') {
        viewMode = mode;
        applyMode();
        if (reducedMotion) render(0, 0);
      }
    },
    dispose(): void {
      disposed = true;
      if (rafId) cancelAnimationFrame(rafId);
      observer?.disconnect();
      container.removeEventListener('pointermove', onPointerMove);
      window.removeEventListener('resize', onResize);
      scene.traverse(obj => {
        if (obj instanceof THREE.Mesh || obj instanceof THREE.Line) {
          obj.geometry?.dispose();
          if (Array.isArray(obj.material)) obj.material.forEach(m => m.dispose());
          else obj.material?.dispose();
        }
      });
      renderer.dispose();
      renderer.domElement.remove();
    },
  };
}
