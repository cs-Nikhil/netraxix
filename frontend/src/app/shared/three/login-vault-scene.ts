import * as THREE from 'three';
import { DisposableScene, createGlowSpriteTexture, getClampedPixelRatio } from './webgl-utils';

/**
 * Atmospheric 3D holographic shield core for the analyst login screen.
 */
export function mountLoginVaultScene(
  container: HTMLElement,
  options: { reducedMotion?: boolean } = {}
): DisposableScene {
  const reducedMotion = Boolean(options.reducedMotion);
  const width = container.clientWidth || window.innerWidth;
  const height = container.clientHeight || window.innerHeight;

  const scene = new THREE.Scene();
  scene.background = new THREE.Color(0x020612);
  scene.fog = new THREE.FogExp2(0x020612, 0.032);

  const camera = new THREE.PerspectiveCamera(46, width / height, 0.1, 100);
  camera.position.set(0, 1.5, 16);

  const renderer = new THREE.WebGLRenderer({ antialias: true, alpha: false, powerPreference: 'default' });
  renderer.setPixelRatio(getClampedPixelRatio(1.6));
  renderer.setSize(width, height);
  renderer.domElement.setAttribute('aria-hidden', 'true');
  renderer.domElement.style.display = 'block';
  renderer.domElement.style.width = '100%';
  renderer.domElement.style.height = '100%';
  container.appendChild(renderer.domElement);

  const group = new THREE.Group();
  // Shift the 3D core slightly left on widescreen so it frames the login panel gracefully.
  group.position.x = width >= 1024 ? -2.8 : 0;
  scene.add(group);

  // Outer geodesic network sphere
  const icoGeo = new THREE.IcosahedronGeometry(5.2, 2);
  const wireGeo = new THREE.WireframeGeometry(icoGeo);
  const wireMat = new THREE.LineBasicMaterial({
    color: 0x0ea5e9,
    transparent: true,
    opacity: 0.22,
  });
  const outerLattice = new THREE.LineSegments(wireGeo, wireMat);
  group.add(outerLattice);

  // Inner core wireframe
  const innerWireGeo = new THREE.WireframeGeometry(new THREE.OctahedronGeometry(2.6, 1));
  const innerWireMat = new THREE.LineBasicMaterial({
    color: 0x38bdf8,
    transparent: true,
    opacity: 0.38,
  });
  const innerCore = new THREE.LineSegments(innerWireGeo, innerWireMat);
  group.add(innerCore);

  // Orbital telemetry rings
  const ring1 = new THREE.Mesh(
    new THREE.TorusGeometry(6.8, 0.035, 12, 128),
    new THREE.MeshBasicMaterial({ color: 0x00e5ff, transparent: true, opacity: 0.4 })
  );
  ring1.rotation.x = Math.PI * 0.42;
  group.add(ring1);

  const ring2 = new THREE.Mesh(
    new THREE.TorusGeometry(8.1, 0.025, 12, 128),
    new THREE.MeshBasicMaterial({ color: 0x3b82f6, transparent: true, opacity: 0.26 })
  );
  ring2.rotation.x = -Math.PI * 0.3;
  ring2.rotation.y = Math.PI * 0.2;
  group.add(ring2);

  // Threat telemetry pulse dot orbiting the perimeter
  const threatBlip = new THREE.Mesh(
    new THREE.SphereGeometry(0.16, 12, 12),
    new THREE.MeshBasicMaterial({ color: 0xff3b5c })
  );
  ring2.add(threatBlip);
  threatBlip.position.set(8.1, 0, 0);

  const glowTexture = createGlowSpriteTexture();

  // Vertex nodes on outer lattice
  const posAttr = icoGeo.attributes['position'];
  const nodePts = new THREE.Points(
    new THREE.BufferGeometry().setAttribute('position', posAttr.clone()),
    new THREE.PointsMaterial({
      color: 0x67e8f9,
      size: 0.38,
      map: glowTexture,
      alphaTest: 0.01,
      transparent: true,
      opacity: 0.92,
      blending: THREE.AdditiveBlending,
      depthWrite: false,
    })
  );
  group.add(nodePts);
  icoGeo.dispose();

  // Starfield particle depth layer
  const starCount = 260;
  const starPos = new Float32Array(starCount * 3);
  let seed = 9001;
  const rand = (): number => {
    seed = (seed * 1664525 + 1013904223) >>> 0;
    return seed / 4294967296;
  };
  for (let i = 0; i < starCount; i++) {
    starPos[i * 3] = (rand() - 0.5) * 48;
    starPos[i * 3 + 1] = (rand() - 0.5) * 28;
    starPos[i * 3 + 2] = -rand() * 26 - 2;
  }
  const stars = new THREE.Points(
    new THREE.BufferGeometry().setAttribute('position', new THREE.BufferAttribute(starPos, 3)),
    new THREE.PointsMaterial({
      color: 0x38bdf8,
      size: 0.32,
      map: glowTexture,
      alphaTest: 0.01,
      transparent: true,
      opacity: 0.55,
      blending: THREE.AdditiveBlending,
      depthWrite: false,
    })
  );
  scene.add(stars);

  let pointerX = 0;
  let pointerY = 0;
  let disposed = false;
  let rafId = 0;

  const onPointerMove = (e: PointerEvent): void => {
    pointerX = (e.clientX / (window.innerWidth || 1) - 0.5) * 2;
    pointerY = (e.clientY / (window.innerHeight || 1) - 0.5) * 2;
  };
  window.addEventListener('pointermove', onPointerMove, { passive: true });

  const onResize = (): void => {
    if (disposed) return;
    const w = container.clientWidth || window.innerWidth;
    const h = container.clientHeight || window.innerHeight;
    if (!w || !h) return;
    group.position.x = w >= 1024 ? -2.8 : 0;
    camera.aspect = w / h;
    camera.updateProjectionMatrix();
    renderer.setSize(w, h);
  };
  window.addEventListener('resize', onResize, { passive: true });

  const clock = new THREE.Clock();
  const render = (elapsed: number): void => {
    outerLattice.rotation.y = elapsed * 0.08 + pointerX * 0.25;
    outerLattice.rotation.x = Math.sin(elapsed * 0.12) * 0.15 + pointerY * 0.15;
    nodePts.rotation.copy(outerLattice.rotation);
    innerCore.rotation.y = -elapsed * 0.2;
    innerCore.rotation.z = elapsed * 0.1;
    ring1.rotation.z = elapsed * 0.16;
    ring2.rotation.z = -elapsed * 0.22;
    stars.rotation.y = elapsed * 0.012;
    renderer.render(scene, camera);
  };

  render(0);

  if (!reducedMotion) {
    const animate = (): void => {
      if (disposed) return;
      rafId = requestAnimationFrame(animate);
      if (document.hidden) return;
      render(clock.elapsedTime);
    };
    rafId = requestAnimationFrame(animate);
  }

  return {
    dispose(): void {
      disposed = true;
      if (rafId) cancelAnimationFrame(rafId);
      window.removeEventListener('pointermove', onPointerMove);
      window.removeEventListener('resize', onResize);
      scene.traverse(obj => {
        if (obj instanceof THREE.Mesh || obj instanceof THREE.LineSegments || obj instanceof THREE.Points) {
          obj.geometry?.dispose();
          if (Array.isArray(obj.material)) obj.material.forEach(m => m.dispose());
          else obj.material?.dispose();
        }
      });
      glowTexture.dispose();
      renderer.dispose();
      renderer.domElement.remove();
    },
  };
}
