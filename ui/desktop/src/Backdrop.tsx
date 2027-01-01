import { useEffect, useRef, useState } from "react";
import { watchScene, type Motion, type Scene, type World } from "./scene";

/**
 * The 3D world behind the pages. Still pictures stand in for it while it loads, when motion is
 * off, and on a PC without a graphics card.
 */
export function Backdrop({ motion }: { motion: Motion }) {
  const canvas = useRef<HTMLCanvasElement>(null);
  const [scene, setScene] = useState<Scene>({ place: "guard", mood: "resting" });
  const [live, setLive] = useState(false);
  const calm = typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;
  const wanted = motion === "on" || (motion === "auto" && !calm);

  useEffect(() => watchScene(setScene), []);
  useEffect(() => {
    const target = canvas.current;
    if (!wanted || !target || typeof WebGL2RenderingContext === "undefined") return;
    let world: World | undefined;
    let unwatch: (() => void) | undefined;
    let gone = false;
    const lost = () => setLive(false);
    target.addEventListener("webglcontextlost", lost);
    void import("./world/world").then(({ start }) => {
      if (gone) return;
      const next = world = start(target, { force: motion === "on" });
      unwatch = watchScene(({ place, mood, command }) => next.show(place, mood, command));
      setLive(true);
    }).catch(() => setLive(false));
    return () => {
      gone = true;
      unwatch?.();
      target.removeEventListener("webglcontextlost", lost);
      world?.stop();
      setLive(false);
    };
  }, [wanted, motion]);

  return (
    <div className={`backdrop ${scene.place} ${scene.mood}${live ? " live" : ""}`} aria-hidden="true">
      <div className="still" />
      {/* A canvas can't get a second drawing context, so each start needs a fresh one. */}
      {wanted && <canvas key={motion} ref={canvas} />}
      <div className="shade" />
    </div>
  );
}
