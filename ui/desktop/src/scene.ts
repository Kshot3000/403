import { useEffect } from "react";
import type { Mood, Place, World } from "./world/world";

export interface Scene {
  place: Place;
  mood: Mood;
  /** Whether the program in the picture is a command tool. */
  command?: boolean;
}

let scene: Scene = { place: "guard", mood: "resting" };
const watchers = new Set<(scene: Scene) => void>();

/** A page says what the world behind it should show. */
export function useScene(place: Place, mood: Mood, command?: boolean) {
  useEffect(() => {
    scene = { place, mood, command };
    watchers.forEach((watch) => watch(scene));
  }, [place, mood, command]);
}

export function watchScene(watch: (scene: Scene) => void): () => void {
  watchers.add(watch);
  watch(scene);
  return () => { watchers.delete(watch); };
}

export type Motion = "auto" | "on" | "off";
const KEY = "403.motion";

export function savedMotion(): Motion {
  try {
    const value = localStorage.getItem(KEY);
    return value === "on" || value === "off" ? value : "auto";
  } catch {
    return "auto";
  }
}

export function saveMotion(motion: Motion) {
  try {
    localStorage.setItem(KEY, motion);
  } catch {
    // The choice then lasts until 403 restarts.
  }
}

export type { World };
