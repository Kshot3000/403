export type Place = "guard" | "case" | "alerts" | "quarantine" | "ai" | "settings";
export type Mood = "watching" | "resting" | "alarm" | "frozen" | "ended" | "freed" | "idle";

export interface World {
  show(place: Place, mood: Mood, command?: boolean): void;
  still(at?: number): void;
  stop(): void;
}

/** Throws where the PC can't draw it well. `force` draws it anyway. */
export function start(canvas: HTMLCanvasElement, options?: { fps?: number; force?: boolean }): World;
