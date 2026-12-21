import type { BotAvatarRecipe } from "../types";

export interface AvatarOption {
  id: string;
  label: string;
}

export const AVATAR_SHAPES: AvatarOption[] = [
  { id: "squircle", label: "Squircle" },
  { id: "capsule", label: "Capsule" },
  { id: "hex", label: "Hex Bot" },
  { id: "cloud", label: "Cloud" },
  { id: "dome", label: "Dome" },
  { id: "orb", label: "Orb" },
];

export const AVATAR_EYES: AvatarOption[] = [
  { id: "dots", label: "Dots" },
  { id: "arcs", label: "Happy" },
  { id: "visor", label: "Visor" },
  { id: "focused", label: "Focused" },
  { id: "wink", label: "Wink" },
  { id: "wide", label: "Curious" },
];

export const AVATAR_MOUTHS: AvatarOption[] = [
  { id: "none", label: "None" },
  { id: "smile", label: "Smile" },
  { id: "flat", label: "Flat" },
  { id: "cat", label: "Cat" },
  { id: "wave", label: "Wave" },
  { id: "oh", label: "Tiny O" },
];

export const AVATAR_ACCESSORIES: AvatarOption[] = [
  { id: "none", label: "None" },
  { id: "antenna", label: "Antenna" },
  { id: "dual_antenna", label: "Dual" },
  { id: "halo", label: "Halo" },
  { id: "headphones", label: "Phones" },
  { id: "crown", label: "Crown" },
  { id: "sprout", label: "Sprout" },
];

export const AVATAR_BACKDROPS: AvatarOption[] = [
  { id: "matte", label: "Matte" },
  { id: "glow", label: "Glow" },
  { id: "gradient", label: "Gradient" },
  { id: "rim", label: "Minimal" },
];

export interface AvatarColorSwatch {
  hex: string;
  label: string;
}

export const AVATAR_COLORS: AvatarColorSwatch[] = [
  { hex: "#60a5fa", label: "Slate Blue" },
  { hex: "#f59e0b", label: "Amber" },
  { hex: "#34d399", label: "Emerald" },
  { hex: "#a78bfa", label: "Violet" },
  { hex: "#fb7185", label: "Coral" },
  { hex: "#22d3ee", label: "Cyan" },
  { hex: "#f472b6", label: "Rose" },
  { hex: "#94a3b8", label: "Graphite" },
];

const BUILTIN_DEFAULTS: Record<string, BotAvatarRecipe> = {
  coordinator: {
    shape: "squircle",
    eyes: "dots",
    mouth: "smile",
    accessory: "halo",
    color: "#60a5fa",
    backdrop: "glow",
  },
  forge: {
    shape: "hex",
    eyes: "visor",
    mouth: "flat",
    accessory: "headphones",
    color: "#f59e0b",
    backdrop: "glow",
  },
  loom: {
    shape: "cloud",
    eyes: "wide",
    mouth: "cat",
    accessory: "sprout",
    color: "#a78bfa",
    backdrop: "glow",
  },
  scout: {
    shape: "capsule",
    eyes: "focused",
    mouth: "smile",
    accessory: "antenna",
    color: "#34d399",
    backdrop: "glow",
  },
};

function hashBotId(botId: string): number {
  let h = 2166136261;
  for (let i = 0; i < botId.length; i += 1) {
    h ^= botId.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

/** Returns a deterministic Grok-Bot-style default recipe for any bot ID. */
export function defaultRecipeForBot(botId: string): BotAvatarRecipe {
  const key = botId.trim().toLowerCase();
  if (BUILTIN_DEFAULTS[key]) {
    return { ...BUILTIN_DEFAULTS[key] };
  }
  const h = hashBotId(key || "bot");
  return {
    shape: AVATAR_SHAPES[h % AVATAR_SHAPES.length].id,
    eyes: AVATAR_EYES[(h >>> 3) % AVATAR_EYES.length].id,
    mouth: AVATAR_MOUTHS[(h >>> 6) % AVATAR_MOUTHS.length].id,
    accessory: AVATAR_ACCESSORIES[(h >>> 9) % AVATAR_ACCESSORIES.length].id,
    color: AVATAR_COLORS[(h >>> 12) % AVATAR_COLORS.length].hex,
    backdrop: "glow",
  };
}

/** Generates a fresh randomized bot recipe for the Studio "Randomize" button. */
export function randomRecipe(): BotAvatarRecipe {
  const pick = <T,>(arr: T[]): T =>
    arr[Math.floor(Math.random() * arr.length)];
  return {
    shape: pick(AVATAR_SHAPES).id,
    eyes: pick(AVATAR_EYES).id,
    mouth: pick(AVATAR_MOUTHS).id,
    accessory: pick(AVATAR_ACCESSORIES).id,
    color: pick(AVATAR_COLORS).hex,
    backdrop: pick(AVATAR_BACKDROPS).id,
  };
}
