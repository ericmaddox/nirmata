import { useId } from "react";
import type { BotAvatarRecipe } from "../types";

interface BotAvatarSvgProps {
  recipe: BotAvatarRecipe;
  size?: number;
  className?: string;
}

function normalizeHex(color: string): string {
  return /^#[0-9a-fA-F]{6}$/.test(color) ? color : "#60a5fa";
}

function BodyShape({
  shape,
  fill,
  highlightId,
}: {
  shape: string;
  fill: string;
  highlightId: string;
}) {
  switch (shape) {
    case "capsule":
      return (
        <>
          <rect x="14" y="15" width="36" height="38" rx="18" fill={fill} />
          <rect
            x="14"
            y="15"
            width="36"
            height="38"
            rx="18"
            fill={`url(#${highlightId})`}
          />
        </>
      );
    case "hex":
      return (
        <>
          <path
            d="M32 13 L49 22.5 Q51 23.8 51 26 L51 42 Q51 44.2 49 45.5 L32 55 L15 45.5 Q13 44.2 13 42 L13 26 Q13 23.8 15 22.5 Z"
            fill={fill}
          />
          <path
            d="M32 13 L49 22.5 Q51 23.8 51 26 L51 42 Q51 44.2 49 45.5 L32 55 L15 45.5 Q13 44.2 13 42 L13 26 Q13 23.8 15 22.5 Z"
            fill={`url(#${highlightId})`}
          />
        </>
      );
    case "cloud":
      return (
        <>
          <path
            d="M21 50 C14.5 50 11 45.5 11 40 C11 35.5 13.8 32 17.8 30.8 C17.6 22.5 23.8 16 32 16 C40.2 16 46.4 22.5 46.2 30.8 C50.2 32 53 35.5 53 40 C53 45.5 49.5 50 43 50 Z"
            fill={fill}
          />
          <path
            d="M21 50 C14.5 50 11 45.5 11 40 C11 35.5 13.8 32 17.8 30.8 C17.6 22.5 23.8 16 32 16 C40.2 16 46.4 22.5 46.2 30.8 C50.2 32 53 35.5 53 40 C53 45.5 49.5 50 43 50 Z"
            fill={`url(#${highlightId})`}
          />
        </>
      );
    case "dome":
      return (
        <>
          <path
            d="M14 35 C14 23 22 15 32 15 C42 15 50 23 50 35 L50 45 C50 49.5 46.5 52 42 52 L22 52 C17.5 52 14 49.5 14 45 Z"
            fill={fill}
          />
          <path
            d="M14 35 C14 23 22 15 32 15 C42 15 50 23 50 35 L50 45 C50 49.5 46.5 52 42 52 L22 52 C17.5 52 14 49.5 14 45 Z"
            fill={`url(#${highlightId})`}
          />
        </>
      );
    case "orb":
      return (
        <>
          <circle cx="32" cy="34" r="19" fill={fill} />
          <circle cx="32" cy="34" r="19" fill={`url(#${highlightId})`} />
        </>
      );
    case "squircle":
    default:
      return (
        <>
          <rect x="13" y="16" width="38" height="36" rx="13" fill={fill} />
          <rect
            x="13"
            y="16"
            width="38"
            height="36"
            rx="13"
            fill={`url(#${highlightId})`}
          />
        </>
      );
  }
}

function EyesLayer({ eyes }: { eyes: string }) {
  const ink = "#0b0d12";
  switch (eyes) {
    case "arcs":
      return (
        <g
          fill="none"
          stroke={ink}
          strokeWidth="3.2"
          strokeLinecap="round"
        >
          <path d="M21.5 34.5 Q25 30 28.5 34.5" />
          <path d="M35.5 34.5 Q39 30 42.5 34.5" />
        </g>
      );
    case "visor":
      return (
        <g>
          <rect x="19" y="29" width="26" height="9" rx="4.5" fill={ink} />
          <circle cx="26" cy="33.5" r="2.2" fill="#f8fafc" />
          <circle cx="38" cy="33.5" r="2.2" fill="#f8fafc" />
        </g>
      );
    case "focused":
      return (
        <g fill={ink}>
          <rect x="21.5" y="30.5" width="6.5" height="6" rx="2.5" />
          <rect x="36" y="30.5" width="6.5" height="6" rx="2.5" />
          <circle cx="26" cy="32.3" r="1.1" fill="#ffffff" opacity="0.85" />
          <circle cx="40.5" cy="32.3" r="1.1" fill="#ffffff" opacity="0.85" />
        </g>
      );
    case "wink":
      return (
        <g>
          <circle cx="25" cy="33.5" r="3.2" fill={ink} />
          <circle cx="26.1" cy="32.3" r="1" fill="#ffffff" opacity="0.85" />
          <path
            d="M35.5 34 Q39 30.5 42.5 34"
            fill="none"
            stroke={ink}
            strokeWidth="3"
            strokeLinecap="round"
          />
        </g>
      );
    case "wide":
      return (
        <g>
          <circle cx="25" cy="33" r="4.4" fill="#ffffff" />
          <circle cx="39" cy="33" r="4.4" fill="#ffffff" />
          <circle cx="25.6" cy="33.2" r="2.4" fill={ink} />
          <circle cx="39.6" cy="33.2" r="2.4" fill={ink} />
        </g>
      );
    case "dots":
    default:
      return (
        <g fill={ink}>
          <circle cx="25" cy="33.5" r="3.2" />
          <circle cx="39" cy="33.5" r="3.2" />
          <circle cx="26.1" cy="32.2" r="1" fill="#ffffff" opacity="0.8" />
          <circle cx="40.1" cy="32.2" r="1" fill="#ffffff" opacity="0.8" />
        </g>
      );
  }
}

function MouthLayer({ mouth }: { mouth: string }) {
  const ink = "#0b0d12";
  switch (mouth) {
    case "none":
      return null;
    case "flat":
      return (
        <line
          x1="27.5"
          y1="42.5"
          x2="36.5"
          y2="42.5"
          stroke={ink}
          strokeWidth="2.6"
          strokeLinecap="round"
        />
      );
    case "cat":
      return (
        <path
          d="M26 41.5 Q29 45 32 41.8 Q35 45 38 41.5"
          fill="none"
          stroke={ink}
          strokeWidth="2.4"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      );
    case "wave":
      return (
        <path
          d="M25.5 42.5 Q27.8 39.5 30 42.5 T34.5 42.5 T38.5 42.5"
          fill="none"
          stroke={ink}
          strokeWidth="2.3"
          strokeLinecap="round"
        />
      );
    case "oh":
      return <circle cx="32" cy="42.5" r="2.6" fill={ink} />;
    case "smile":
    default:
      return (
        <path
          d="M27.5 41.5 Q32 45.8 36.5 41.5"
          fill="none"
          stroke={ink}
          strokeWidth="2.6"
          strokeLinecap="round"
        />
      );
  }
}

function AccessoryLayer({
  accessory,
  color,
}: {
  accessory: string;
  color: string;
}) {
  switch (accessory) {
    case "antenna":
      return (
        <g>
          <line
            x1="32"
            y1="16"
            x2="32"
            y2="9"
            stroke="#e2e8f0"
            strokeWidth="2.4"
            strokeLinecap="round"
          />
          <circle cx="32" cy="7.5" r="3" fill={color} stroke="#ffffff" strokeWidth="1.2" />
        </g>
      );
    case "dual_antenna":
      return (
        <g>
          <line
            x1="24"
            y1="17"
            x2="20"
            y2="9"
            stroke="#e2e8f0"
            strokeWidth="2.2"
            strokeLinecap="round"
          />
          <line
            x1="40"
            y1="17"
            x2="44"
            y2="9"
            stroke="#e2e8f0"
            strokeWidth="2.2"
            strokeLinecap="round"
          />
          <circle cx="19.5" cy="8" r="2.4" fill={color} stroke="#ffffff" strokeWidth="1" />
          <circle cx="44.5" cy="8" r="2.4" fill={color} stroke="#ffffff" strokeWidth="1" />
        </g>
      );
    case "halo":
      return (
        <ellipse
          cx="32"
          cy="10"
          rx="12"
          ry="3.2"
          fill="none"
          stroke="#fde68a"
          strokeWidth="2.4"
        />
      );
    case "headphones":
      return (
        <g>
          <path
            d="M12.5 34 C12.5 18 20.5 10.5 32 10.5 C43.5 10.5 51.5 18 51.5 34"
            fill="none"
            stroke="#cbd5e1"
            strokeWidth="2.8"
            strokeLinecap="round"
          />
          <rect x="8.5" y="28" width="5.5" height="12" rx="2.75" fill="#e2e8f0" />
          <rect x="50" y="28" width="5.5" height="12" rx="2.75" fill="#e2e8f0" />
        </g>
      );
    case "crown":
      return (
        <path
          d="M22 16 L24 8 L28.5 12.5 L32 7 L35.5 12.5 L40 8 L42 16 Z"
          fill="#fbbf24"
          stroke="#fef3c7"
          strokeWidth="1"
          strokeLinejoin="round"
        />
      );
    case "sprout":
      return (
        <g>
          <path
            d="M32 16 Q32 10 34 8"
            fill="none"
            stroke="#34d399"
            strokeWidth="2.2"
            strokeLinecap="round"
          />
          <ellipse
            cx="28"
            cy="9.5"
            rx="4.2"
            ry="2.2"
            transform="rotate(-24 28 9.5)"
            fill="#34d399"
          />
          <ellipse
            cx="36.8"
            cy="9.2"
            rx="4.2"
            ry="2.2"
            transform="rotate(24 36.8 9.2)"
            fill="#6ee7b7"
          />
        </g>
      );
    case "none":
    default:
      return null;
  }
}

export function BotAvatarSvg({
  recipe,
  size = 32,
  className = "",
}: BotAvatarSvgProps) {
  const uid = useId().replace(/:/g, "");
  const color = normalizeHex(recipe.color);
  const bgId = `bg-${uid}`;
  const glowId = `glow-${uid}`;
  const hiId = `hi-${uid}`;

  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 64 64"
      width={size}
      height={size}
      className={className}
      aria-hidden="true"
    >
      <defs>
        <linearGradient id={bgId} x1="0" y1="0" x2="1" y2="1">
          <stop offset="0%" stopColor={color} stopOpacity="0.28" />
          <stop offset="100%" stopColor="#0f1116" stopOpacity="1" />
        </linearGradient>
        <radialGradient id={glowId} cx="50%" cy="48%" r="54%">
          <stop offset="0%" stopColor={color} stopOpacity="0.34" />
          <stop offset="100%" stopColor="#12141a" stopOpacity="1" />
        </radialGradient>
        <linearGradient id={hiId} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="#ffffff" stopOpacity="0.32" />
          <stop offset="45%" stopColor="#ffffff" stopOpacity="0.04" />
          <stop offset="100%" stopColor="#000000" stopOpacity="0.2" />
        </linearGradient>
      </defs>

      {recipe.backdrop === "gradient" ? (
        <rect x="0" y="0" width="64" height="64" rx="14" fill={`url(#${bgId})`} />
      ) : recipe.backdrop === "glow" ? (
        <rect x="0" y="0" width="64" height="64" rx="14" fill={`url(#${glowId})`} />
      ) : recipe.backdrop === "rim" ? (
        <rect
          x="1"
          y="1"
          width="62"
          height="62"
          rx="13"
          fill="#101217"
          stroke={color}
          strokeOpacity="0.4"
          strokeWidth="2"
        />
      ) : (
        <rect x="0" y="0" width="64" height="64" rx="14" fill="#151820" />
      )}

      <BodyShape shape={recipe.shape} fill={color} highlightId={hiId} />
      <EyesLayer eyes={recipe.eyes} />
      <MouthLayer mouth={recipe.mouth} />
      <AccessoryLayer accessory={recipe.accessory} color={color} />
    </svg>
  );
}

/**
 * Rasterizes a live `<svg>` element (from the Studio preview) into a 256×256 PNG
 * base64 data URI strictly client-side so raw SVGs are never uploaded or stored.
 */
export async function rasterizeSvgElementToPngDataUrl(
  svgEl: SVGSVGElement,
  size = 256,
): Promise<string> {
  const clone = svgEl.cloneNode(true) as SVGSVGElement;
  clone.setAttribute("width", String(size));
  clone.setAttribute("height", String(size));
  if (!clone.getAttribute("xmlns")) {
    clone.setAttribute("xmlns", "http://www.w3.org/2000/svg");
  }
  const serialized = new XMLSerializer().serializeToString(clone);
  const blob = new Blob([serialized], {
    type: "image/svg+xml;charset=utf-8",
  });
  const url = URL.createObjectURL(blob);

  try {
    const img = await new Promise<HTMLImageElement>((resolve, reject) => {
      const image = new Image();
      image.onload = () => resolve(image);
      image.onerror = () => reject(new Error("Failed to render avatar SVG"));
      image.src = url;
    });
    const canvas = document.createElement("canvas");
    canvas.width = size;
    canvas.height = size;
    const ctx = canvas.getContext("2d");
    if (!ctx) {
      throw new Error("Canvas 2D context unavailable");
    }
    ctx.drawImage(img, 0, 0, size, size);
    return canvas.toDataURL("image/png");
  } finally {
    URL.revokeObjectURL(url);
  }
}
