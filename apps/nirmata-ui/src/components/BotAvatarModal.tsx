import { useEffect, useRef, useState } from "react";
import {
  Dices,
  ImagePlus,
  RotateCcw,
  Sparkles,
  Trash2,
  Upload,
  X,
  ZoomIn,
} from "lucide-react";
import {
  AVATAR_ACCESSORIES,
  AVATAR_BACKDROPS,
  AVATAR_COLORS,
  AVATAR_EYES,
  AVATAR_MOUTHS,
  AVATAR_SHAPES,
  defaultRecipeForBot,
  randomRecipe,
} from "../avatar/botAvatarPresets";
import {
  BotAvatarSvg,
  rasterizeSvgElementToPngDataUrl,
} from "../avatar/BotAvatarSvg";
import type { BotAvatarRecipe, BotSummary } from "../types";

interface BotAvatarModalProps {
  bot: BotSummary;
  onSave: (
    botId: string,
    pngBase64: string,
    recipe: BotAvatarRecipe | null,
  ) => Promise<void>;
  onRemove: (botId: string) => Promise<void>;
  onClose: () => void;
}

type StudioTab = "design" | "upload";

const EXPORT_SIZE = 256;
const CROP_PREVIEW_SIZE = 180;
const ALLOWED_UPLOAD_TYPES = new Set([
  "image/png",
  "image/jpeg",
  "image/webp",
  "image/gif",
]);

export function BotAvatarModal({
  bot,
  onSave,
  onRemove,
  onClose,
}: BotAvatarModalProps) {
  const [tab, setTab] = useState<StudioTab>("design");
  const [recipe, setRecipe] = useState<BotAvatarRecipe>(() =>
    bot.avatar_recipe ? { ...bot.avatar_recipe } : defaultRecipeForBot(bot.id),
  );
  const [saving, setSaving] = useState(false);
  const [removing, setRemoving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Upload & crop state
  const [uploadedImg, setUploadedImg] = useState<HTMLImageElement | null>(null);
  const [uploadedName, setUploadedName] = useState<string | null>(null);
  const [zoom, setZoom] = useState(1);
  const [offset, setOffset] = useState({ x: 0, y: 0 });
  const [dragging, setDragging] = useState(false);
  const dragStartRef = useRef({ x: 0, y: 0, ox: 0, oy: 0 });

  const svgHostRef = useRef<HTMLDivElement | null>(null);
  const cropCanvasRef = useRef<HTMLCanvasElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !saving && !removing) {
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [onClose, saving, removing]);

  // Draw cropped upload preview whenever image, zoom, or pan offset changes.
  useEffect(() => {
    const canvas = cropCanvasRef.current;
    if (!canvas || !uploadedImg) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const size = CROP_PREVIEW_SIZE;
    ctx.clearRect(0, 0, size, size);
    ctx.fillStyle = "#111318";
    ctx.fillRect(0, 0, size, size);

    const baseScale = Math.max(
      size / uploadedImg.naturalWidth,
      size / uploadedImg.naturalHeight,
    );
    const drawW = uploadedImg.naturalWidth * baseScale * zoom;
    const drawH = uploadedImg.naturalHeight * baseScale * zoom;
    const dx = (size - drawW) / 2 + offset.x;
    const dy = (size - drawH) / 2 + offset.y;
    ctx.drawImage(uploadedImg, dx, dy, drawW, drawH);
  }, [uploadedImg, zoom, offset]);

  const handleFile = (file: File) => {
    setError(null);
    if (!ALLOWED_UPLOAD_TYPES.has(file.type)) {
      setError(
        "Please upload a PNG, JPEG, WebP, or GIF image. (Raw SVG files are blocked for security — use the Design tab for vector bots.)",
      );
      return;
    }
    if (file.size > 10 * 1024 * 1024) {
      setError("Source image is too large (max 10 MB before cropping).");
      return;
    }
    const objectUrl = URL.createObjectURL(file);
    const img = new Image();
    img.onload = () => {
      URL.revokeObjectURL(objectUrl);
      setUploadedImg(img);
      setUploadedName(file.name);
      setZoom(1);
      setOffset({ x: 0, y: 0 });
    };
    img.onerror = () => {
      URL.revokeObjectURL(objectUrl);
      setError("Could not decode the selected image file.");
    };
    img.src = objectUrl;
  };

  const renderUploadToPngDataUrl = (): string => {
    if (!uploadedImg) {
      throw new Error("Please select an image to upload.");
    }
    const canvas = document.createElement("canvas");
    canvas.width = EXPORT_SIZE;
    canvas.height = EXPORT_SIZE;
    const ctx = canvas.getContext("2d");
    if (!ctx) {
      throw new Error("Canvas 2D context unavailable.");
    }
    const ratio = EXPORT_SIZE / CROP_PREVIEW_SIZE;
    const baseScale = Math.max(
      EXPORT_SIZE / uploadedImg.naturalWidth,
      EXPORT_SIZE / uploadedImg.naturalHeight,
    );
    const drawW = uploadedImg.naturalWidth * baseScale * zoom;
    const drawH = uploadedImg.naturalHeight * baseScale * zoom;
    const dx = (EXPORT_SIZE - drawW) / 2 + offset.x * ratio;
    const dy = (EXPORT_SIZE - drawH) / 2 + offset.y * ratio;
    ctx.drawImage(uploadedImg, dx, dy, drawW, drawH);
    return canvas.toDataURL("image/png");
  };

  const handleSave = async () => {
    setError(null);
    setSaving(true);
    try {
      if (tab === "design") {
        const svgEl = svgHostRef.current?.querySelector("svg");
        if (!svgEl) {
          throw new Error("Avatar preview not ready.");
        }
        const pngDataUrl = await rasterizeSvgElementToPngDataUrl(
          svgEl,
          EXPORT_SIZE,
        );
        await onSave(bot.id, pngDataUrl, recipe);
      } else {
        const pngDataUrl = renderUploadToPngDataUrl();
        await onSave(bot.id, pngDataUrl, null);
      }
      onClose();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Failed to save bot avatar.",
      );
    } finally {
      setSaving(false);
    }
  };

  const handleRemove = async () => {
    setError(null);
    setRemoving(true);
    try {
      await onRemove(bot.id);
      onClose();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Failed to remove custom avatar.",
      );
    } finally {
      setRemoving(false);
    }
  };

  const hasCustomAvatar = Boolean(bot.avatar_version);

  return (
    <div
      className="avatar-modal-backdrop"
      role="presentation"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget && !saving && !removing) {
          onClose();
        }
      }}
    >
      <div
        className="avatar-modal"
        role="dialog"
        aria-modal="true"
        aria-label={`Customize avatar for ${bot.name}`}
      >
        <div className="avatar-modal-header">
          <div className="avatar-modal-title-group">
            <Sparkles size={15} strokeWidth={1.7} aria-hidden="true" />
            <h2 className="avatar-modal-title">
              Customize Avatar · {bot.name}
            </h2>
          </div>
          <button
            type="button"
            className="icon-btn-subtle"
            onClick={onClose}
            disabled={saving || removing}
            aria-label="Close avatar studio"
          >
            <X size={15} strokeWidth={1.7} />
          </button>
        </div>

        <div className="avatar-modal-body">
          {/* Left Column: Live Previews */}
          <div className="avatar-studio-preview-col">
            <div className="avatar-studio-stage" ref={svgHostRef}>
              {tab === "design" ? (
                <BotAvatarSvg recipe={recipe} size={160} />
              ) : uploadedImg ? (
                <canvas
                  ref={cropCanvasRef}
                  width={CROP_PREVIEW_SIZE}
                  height={CROP_PREVIEW_SIZE}
                  className={`avatar-crop-canvas ${dragging ? "is-dragging" : ""}`}
                  onPointerDown={(e) => {
                    setDragging(true);
                    e.currentTarget.setPointerCapture(e.pointerId);
                    dragStartRef.current = {
                      x: e.clientX,
                      y: e.clientY,
                      ox: offset.x,
                      oy: offset.y,
                    };
                  }}
                  onPointerMove={(e) => {
                    if (!dragging) return;
                    setOffset({
                      x: dragStartRef.current.ox + (e.clientX - dragStartRef.current.x),
                      y: dragStartRef.current.oy + (e.clientY - dragStartRef.current.y),
                    });
                  }}
                  onPointerUp={(e) => {
                    setDragging(false);
                    e.currentTarget.releasePointerCapture(e.pointerId);
                  }}
                />
              ) : (
                <div className="avatar-upload-empty">
                  <ImagePlus size={26} strokeWidth={1.4} aria-hidden="true" />
                  <span>Select an image</span>
                </div>
              )}
            </div>

            {tab === "design" && (
              <>
                <div className="avatar-mini-previews">
                  <div className="avatar-mini-row">
                    <BotAvatarSvg recipe={recipe} size={30} />
                    <div className="avatar-mini-meta">
                      <span className="avatar-mini-name">{bot.name}</span>
                      <span className="avatar-mini-sub">Sidebar · 30px</span>
                    </div>
                  </div>
                  <div className="avatar-mini-row">
                    <BotAvatarSvg recipe={recipe} size={20} />
                    <div className="avatar-mini-meta">
                      <span className="avatar-mini-name mono">@{bot.id}</span>
                      <span className="avatar-mini-sub">Team Room · 20px</span>
                    </div>
                  </div>
                </div>

                <div className="avatar-preview-actions">
                  <button
                    type="button"
                    className="btn-xs btn-ghost"
                    onClick={() => setRecipe(randomRecipe())}
                  >
                    <Dices size={12} strokeWidth={1.7} aria-hidden="true" />
                    <span>Randomize</span>
                  </button>
                  <button
                    type="button"
                    className="btn-xs btn-ghost"
                    onClick={() => setRecipe(defaultRecipeForBot(bot.id))}
                  >
                    <RotateCcw size={12} strokeWidth={1.7} aria-hidden="true" />
                    <span>Default</span>
                  </button>
                </div>
              </>
            )}

            {tab === "upload" && uploadedImg && (
              <div className="avatar-crop-controls">
                <label className="avatar-zoom-label">
                  <ZoomIn size={13} strokeWidth={1.7} aria-hidden="true" />
                  <span>Zoom</span>
                  <input
                    type="range"
                    min={1}
                    max={3}
                    step={0.05}
                    value={zoom}
                    onChange={(e) => setZoom(Number(e.target.value))}
                  />
                </label>
                <span className="avatar-crop-hint">
                  Drag image to reposition · Saved as 256×256 PNG
                </span>
              </div>
            )}
          </div>

          {/* Right Column: Tabs & Controls */}
          <div className="avatar-studio-controls-col">
            <div className="avatar-studio-tabs" role="tablist">
              <button
                type="button"
                role="tab"
                aria-selected={tab === "design"}
                className={`avatar-studio-tab ${tab === "design" ? "active" : ""}`}
                onClick={() => {
                  setError(null);
                  setTab("design");
                }}
              >
                <Sparkles size={13} strokeWidth={1.7} aria-hidden="true" />
                <span>Design Bot</span>
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={tab === "upload"}
                className={`avatar-studio-tab ${tab === "upload" ? "active" : ""}`}
                onClick={() => {
                  setError(null);
                  setTab("upload");
                }}
              >
                <Upload size={13} strokeWidth={1.7} aria-hidden="true" />
                <span>Upload Image</span>
              </button>
            </div>

            {tab === "design" ? (
              <div className="avatar-designer-grid">
                <div className="avatar-option-group">
                  <span className="avatar-option-label">Shape</span>
                  <div className="avatar-chip-row">
                    {AVATAR_SHAPES.map((opt) => (
                      <button
                        key={opt.id}
                        type="button"
                        className={`avatar-chip ${
                          recipe.shape === opt.id ? "active" : ""
                        }`}
                        onClick={() =>
                          setRecipe((r) => ({ ...r, shape: opt.id }))
                        }
                      >
                        {opt.label}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="avatar-option-group">
                  <span className="avatar-option-label">Eyes</span>
                  <div className="avatar-chip-row">
                    {AVATAR_EYES.map((opt) => (
                      <button
                        key={opt.id}
                        type="button"
                        className={`avatar-chip ${
                          recipe.eyes === opt.id ? "active" : ""
                        }`}
                        onClick={() =>
                          setRecipe((r) => ({ ...r, eyes: opt.id }))
                        }
                      >
                        {opt.label}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="avatar-option-group">
                  <span className="avatar-option-label">Expression</span>
                  <div className="avatar-chip-row">
                    {AVATAR_MOUTHS.map((opt) => (
                      <button
                        key={opt.id}
                        type="button"
                        className={`avatar-chip ${
                          recipe.mouth === opt.id ? "active" : ""
                        }`}
                        onClick={() =>
                          setRecipe((r) => ({ ...r, mouth: opt.id }))
                        }
                      >
                        {opt.label}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="avatar-option-group">
                  <span className="avatar-option-label">Accessory</span>
                  <div className="avatar-chip-row">
                    {AVATAR_ACCESSORIES.map((opt) => (
                      <button
                        key={opt.id}
                        type="button"
                        className={`avatar-chip ${
                          recipe.accessory === opt.id ? "active" : ""
                        }`}
                        onClick={() =>
                          setRecipe((r) => ({ ...r, accessory: opt.id }))
                        }
                      >
                        {opt.label}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="avatar-option-group">
                  <span className="avatar-option-label">Color</span>
                  <div className="avatar-swatch-row">
                    {AVATAR_COLORS.map((swatch) => (
                      <button
                        key={swatch.hex}
                        type="button"
                        className={`avatar-swatch ${
                          recipe.color.toLowerCase() === swatch.hex
                            ? "active"
                            : ""
                        }`}
                        style={{ backgroundColor: swatch.hex }}
                        title={swatch.label}
                        aria-label={`Color ${swatch.label}`}
                        onClick={() =>
                          setRecipe((r) => ({ ...r, color: swatch.hex }))
                        }
                      />
                    ))}
                    <label
                      className="avatar-color-picker"
                      title="Custom hex color"
                    >
                      <input
                        type="color"
                        value={recipe.color}
                        aria-label="Custom accent color"
                        onChange={(e) =>
                          setRecipe((r) => ({ ...r, color: e.target.value }))
                        }
                      />
                    </label>
                  </div>
                </div>

                <div className="avatar-option-group">
                  <span className="avatar-option-label">Backdrop</span>
                  <div className="avatar-chip-row">
                    {AVATAR_BACKDROPS.map((opt) => (
                      <button
                        key={opt.id}
                        type="button"
                        className={`avatar-chip ${
                          recipe.backdrop === opt.id ? "active" : ""
                        }`}
                        onClick={() =>
                          setRecipe((r) => ({ ...r, backdrop: opt.id }))
                        }
                      >
                        {opt.label}
                      </button>
                    ))}
                  </div>
                </div>
              </div>
            ) : (
              <div className="avatar-upload-panel">
                <input
                  ref={fileInputRef}
                  type="file"
                  accept="image/png,image/jpeg,image/webp,image/gif"
                  className="sr-only"
                  onChange={(e) => {
                    const file = e.target.files?.[0];
                    if (file) handleFile(file);
                    e.target.value = "";
                  }}
                />
                <div
                  className="avatar-dropzone"
                  onDragOver={(e) => {
                    e.preventDefault();
                    e.stopPropagation();
                  }}
                  onDrop={(e) => {
                    e.preventDefault();
                    e.stopPropagation();
                    const file = e.dataTransfer.files?.[0];
                    if (file) handleFile(file);
                  }}
                  onClick={() => fileInputRef.current?.click()}
                  role="button"
                  tabIndex={0}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      fileInputRef.current?.click();
                    }
                  }}
                >
                  <Upload size={20} strokeWidth={1.5} aria-hidden="true" />
                  <div className="avatar-dropzone-title">
                    {uploadedName
                      ? `Loaded: ${uploadedName}`
                      : "Drop an image here or click to browse"}
                  </div>
                  <div className="avatar-dropzone-sub">
                    PNG, JPEG, WebP, or GIF · Cropped to 256×256 PNG locally
                  </div>
                </div>
                <p className="avatar-upload-security-note">
                  Stored outside the bot&apos;s sandboxed workspace at{" "}
                  <span className="mono">bots/{bot.id}/avatar.png</span>. Raw
                  SVG uploads are disabled to prevent script injection.
                </p>
              </div>
            )}
          </div>
        </div>

        {error && (
          <div className="avatar-modal-error" role="alert">
            {error}
          </div>
        )}

        <div className="avatar-modal-footer">
          <div>
            {hasCustomAvatar && (
              <button
                type="button"
                className="btn-xs btn-ghost avatar-remove-btn"
                onClick={() => void handleRemove()}
                disabled={saving || removing}
              >
                <Trash2 size={12} strokeWidth={1.7} aria-hidden="true" />
                <span>{removing ? "Removing…" : "Remove Custom"}</span>
              </button>
            )}
          </div>
          <div className="avatar-modal-footer-right">
            <button
              type="button"
              className="btn-sm btn-ghost"
              onClick={onClose}
              disabled={saving || removing}
            >
              Cancel
            </button>
            <button
              type="button"
              className="btn-sm btn-primary"
              onClick={() => void handleSave()}
              disabled={
                saving || removing || (tab === "upload" && !uploadedImg)
              }
            >
              {saving ? "Saving…" : "Save Avatar"}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
