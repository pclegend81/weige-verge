import jsQR from "jsqr";

interface DecodedImageSource {
  width: number;
  height: number;
  drawTo: (
    ctx: CanvasRenderingContext2D,
    sx: number,
    sy: number,
    sw: number,
    sh: number,
    dx: number,
    dy: number,
    dw: number,
    dh: number
  ) => void;
  cleanup: () => void;
}

async function loadImageSource(blob: Blob): Promise<DecodedImageSource> {
  if (typeof createImageBitmap === "function") {
    try {
      const bmp = await createImageBitmap(blob);
      return {
        width: bmp.width,
        height: bmp.height,
        drawTo: (ctx, sx, sy, sw, sh, dx, dy, dw, dh) =>
          ctx.drawImage(bmp, sx, sy, sw, sh, dx, dy, dw, dh),
        cleanup: () => bmp.close(),
      };
    } catch {
      // Fall back to HTMLImageElement below
    }
  }

  const objectUrl = URL.createObjectURL(blob);
  try {
    const img = await new Promise<HTMLImageElement>((resolve, reject) => {
      const el = new Image();
      el.onload = () => resolve(el);
      el.onerror = () => reject(new Error("无法加载图片文件"));
      el.src = objectUrl;
    });
    return {
      width: img.naturalWidth || img.width,
      height: img.naturalHeight || img.height,
      drawTo: (ctx, sx, sy, sw, sh, dx, dy, dw, dh) =>
        ctx.drawImage(img, sx, sy, sw, sh, dx, dy, dw, dh),
      cleanup: () => URL.revokeObjectURL(objectUrl),
    };
  } catch (err) {
    URL.revokeObjectURL(objectUrl);
    throw err;
  }
}

function tryDecodeCanvas(
  canvas: HTMLCanvasElement,
  ctx: CanvasRenderingContext2D,
  highContrast = false
): string | null {
  const { width, height } = canvas;
  if (width < 16 || height < 16) return null;
  const imgData = ctx.getImageData(0, 0, width, height);
  const data = imgData.data;

  if (highContrast) {
    // Compute mean luminance for simple threshold binarization (helps colored / low-contrast QR images)
    let sum = 0;
    const pixels = width * height;
    for (let i = 0; i < data.length; i += 4) {
      sum += data[i] * 0.299 + data[i + 1] * 0.587 + data[i + 2] * 0.114;
    }
    const threshold = pixels > 0 ? sum / pixels : 128;
    const bin = new Uint8ClampedArray(data.length);
    for (let i = 0; i < data.length; i += 4) {
      const lum = data[i] * 0.299 + data[i + 1] * 0.587 + data[i + 2] * 0.114;
      const v = lum >= threshold ? 255 : 0;
      bin[i] = v;
      bin[i + 1] = v;
      bin[i + 2] = v;
      bin[i + 3] = 255;
    }
    const res = jsQR(bin, width, height, { inversionAttempts: "attemptBoth" });
    return res?.data?.trim() || null;
  }

  const res = jsQR(data, width, height, { inversionAttempts: "attemptBoth" });
  return res?.data?.trim() || null;
}

function renderAndDecode(
  src: DecodedImageSource,
  sx: number,
  sy: number,
  sw: number,
  sh: number,
  targetW: number,
  targetH: number,
  smooth: boolean,
  highContrast = false
): string | null {
  const w = Math.max(16, Math.round(targetW));
  const h = Math.max(16, Math.round(targetH));
  const canvas = document.createElement("canvas");
  canvas.width = w;
  canvas.height = h;
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  if (!ctx) return null;

  // Fill white first so transparent QR PNGs do not turn black-on-black
  ctx.fillStyle = "#FFFFFF";
  ctx.fillRect(0, 0, w, h);
  ctx.imageSmoothingEnabled = smooth;
  src.drawTo(ctx, sx, sy, sw, sh, 0, 0, w, h);

  return tryDecodeCanvas(canvas, ctx, highContrast);
}

/**
 * 离线解析图片（文件、截图或剪贴板图片）中的二维码内容。
 * 自动兼容透明背景 PNG、暗色反白二维码、4K 大图以及网页弹窗截图中的局部二维码。
 */
export async function decodeQrFromBlob(blob: Blob): Promise<string | null> {
  const src = await loadImageSource(blob);
  try {
    const { width, height } = src;
    if (width < 16 || height < 16) return null;
    const maxDim = Math.max(width, height);

    // 1. Native resolution (when reasonable)
    if (maxDim <= 1600) {
      const hit = renderAndDecode(src, 0, 0, width, height, width, height, false);
      if (hit) return hit;
    }

    // 2. Downscaled passes (handles 4K/HiDPI screenshots)
    for (const limit of [1200, 800, 520]) {
      if (maxDim > limit) {
        const scale = limit / maxDim;
        const hit = renderAndDecode(
          src,
          0,
          0,
          width,
          height,
          width * scale,
          height * scale,
          true
        );
        if (hit) return hit;
      }
    }

    // 3. Upscaled crisp pass (handles tiny webpage QR thumbnails)
    if (maxDim < 420) {
      const hit = renderAndDecode(src, 0, 0, width, height, width * 2, height * 2, false);
      if (hit) return hit;
    }

    // 4. High-contrast binarized full image (handles colored / faint QR codes)
    {
      const scale = maxDim > 1000 ? 1000 / maxDim : 1;
      const hit = renderAndDecode(
        src,
        0,
        0,
        width,
        height,
        width * scale,
        height * scale,
        true,
        true
      );
      if (hit) return hit;
    }

    // 5. Center & overlapping quadrant crops (handles full-window screenshots containing a QR popup)
    const regions: Array<[number, number, number, number]> = [
      [width * 0.2, height * 0.2, width * 0.6, height * 0.6],
      [0, 0, width * 0.6, height * 0.6],
      [width * 0.4, 0, width * 0.6, height * 0.6],
      [0, height * 0.4, width * 0.6, height * 0.6],
      [width * 0.4, height * 0.4, width * 0.6, height * 0.6],
    ];
    for (const [rx, ry, rw, rh] of regions) {
      const rMax = Math.max(rw, rh);
      const scale = rMax > 900 ? 900 / rMax : rMax < 320 ? 2 : 1;
      const hit = renderAndDecode(
        src,
        rx,
        ry,
        rw,
        rh,
        rw * scale,
        rh * scale,
        scale < 1
      );
      if (hit) return hit;
    }

    // 6. Optional browser BarcodeDetector fallback (if available in WebView2)
    const DetectorCtor = (
      window as unknown as {
        BarcodeDetector?: new (opts: { formats: string[] }) => {
          detect: (src: ImageBitmapSource) => Promise<Array<{ rawValue?: string }>>;
        };
      }
    ).BarcodeDetector;
    if (DetectorCtor) {
      try {
        const detector = new DetectorCtor({ formats: ["qr_code"] });
        const bmp = await createImageBitmap(blob);
        try {
          const codes = await detector.detect(bmp);
          const first = codes.find((c) => c.rawValue && c.rawValue.trim())?.rawValue?.trim();
          if (first) return first;
        } finally {
          bmp.close();
        }
      } catch {
        // Ignore unsupported BarcodeDetector errors
      }
    }

    return null;
  } finally {
    src.cleanup();
  }
}

export function looksLikeRemoteSubOrDeepLink(text: string): boolean {
  const t = text.trim();
  if (!t || t.includes("\n") || t.includes("\r")) return false;
  const lower = t.toLowerCase();
  if (
    lower.startsWith("sub://") ||
    lower.startsWith("clash://") ||
    lower.startsWith("clashmeta://") ||
    lower.startsWith("mihomo://") ||
    lower.startsWith("flclash://") ||
    lower.startsWith("sparkle://") ||
    lower.startsWith("clash-verge://") ||
    lower.startsWith("clashverge://") ||
    lower.startsWith("clashparty://") ||
    lower.startsWith("clashmi://") ||
    lower.startsWith("surfboard://") ||
    lower.startsWith("v2rayng://")
  ) {
    return true;
  }
  if (lower.startsWith("shadowrocket://")) {
    const rest = lower.slice("shadowrocket://".length);
    return (
      rest.startsWith("add/sub://") ||
      rest.startsWith("add/http://") ||
      rest.startsWith("add/https://") ||
      rest.includes("url=http")
    );
  }
  return lower.startsWith("http://") || lower.startsWith("https://");
}
