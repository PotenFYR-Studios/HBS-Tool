import { useState, type RefObject } from "react";
import { Download, Loader2 } from "lucide-react";
import { Button, useToast } from "../ui";

// Chart exports (README roadmap).
//
// Recharts renders inline SVG, so a chart can be exported without a server-side
// renderer: clone the live <svg>, bake the *computed* fill/stroke colours into
// attributes (the theme uses CSS variables, which mean nothing outside the
// page), serialize it, and for PNG draw it into a canvas at 2x.
//
// Everything here is client-side on purpose: no new dependency, no rasteriser
// service, and the exported pixels are exactly what the operator sees.

/** Downloads are named after the chart title, so a folder of exports is readable. */
export function chartFileName(title: string, extension: "svg" | "png", when: Date = new Date()): string {
  const slug =
    title
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 60) || "chart";
  const stamp = when.toISOString().slice(0, 10);
  return `hbs-${slug}-${stamp}.${extension}`;
}

/** First ancestor with a real background, so PNGs are not transparent. */
export function resolveBackground(element: Element | null): string {
  let node: Element | null = element;
  while (node) {
    const colour = getComputedStyle(node).backgroundColor;
    if (colour && colour !== "transparent" && colour !== "rgba(0, 0, 0, 0)") return colour;
    node = node.parentElement;
  }
  return "#0b0f14";
}

const PAINTED_PROPERTIES = [
  "fill",
  "stroke",
  "stroke-width",
  "stroke-dasharray",
  "opacity",
  "font-family",
  "font-size",
  "font-weight",
  "text-anchor",
  "dominant-baseline",
] as const;

/**
 * Serialize the chart SVG with resolved colours. `source` is the live element,
 * `clone` its copy: computed styles are read from the live tree and applied to
 * the copy, element by element, in the same document order.
 */
export function serializeChartSvg(source: SVGSVGElement, width: number, height: number): string {
  const clone = source.cloneNode(true) as SVGSVGElement;
  clone.setAttribute("xmlns", "http://www.w3.org/2000/svg");
  clone.setAttribute("width", String(width));
  clone.setAttribute("height", String(height));
  if (!clone.getAttribute("viewBox")) clone.setAttribute("viewBox", `0 0 ${width} ${height}`);

  const sourceNodes = [source, ...Array.from(source.querySelectorAll("*"))];
  const cloneNodes = [clone, ...Array.from(clone.querySelectorAll("*"))];
  for (let index = 0; index < Math.min(sourceNodes.length, cloneNodes.length); index += 1) {
    const live = sourceNodes[index];
    const copy = cloneNodes[index] as SVGElement;
    if (!live || !copy || !("style" in copy)) continue;
    const computed = getComputedStyle(live as Element);
    for (const property of PAINTED_PROPERTIES) {
      const value = computed.getPropertyValue(property);
      if (value && value !== "none" && value !== "normal" && value !== "auto") {
        copy.style.setProperty(property, value);
      }
    }
    // Presentation attributes written as `var(--token)` survive cloning and
    // mean nothing outside the page, so replace each with its computed value.
    for (const attribute of Array.from(copy.attributes)) {
      if (!attribute.value.includes("var(")) continue;
      const resolved = computed.getPropertyValue(attribute.name);
      if (resolved) copy.setAttribute(attribute.name, resolved);
      else copy.removeAttribute(attribute.name);
    }
  }
  return new XMLSerializer().serializeToString(clone);
}

function download(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  // Give the browser a tick to start the download before revoking.
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function rasterize(svg: string, width: number, height: number, background: string): Promise<Blob> {
  const scale = 2;
  const image = new Image();
  const source = new Blob([svg], { type: "image/svg+xml;charset=utf-8" });
  const url = URL.createObjectURL(source);
  try {
    await new Promise<void>((resolve, reject) => {
      image.onload = () => resolve();
      image.onerror = () => reject(new Error("could not rasterize the chart"));
      image.src = url;
    });
    const canvas = document.createElement("canvas");
    canvas.width = Math.max(1, Math.round(width * scale));
    canvas.height = Math.max(1, Math.round(height * scale));
    const context = canvas.getContext("2d");
    if (!context) throw new Error("canvas is unavailable");
    context.fillStyle = background;
    context.fillRect(0, 0, canvas.width, canvas.height);
    context.drawImage(image, 0, 0, canvas.width, canvas.height);
    return await new Promise<Blob>((resolve, reject) => {
      canvas.toBlob((blob) => (blob ? resolve(blob) : reject(new Error("canvas export failed"))), "image/png");
    });
  } finally {
    URL.revokeObjectURL(url);
  }
}

export type ChartExportProps = {
  /** Container that holds the rendered chart. */
  containerRef: RefObject<HTMLElement | null>;
  /** Used for the download filename. */
  title: string;
};

/** SVG / PNG download buttons for a chart card. */
export function ChartExport({ containerRef, title }: ChartExportProps) {
  const [busy, setBusy] = useState(false);
  const toast = useToast();

  const run = async (extension: "svg" | "png") => {
    const container = containerRef.current;
    const svg = container?.querySelector("svg");
    if (!container || !svg) {
      toast.error("Nothing to export", { description: "The chart is not rendered right now." });
      return;
    }
    setBusy(true);
    try {
      const rect = svg.getBoundingClientRect();
      const width = Math.max(1, Math.round(rect.width || svg.clientWidth || 320));
      const height = Math.max(1, Math.round(rect.height || svg.clientHeight || 200));
      const text = serializeChartSvg(svg, width, height);
      const filename = chartFileName(title, extension);
      if (extension === "svg") {
        download(new Blob([text], { type: "image/svg+xml;charset=utf-8" }), filename);
      } else {
        download(await rasterize(text, width, height, resolveBackground(container)), filename);
      }
    } catch (error) {
      toast.error("Could not export the chart", {
        description: error instanceof Error ? error.message : "Unknown error",
      });
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <Button
        size="sm"
        variant="ghost"
        onClick={() => void run("svg")}
        disabled={busy}
        aria-label={`Download ${title} as SVG`}
      >
        {busy ? <Loader2 aria-hidden className="animate-spin" /> : <Download aria-hidden />}
        SVG
      </Button>
      <Button
        size="sm"
        variant="ghost"
        onClick={() => void run("png")}
        disabled={busy}
        aria-label={`Download ${title} as PNG`}
      >
        PNG
      </Button>
    </>
  );
}
