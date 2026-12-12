import { describe, expect, it } from "bun:test";
import { chartFileName } from "./components/charts/ChartExport";

const WHEN = new Date("2026-03-10T09:30:00.000Z");

describe("chart export filenames", () => {
  it("slugs the chart title and stamps the date", () => {
    expect(chartFileName("Severity breakdown", "png", WHEN)).toBe("hbs-severity-breakdown-2026-03-10.png");
    expect(chartFileName("Risk trend", "svg", WHEN)).toBe("hbs-risk-trend-2026-03-10.svg");
  });

  it("collapses punctuation and repeated separators", () => {
    expect(chartFileName("Findings / severity (top 10)!", "svg", WHEN)).toBe(
      "hbs-findings-severity-top-10-2026-03-10.svg",
    );
  });

  it("falls back to a stable name when nothing usable remains", () => {
    expect(chartFileName("", "png", WHEN)).toBe("hbs-chart-2026-03-10.png");
    expect(chartFileName("!!!", "png", WHEN)).toBe("hbs-chart-2026-03-10.png");
  });

  it("bounds the slug length so the filename stays usable", () => {
    const long = "a".repeat(200);
    const name = chartFileName(`Vertical ${long}`, "svg", WHEN);
    const slug = name.replace(/^hbs-/, "").replace(/-2026-03-10\.svg$/, "");
    expect(slug.length).toBeLessThanOrEqual(60);
    expect(name.endsWith("-2026-03-10.svg")).toBe(true);
  });

  it("keeps a non-alphanumeric boundary out of the leading dash", () => {
    expect(chartFileName("— Host heatmap —", "png", WHEN)).toBe("hbs-host-heatmap-2026-03-10.png");
  });
});
