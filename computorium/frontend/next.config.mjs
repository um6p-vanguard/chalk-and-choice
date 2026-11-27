import fs from "node:fs";

const service = JSON.parse(fs.readFileSync(new URL("../service.config.json", import.meta.url), "utf8"));
const slug = process.env.SERVICE_SLUG || service.slug;
if (!/^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/.test(slug)) throw new Error("Invalid service slug");
const apiOrigin = (process.env.NEXT_PUBLIC_API_ORIGIN || "").replace(/\/$/, "");
if (apiOrigin) {
  const url = new URL(apiOrigin);
  if (!["http:", "https:"].includes(url.protocol) || !["localhost", "127.0.0.1", "[::1]"].includes(url.hostname) || url.username || url.password || url.pathname !== "/" || url.search || url.hash) {
    throw new Error("A public API origin is only for explicitly configured loopback development; production uses same-origin paths.");
  }
}
const portalOrigin = (process.env.NEXT_PUBLIC_PORTAL_ORIGIN || "").replace(/\/$/, "");
if (portalOrigin) {
  const url = new URL(portalOrigin);
  if (!["http:", "https:"].includes(url.protocol) || url.username || url.password || url.pathname !== "/" || url.search || url.hash) throw new Error("Use a public portal origin without a path or credentials");
}

export default {
  basePath: `/${slug}`,
  output: "standalone",
  poweredByHeader: false,
  env: {
    NEXT_PUBLIC_SERVICE_SLUG: slug,
    NEXT_PUBLIC_PRODUCT_NAME: service.displayName,
    NEXT_PUBLIC_API_ORIGIN: apiOrigin,
    NEXT_PUBLIC_PORTAL_ORIGIN: portalOrigin,
  },
  async headers() {
    return [{ source: "/:path*", headers: [
      { key: "X-Content-Type-Options", value: "nosniff" },
      { key: "Referrer-Policy", value: "same-origin" },
      { key: "X-Frame-Options", value: "DENY" },
      { key: "Content-Security-Policy", value: `default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self' ${apiOrigin}; img-src 'self' data:; font-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'` },
    ] }];
  },
};
