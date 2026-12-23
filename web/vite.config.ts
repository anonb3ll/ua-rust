import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

// The build goes into the server crate's static folder and is committed, so
// `cargo build` needs no Node. The hub serves the files at /ui/static/app and
// the page itself at /ui/app (crates/ua-server/src/ui/spa.rs).
export default defineConfig(({ command }) => ({
  base: command === "build" ? "/ui/static/app/" : "/ui/app/",
  plugins: [react(), tailwindcss()],
  build: {
    outDir: "../crates/ua-server/static/app",
    emptyOutDir: true,
    // The hub's CSP allows no data: scripts or styles; emit every asset as a file.
    assetsInlineLimit: 0,
    modulePreload: { polyfill: false },
  },
  server: {
    // `ua serve` on its default port, or UA_HUB for another one.
    proxy: { "/api": process.env.UA_HUB ?? "http://127.0.0.1:8765" },
  },
  test: { environment: "jsdom" },
}));
