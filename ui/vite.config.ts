import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// In development the UI calls the API through this proxy (same origin, no CORS needed);
// in production `swarm-eval serve` serves the built bundle and the API together.
export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    host: "127.0.0.1",
    port: 5173,
    strictPort: true,
    proxy: { "/api": "http://127.0.0.1:8000" },
  },
  build: {
    // No inline scripts: the API's Content-Security-Policy allows only same-origin files.
    modulePreload: { polyfill: false },
    sourcemap: false,
  },
});
