import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// devUrl в tauri.conf.json должен совпадать с портом dev-сервера.
export default defineConfig({
  plugins: [react(), tailwindcss()],
  clearScreen: false,
  server: {
    port: 1420,
    strictPort: true,
    watch: {
      ignored: ["**/src-tauri/**", "**/.myc/**"],
    },
  },
  build: {
    outDir: "dist",
    target: "safari15",
    sourcemap: false,
  },
});
