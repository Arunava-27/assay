import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";
// YARA (1.2 MB) and Capstone (3.3 MB of WebAssembly) are each loaded only when first used, so their size does not slow the first page.
export default defineConfig({ plugins: [react(), tailwindcss()], base: "./", build: { chunkSizeWarningLimit: 1300 } });
