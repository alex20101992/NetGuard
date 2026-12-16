import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Build-ul ajunge direct în wwwroot-ul serverului (servit de ASP.NET Core).
// În dezvoltare (npm run dev), /api și /hubs sunt redirecționate către server.
export default defineConfig({
  plugins: [react()],
  build: {
    outDir: "../src/NetGuard.Server/wwwroot",
    emptyOutDir: true,
  },
  server: {
    port: 5173,
    proxy: {
      "/api": "http://localhost:5080",
      "/hubs": { target: "http://localhost:5080", ws: true },
    },
  },
});
