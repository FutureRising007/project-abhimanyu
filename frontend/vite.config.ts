import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Frontend runs on 3001 (3000 is reserved for the Juice Shop demo target).
// Static build (dist/) deploys to any static host — serves the live-deploy requirement.
export default defineConfig({
  plugins: [react()],
  server: { port: 3001, host: true },
  preview: { port: 3001, host: true },
  base: "./",
});
