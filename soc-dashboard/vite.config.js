import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react()],
  envPrefix: "REACT_APP_",          // the same variable name as before, so deploy settings keep working
  server: { port: 3000, strictPort: true },   // api.js and the backend's CORS default expect port 3000
  build: { outDir: "build" },       // where the Dockerfiles look
});
