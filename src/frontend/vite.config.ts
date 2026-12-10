import { defineConfig } from "vite";
export default defineConfig({
  server: { host: "localhost", port: 5173, strictPort: true },
  build: {
    outDir: "dist",
    rollupOptions: {
      output: {
        entryFileNames: "admin.js",
        assetFileNames: (asset) =>
          asset.names.some((n) => n.endsWith(".css"))
            ? "style.css"
            : "assets/[name][extname]",
      },
    },
  },
});
