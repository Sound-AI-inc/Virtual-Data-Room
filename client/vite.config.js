import { defineConfig } from 'vite';

export default defineConfig({
  root: __dirname,
  publicDir: '../public',
  build: {
    outDir: '../dist/client',
    emptyOutDir: true,
  },
  server: {
    port: 5173,
    proxy: {
      '/api': 'http://127.0.0.1:8443',
      '/vendor': 'http://127.0.0.1:8443',
    },
  },
});
