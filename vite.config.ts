import { defineConfig } from 'vite';
import solidPlugin from 'vite-plugin-solid';

const SIGNALING_PORT = Number(process.env.SIGNALING_PORT || 8787);

export default defineConfig({
  plugins: [solidPlugin()],
  server: {
    port: 5173,
    strictPort: false,
    proxy: {
      '/ws-signaling': {
        target: `ws://127.0.0.1:${SIGNALING_PORT}`,
        ws: true,
        rewriteWsOrigin: true,
      },
      '/blob': {
        target: `http://127.0.0.1:${SIGNALING_PORT}`,
      },
      '/turn-credentials': {
        target: `http://127.0.0.1:${SIGNALING_PORT}`,
      },
    },
  },
  build: {
    target: 'esnext',
  },
});
