import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  base: '/__MIXGATE_BASE__/',
  build: {
    outDir: 'dist',
    emptyOutDir: true,
  },
});
