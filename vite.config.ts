import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { createLabViteConfig } from '@c2pig/lab-shell/vite';

export default defineConfig(
  createLabViteConfig({
    slug: 'sase-tunnel',
    localDevPort: 5180,
    plugins: [react()]
  })
);
