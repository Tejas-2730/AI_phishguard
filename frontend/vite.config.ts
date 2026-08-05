import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import path from 'path'

export default defineConfig(({ mode }) => ({
  plugins: [react()],
  resolve: {
    alias: {
      '@': path.resolve(__dirname, './src'),
    },
  },
  server: {
    port: 5173,
    proxy: {
      '/api': {
        target: 'http://localhost:8000',
        changeOrigin: true,
      },
    },
  },
  build: {
    outDir: 'dist',
    // Source maps only in development — never shipped to production.
    sourcemap: mode === 'development',
    chunkSizeWarningLimit: 900,
    rollupOptions: {
      output: {
        // Vendor code-splitting: separate the heavy libs into stable,
        // long-cacheable chunks instead of one ~1.3 MB bundle.
        manualChunks: {
          react: ['react', 'react-dom', 'react-router-dom'],
          motion: ['framer-motion'],
          charts: ['recharts'],
          query: ['@tanstack/react-query'],
          ui: [
            'lucide-react',
            'class-variance-authority',
            'clsx',
            'tailwind-merge',
            'react-hot-toast',
            '@radix-ui/react-dialog',
            '@radix-ui/react-dropdown-menu',
            '@radix-ui/react-select',
            '@radix-ui/react-tabs',
            '@radix-ui/react-tooltip',
            '@radix-ui/react-popover',
            '@radix-ui/react-switch',
            '@radix-ui/react-checkbox',
            '@radix-ui/react-collapsible',
            '@radix-ui/react-scroll-area',
            '@radix-ui/react-slot',
            '@headlessui/react',
            'zustand',
          ],
        },
      },
    },
  },
}))
