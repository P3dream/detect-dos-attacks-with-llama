import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  plugins: [react()],
  server: {
    host: 'localhost',
    port: 5173,
    strictPort: true,
    // A API fica em outra porta; o proxy dispensa configurar CORS.
    proxy: { '/api': 'http://localhost:5080' },
  },
})
