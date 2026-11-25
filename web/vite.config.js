// 本地前端调试：vite dev server 将 /api 与 WebSocket 代理到运行中的 TitanGate 实例。
// 用法：先启动后端（默认 127.0.0.1:1488），再 npm --prefix web run dev（默认 5173）。
import {defineConfig} from 'vite';

export default defineConfig({
  server: {
    port: 5173,
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:1488',
        // WebSocket 实时推送（/api/projects/{id}/ws）需要升级转发
        ws: true,
      },
      '/health': 'http://127.0.0.1:1488',
    },
  },
});
