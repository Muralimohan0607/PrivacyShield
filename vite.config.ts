import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { VitePWA } from "vite-plugin-pwa";

export const ALLOWED_HOSTS = [
  "localhost",
  "127.0.0.1",
  "ais-dev-ytp6df2xthuuo34dqtakdg-997381509247.asia-southeast1.run.app",
  "ais-pre-ytp6df2xthuuo34dqtakdg-997381509247.asia-southeast1.run.app"
];

export default defineConfig({
  plugins: [
    react(),
    VitePWA({
      registerType: "autoUpdate",
      includeAssets: [
        "icon.svg",
        "apple-touch-icon.png",
        "pwa-192x192.png",
        "pwa-512x512.png",
        "pwa-maskable-512x512.png"
      ],
      manifest: {
        id: "/",
        name: "PrivacyShield",
        short_name: "PrivShield",
        description: "Personal privacy vault, threat scanner, and AI cybersecurity assistant.",
        theme_color: "#090f1a",
        background_color: "#090f1a",
        display: "standalone",
        start_url: "/",
        scope: "/",
        categories: ["security", "utilities", "productivity"],
        icons: [
          {
            src: "/pwa-192x192.png",
            sizes: "192x192",
            type: "image/png",
            purpose: "any"
          },
          {
            src: "/pwa-512x512.png",
            sizes: "512x512",
            type: "image/png",
            purpose: "any"
          },
          {
            src: "/pwa-maskable-512x512.png",
            sizes: "512x512",
            type: "image/png",
            purpose: "maskable"
          }
        ],
        shortcuts: [
          {
            name: "Open Privacy Vault",
            short_name: "Vault",
            description: "View and manage encrypted personal data records",
            url: "/?tab=vault",
            icons: [{ src: "/pwa-192x192.png", sizes: "192x192", type: "image/png" }]
          },
          {
            name: "Run Security Tools",
            short_name: "Tools",
            description: "Scan phishing messages, PII exposure, and breaches",
            url: "/?tab=tools",
            icons: [{ src: "/pwa-192x192.png", sizes: "192x192", type: "image/png" }]
          },
          {
            name: "Ask AI Privacy Assistant",
            short_name: "AI Help",
            description: "Get multilingual voice and chat cybersecurity advice",
            url: "/?tab=assistant",
            icons: [{ src: "/pwa-192x192.png", sizes: "192x192", type: "image/png" }]
          }
        ]
      },
      workbox: {
        maximumFileSizeToCacheInBytes: 5 * 1024 * 1024,
        globPatterns: ["**/*.{js,css,html,ico,png,svg,woff,woff2}"],
        navigateFallbackDenylist: [/^\/api\//],
        runtimeCaching: [
          {
            urlPattern: /\/api\/(rag\/articles|threats\/feed)$/i,
            handler: "StaleWhileRevalidate",
            options: {
              cacheName: "privacyshield-offline-kb-cache",
              expiration: {
                maxEntries: 20,
                maxAgeSeconds: 60 * 60 * 24 * 7
              },
              cacheableResponse: {
                statuses: [0, 200]
              }
            }
          },
          {
            urlPattern: /\/api\/system\/capabilities$/i,
            handler: "NetworkFirst",
            options: {
              cacheName: "privacyshield-capabilities-cache",
              networkTimeoutSeconds: 3,
              expiration: {
                maxEntries: 5,
                maxAgeSeconds: 60 * 60 * 24
              },
              cacheableResponse: {
                statuses: [0, 200]
              }
            }
          },
          {
            urlPattern: /^https:\/\/fonts\.googleapis\.com\/.*/i,
            handler: "CacheFirst",
            options: {
              cacheName: "google-fonts-cache",
              expiration: {
                maxEntries: 10,
                maxAgeSeconds: 60 * 60 * 24 * 365
              },
              cacheableResponse: {
                statuses: [0, 200]
              }
            }
          },
          {
            urlPattern: /^https:\/\/fonts\.gstatic\.com\/.*/i,
            handler: "CacheFirst",
            options: {
              cacheName: "gstatic-fonts-cache",
              expiration: {
                maxEntries: 10,
                maxAgeSeconds: 60 * 60 * 24 * 365
              },
              cacheableResponse: {
                statuses: [0, 200]
              }
            }
          }
        ]
      },
      devOptions: {
        enabled: true,
        type: "module"
      }
    })
  ],
  server: {
    host: "0.0.0.0",
    port: 3000,
    strictPort: true,
    hmr: false,
    ws: false,
    allowedHosts: ALLOWED_HOSTS
  }
});
