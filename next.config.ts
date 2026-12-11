import type { NextConfig } from 'next';
import { initOpenNextCloudflareForDev } from '@opennextjs/cloudflare';

// Makes the R2 binding (env.BUCKET) available during `next dev`, backed by a
// local simulated bucket.
initOpenNextCloudflareForDev();

// Security headers. The decryption key lives in the URL fragment, which browsers
// never send to servers or in Referer headers, but we still lock things down so
// no third-party script can ever run on the page and read location.hash.
const csp = [
  "default-src 'self'",
  // Next.js injects small inline bootstrap scripts; no third-party origins allowed.
  "script-src 'self' 'unsafe-inline'" + (process.env.NODE_ENV === 'development' ? " 'unsafe-eval'" : ''),
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' blob: data:",
  "media-src 'self' blob:",
  // Uploads and claims only ever go to this app's own /api routes.
  "connect-src 'self'",
  "frame-ancestors 'none'",
  "base-uri 'none'",
  "form-action 'self'",
  "object-src 'none'",
].join('; ');

const nextConfig: NextConfig = {
  async headers() {
    return [
      {
        source: '/:path*',
        headers: [
          { key: 'Content-Security-Policy', value: csp },
          { key: 'Referrer-Policy', value: 'no-referrer' },
          { key: 'X-Content-Type-Options', value: 'nosniff' },
          { key: 'X-Frame-Options', value: 'DENY' },
          { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=()' },
        ],
      },
      {
        // Never let a CDN or browser cache drop pages or claim responses.
        source: '/(d|api)/:path*',
        headers: [{ key: 'Cache-Control', value: 'no-store' }],
      },
    ];
  },
};

export default nextConfig;
