import type { NextConfig } from 'next';
import { initOpenNextCloudflareForDev } from '@opennextjs/cloudflare';

// Makes the R2 binding (env.BUCKET) available during `next dev`, backed by a
// local simulated bucket.
initOpenNextCloudflareForDev();

// Security headers. The decryption key lives in the URL fragment, which browsers
// never send to servers or in Referer headers, but we still lock things down so
// no third-party script can ever run on the page and read location.hash.
//
// The Content-Security-Policy is NOT set here: it needs a fresh nonce per request, so
// it is generated in /middleware.ts. Static headers below cover everything else.

const nextConfig: NextConfig = {
  async headers() {
    return [
      {
        source: '/:path*',
        headers: [
          // Raised from the default: 2 years + preload (submit zkdd.net at hstspreload.org).
          { key: 'Strict-Transport-Security', value: 'max-age=63072000; includeSubDomains; preload' },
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
