import { NextResponse, type NextRequest } from 'next/server';

// Per-request nonce CSP.
//
// Why middleware.ts and not proxy.ts: Next 16 prefers proxy.ts, but that runs on the
// Node runtime, which OpenNext/Cloudflare only supports experimentally. An edge
// middleware.ts is the supported path on Workers (Web Crypto + btoa, no Node APIs).
//
// Scripts: no 'unsafe-inline'. Next stamps the nonce below onto its own inline
// bootstrap scripts (it reads it from the request CSP header), and 'strict-dynamic'
// lets those nonced scripts load the app's chunks. Anything injected without the
// nonce (XSS) is blocked, which protects location.hash (the decryption key).
//
// Styles keep 'unsafe-inline': React inline style="" attributes (progress bar) can't be
// nonced and style injection can't execute code or read the fragment.
//
// Rollout switch: set CSP_REPORT_ONLY=1 (wrangler var) to ship the same policy as
// Content-Security-Policy-Report-Only while you watch the browser console.
export function middleware(request: NextRequest) {
  const nonce = btoa(crypto.randomUUID());
  const dev = process.env.NODE_ENV === 'development';

  const csp = [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${dev ? " 'unsafe-eval'" : ''}`,
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' blob: data:",
    "media-src 'self' blob:",
    "connect-src 'self'",
    "frame-ancestors 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "object-src 'none'",
  ].join('; ');

  const headerName =
    process.env.CSP_REPORT_ONLY === '1' ? 'Content-Security-Policy-Report-Only' : 'Content-Security-Policy';

  // The request header is how Next learns the nonce to apply to its scripts.
  const requestHeaders = new Headers(request.headers);
  requestHeaders.set(headerName, csp);

  const response = NextResponse.next({ request: { headers: requestHeaders } });
  response.headers.set(headerName, csp);
  return response;
}

export const config = {
  // Pages only; API routes and static assets don't need a CSP.
  matcher: [{ source: '/((?!api|_next/static|_next/image|favicon.ico).*)', missing: [{ type: 'header', key: 'next-router-prefetch' }] }],
};
