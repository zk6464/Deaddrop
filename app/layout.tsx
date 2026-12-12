import type { Metadata, Viewport } from 'next';
import { headers } from 'next/headers';
import '@fontsource/jetbrains-mono/400.css';
import '@fontsource/jetbrains-mono/700.css';
import './globals.css';
import { APP_NAME } from '@/lib/brand';

// Deliberately no description, openGraph or twitter fields: link unfurlers
// (iMessage, Slack, Discord, X) get nothing to build a rich preview card from.
export const metadata: Metadata = {
  title: APP_NAME,
  robots: { index: false, follow: false },
};

export const viewport: Viewport = { themeColor: '#000000' };

export default async function RootLayout({ children }: { children: React.ReactNode }) {
  // Reading request headers opts every page into dynamic rendering, which is required
  // for Next to apply the per-request CSP nonce (see /middleware.ts) to its scripts.
  await headers();
  return (
    <html lang="en">
      <body>
        <div className="stage">
          <main className="term">
            <header className="term-head">
              <a href="/" className="brand">
                {APP_NAME}
              </a>
            </header>
            <div className="term-body">{children}</div>
            <footer className="term-foot muted">
              AES-256-GCM · WEB CRYPTO · KEY STAYS IN #FRAGMENT · SERVER SEES CIPHERTEXT ONLY
            </footer>
          </main>
        </div>
      </body>
    </html>
  );
}
