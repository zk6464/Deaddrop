import type { Metadata, Viewport } from 'next';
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

export default function RootLayout({ children }: { children: React.ReactNode }) {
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
