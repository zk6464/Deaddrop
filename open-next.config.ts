import { defineCloudflareConfig } from '@opennextjs/cloudflare';

// No incremental cache needed: there's no ISR/data cache in this app. Pages are
// static or client-rendered, and the API routes are always dynamic.
export default defineCloudflareConfig();
