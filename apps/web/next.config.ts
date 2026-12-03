import type { NextConfig } from 'next';

const isDev = process.env.NODE_ENV !== 'production';

const SECURITY_HEADERS = [
  {
    key: 'Content-Security-Policy',
    value: [
      "default-src 'self'",
      // React dev mode needs eval() for callstack reconstruction; never in prod.
      `script-src 'self' 'unsafe-inline'${isDev ? " 'unsafe-eval'" : ''}`,
      "style-src 'self' 'unsafe-inline'",
      "img-src 'self' data:",
      // Dev HMR uses a websocket.
      `connect-src 'self'${isDev ? ' ws: wss:' : ''}`,
      "frame-ancestors 'none'",
      "base-uri 'self'",
      "form-action 'self'",
    ].join('; '),
  },
  { key: 'X-Frame-Options', value: 'DENY' },
  { key: 'X-Content-Type-Options', value: 'nosniff' },
  { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
];

const nextConfig: NextConfig = {
  experimental: {
    agentFeedback: true,
  },
  serverExternalPackages: ['node:sqlite'],
  transpilePackages: [
    '@scope-guard/audit',
    '@scope-guard/db',
    '@scope-guard/egress-proxy',
    '@scope-guard/gate',
    '@scope-guard/report',
    '@scope-guard/runner',
    '@scope-guard/schemas',
    '@scope-guard/scope',
    '@scope-guard/tools',
  ],
  turbopack: {
    rules: {
      '*.css': {
        loaders: ['@tailwindcss/turbopack'],
        as: '*.css',
      },
    },
  },
  async headers() {
    return [
      {
        source: '/(.*)',
        headers: SECURITY_HEADERS,
      },
    ];
  },
};

export default nextConfig;
