import type { NextConfig } from 'next';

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
};

export default nextConfig;
