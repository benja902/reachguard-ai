import { withSentryConfig } from '@sentry/nextjs/config';
import type { NextConfig } from 'next';

const nextConfig: NextConfig = {
  serverExternalPackages: ['typescript'],
};

export default withSentryConfig(nextConfig, {
  silent: true,
});
