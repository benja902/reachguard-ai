'use client';

import * as Sentry from '@sentry/nextjs';
import { useEffect } from 'react';

export default function GlobalError({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  useEffect(() => {
    Sentry.captureException(error);
  }, [error]);

  return (
    <html lang="en">
      <body style={{ padding: 32 }}>
        <h2>ReachGuard encountered an unexpected runtime error.</h2>
        <p>{error.message}</p>
        <button onClick={() => reset()}>Retry</button>
      </body>
    </html>
  );
}
