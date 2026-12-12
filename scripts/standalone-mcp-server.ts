import http from 'node:http';
import { handleHttpMcpJsonRpc, MCP_SERVER_INFO, type JsonRpcMcpRequest } from '../src/lib/mcp-server';

export function startStandaloneMcpHttpServer(port = 4410): Promise<{
  url: string;
  close: () => Promise<void>;
}> {
  return new Promise((resolve) => {
    const server = http.createServer(async (req, res) => {
      if (req.method === 'GET') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ status: 'ok', server: MCP_SERVER_INFO }));
        return;
      }
      if (req.method !== 'POST') {
        res.writeHead(405);
        res.end();
        return;
      }
      const chunks: Buffer[] = [];
      for await (const chunk of req) chunks.push(Buffer.from(chunk));
      const bodyStr = Buffer.concat(chunks).toString('utf8');
      const payload = JSON.parse(bodyStr) as JsonRpcMcpRequest;

      const rpcRes = await handleHttpMcpJsonRpc({
        payload,
        sentryTraceHeader: (req.headers['sentry-trace'] as string) || null,
        baggageHeader: (req.headers['baggage'] as string) || null,
        mcpSessionId: (req.headers['mcp-session-id'] as string) || null,
        githubToken: (req.headers['x-github-token'] as string) || undefined,
      });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(rpcRes));
    });

    server.listen(port, '127.0.0.1', () => {
      const addr = server.address();
      const actualPort = typeof addr === 'object' && addr ? addr.port : port;
      resolve({
        url: `http://127.0.0.1:${actualPort}/mcp`,
        close: () =>
          new Promise<void>((done) => {
            server.close(() => done());
          }),
      });
    });
  });
}

// Run directly when executed via `pnpm mcp:standalone`
if (process.argv[1]?.includes('standalone-mcp-server')) {
  const port = Number(process.env.MCP_PORT || 4410);
  startStandaloneMcpHttpServer(port).then(({ url }) => {
    console.log(`[ReachGuard MCP] Standalone StreamableHTTP MCP Server listening at ${url}`);
  });
}
