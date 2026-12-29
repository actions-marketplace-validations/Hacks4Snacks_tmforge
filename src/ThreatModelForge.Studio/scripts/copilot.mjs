import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { fileURLToPath } from 'node:url';
import { build, preview } from 'vite';

const worker = fileURLToPath(new URL('./copilot_session.py', import.meta.url));
const operations = new Map([
  ['/copilot/chat', { args: [], timeout: 120000 }],
  ['/copilot/status', { args: ['--status'], timeout: 35000 }],
  ['/copilot/login', { args: ['--login'], timeout: 16 * 60000 }],
]);
const start = args => spawn(process.env.TMFORGE_COPILOT_PYTHON || 'python3', ['-I', '-B', '-u', worker, ...args], {
  stdio: ['pipe', 'pipe', 'ignore'], windowsHide: true,
});

export function copilotMiddleware(authority, launch = start) {
  let busy = false;
  return async (request, response, next) => {
    const refuse = status => response.writeHead(status).end();
    if (request.headers.host !== authority) return refuse(403);
    response.setHeader('X-Frame-Options', 'DENY');
    const operation = operations.get(request.url);
    if (!operation) return next();
    if (request.method !== 'POST' || request.headers.origin !== `http://${authority}`
      || request.headers['x-tmforge-studio'] !== 'copilot'
      || request.headers['content-type']?.split(';')[0] !== 'text/plain') return refuse(403);
    if (busy) return refuse(429);
    busy = true;
    let child;
    let deadline;
    let forceStop;
    const stop = () => {
      if (!child || child.exitCode !== null || child.killed) return;
      child.kill();
      forceStop = setTimeout(() => child.kill('SIGKILL'), 3000);
    };
    try {
      const data = [];
      let bytes = 0;
      for await (const chunk of request) {
        if (operation.args.length) return refuse(400);
        bytes += chunk.length;
        if (bytes > 65536) return refuse(413);
        data.push(chunk);
      }
      const prompt = Buffer.concat(data);
      if (!operation.args.length && !prompt.toString('utf8').trim()) return refuse(400);
      if (response.destroyed) return;
      child = launch(operation.args);
      response.once('close', stop);
      deadline = setTimeout(stop, operation.timeout);
      const closed = once(child, 'close');
      child.stdin.on('error', stop);
      child.stdin.end(prompt);
      response.writeHead(200, { 'Content-Type': 'application/x-ndjson', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' });
      child.stdout.pipe(response, { end: false });
      const [code] = await closed;
      if (code !== 0) throw new Error('Copilot worker stopped');
      response.end();
    } catch (failure) {
      if (!response.destroyed && !response.writableEnded) {
        if (!response.headersSent) return refuse(503);
        if (failure.code === 'ENOENT') return response.end('{"status":"missingPython"}\n');
        response.end(JSON.stringify({ error: 'Copilot worker unavailable. Check Python and the local Copilot runtime.' }) + '\n');
      }
    } finally {
      response.off('close', stop);
      clearTimeout(deadline);
      clearTimeout(forceStop);
      busy = false;
    }
  };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const host = '127.0.0.1';
  const port = Number(process.env.TMFORGE_STUDIO_PORT || 5211);
  const config = { mode: 'copilot', base: '/', build: { outDir: 'obj/copilot' } };
  await build(config);
  const server = await preview({
    ...config,
    preview: { host, port, strictPort: true, open: false, cors: false, proxy: { '^/v1/': 'http://127.0.0.1:5205' } },
    plugins: [{ name: 'studio-copilot', configurePreviewServer(server) {
      server.middlewares.use(copilotMiddleware(`${host}:${port}`));
    } }],
  });
  server.printUrls();
}
