import { spawn, type ChildProcess } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const apiEntry = fileURLToPath(new URL('./api/index.js', import.meta.url));
const smtpEntry = fileURLToPath(new URL('./smtp/index.js', import.meta.url));

const children: ChildProcess[] = [];
let shuttingDown = false;

function startChild(name: string, entryPath: string): ChildProcess {
  const child = spawn(process.execPath, [entryPath], {
    stdio: 'inherit',
    env: process.env,
  });

  child.on('exit', (code, signal) => {
    if (shuttingDown) return;
    console.error(`[start:all] ${name} exited unexpectedly (code=${String(code)}, signal=${String(signal)})`);
    shutdown(code ?? 1);
  });

  child.on('error', (err) => {
    if (shuttingDown) return;
    console.error(`[start:all] failed to start ${name}:`, err);
    shutdown(1);
  });

  children.push(child);
  return child;
}

function shutdown(exitCode: number): void {
  if (shuttingDown) return;
  shuttingDown = true;

  for (const child of children) {
    if (!child.killed) {
      child.kill('SIGTERM');
    }
  }

  setTimeout(() => {
    for (const child of children) {
      if (!child.killed) {
        child.kill('SIGKILL');
      }
    }
    process.exit(exitCode);
  }, 5000).unref();

  process.exitCode = exitCode;
}

process.on('SIGINT', () => shutdown(0));
process.on('SIGTERM', () => shutdown(0));

startChild('api', apiEntry);
startChild('smtp', smtpEntry);
