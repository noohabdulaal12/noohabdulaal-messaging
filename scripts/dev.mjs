import { spawn } from 'node:child_process';
import process from 'node:process';

const isWin = process.platform === 'win32';
const npxBin = isWin ? 'npx.cmd' : 'npx';

const children = [];

function startProcess(label, colorCode, args) {
  const child = spawn(npxBin, args, {
    stdio: ['ignore', 'pipe', 'pipe'],
    shell: isWin,
    env: { ...process.env, FORCE_COLOR: '1' },
  });

  const prefix = `\x1b[${colorCode}m[${label}]\x1b[0m `;

  child.stdout.on('data', (chunk) => {
    const lines = chunk.toString().split(/\r?\n/);
    for (const line of lines) {
      if (line.trim().length > 0) {
        process.stdout.write(`${prefix}${line}\n`);
      }
    }
  });

  child.stderr.on('data', (chunk) => {
    const lines = chunk.toString().split(/\r?\n/);
    for (const line of lines) {
      if (line.trim().length > 0) {
        process.stderr.write(`${prefix}${line}\n`);
      }
    }
  });

  child.on('exit', (code) => {
    if (code !== 0 && code !== null) {
      process.stderr.write(`${prefix}Exited with code ${code}\n`);
    }
  });

  children.push(child);
  return child;
}

console.log('\x1b[36mStarting Messaging (messaging.noohabdulaal.com) + WebRTC Signaling Server...\x1b[0m');

startProcess('SIGNAL', '35', ['tsx', 'server/signaling.ts']);
startProcess('VITE', '36', ['vite', '--host']);

function shutdown() {
  for (const child of children) {
    if (!child.killed) {
      child.kill();
    }
  }
  process.exit(0);
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
