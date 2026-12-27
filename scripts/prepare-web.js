import fs from 'node:fs';
import path from 'node:path';

const root = process.cwd();
const out = path.join(root, 'www');

fs.rmSync(out, { recursive: true, force: true });
fs.mkdirSync(out, { recursive: true });

for (const file of ['index.html', 'satra-icon-192.png', 'satra-icon-512.png']) {
  const source = path.join(root, file);
  if (!fs.existsSync(source)) {
    throw new Error(`Required Satra file is missing: ${file}`);
  }
  fs.copyFileSync(source, path.join(out, file));
}

console.log('Satra web files copied to www/ without modifying the original index.html.');
