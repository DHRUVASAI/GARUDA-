import fs from 'node:fs';
import path from 'node:path';

const root = process.cwd();
const frontendDir = path.join(root, 'frontend');
const publicAssetsDir = path.join(root, 'public', 'assets');
const outDir = path.join(root, 'dist', 'android-web');
const outStaticDir = path.join(outDir, 'static');
const outAssetsDir = path.join(outDir, 'assets');

fs.rmSync(outDir, { recursive: true, force: true });
fs.mkdirSync(outStaticDir, { recursive: true });
fs.mkdirSync(outAssetsDir, { recursive: true });

// Mirror Express route mapping: "/" serves index.html, "/static/*" serves frontend/*, "/assets/*" serves public/assets/*
fs.cpSync(frontendDir, outStaticDir, { recursive: true });
fs.copyFileSync(path.join(frontendDir, 'index.html'), path.join(outDir, 'index.html'));

if (fs.existsSync(publicAssetsDir)) {
  fs.cpSync(publicAssetsDir, outAssetsDir, { recursive: true });
  const iconSrc = path.join(publicAssetsDir, 'garuda_icon_192.png');
  if (fs.existsSync(iconSrc)) {
    fs.copyFileSync(iconSrc, path.join(outStaticDir, 'icon-192.png'));
    fs.copyFileSync(iconSrc, path.join(outStaticDir, 'icon-512.png'));
  }
}

console.log(`Prepared Capacitor Android web bundle at ${outDir}`);
