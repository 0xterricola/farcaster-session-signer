import { mkdir, copyFile } from 'node:fs/promises';
import { build } from 'esbuild';

await mkdir('dist-demo', { recursive: true });

await build({
    entryPoints: ['demo/app.mjs'],
    outfile: 'dist-demo/app.js',
    platform: 'browser',
    format: 'esm',
    target: 'es2022',
    bundle: true,
    minify: true,
    legalComments: 'eof'
});

for (const file of ['index.html', 'style.css']) {
    await copyFile(`demo/${file}`, `dist-demo/${file}`);
}

console.log('PASS: static demo built in dist-demo/');

await copyFile('LICENSE', 'dist-demo/LICENSE');
