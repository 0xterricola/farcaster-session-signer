import fs from 'node:fs/promises';
import path from 'node:path';

const allowed = new Set([
    'MIT',
    'ISC',
    'BSD-2-Clause',
    'BSD-3-Clause',
    'Apache-2.0',
    '0BSD',
    'Unlicense',
    'CC0-1.0'
]);

async function findPackage(input) {
    let dir = path.dirname(path.resolve(input));

    while (dir.includes(`${path.sep}node_modules${path.sep}`)) {
        try {
            const pkg = JSON.parse(
                await fs.readFile(
                    path.join(dir, 'package.json'),
                    'utf8'
                )
            );

            if (pkg.name && pkg.version) {
                return { dir, pkg };
            }
        } catch (error) {
            if (error.code !== 'ENOENT') throw error;
        }

        const parent = path.dirname(dir);

        if (parent === dir) break;

        dir = parent;
    }

    throw new Error(
        `Cannot identify bundled dependency: ${input}`
    );
}

export async function writeBundleNotices(metafile) {
    const packages = new Map();

    for (const input of Object.keys(metafile.inputs)) {
        if (!input.includes('node_modules/')) continue;

        const record = await findPackage(input);

        packages.set(record.dir, record);
    }

    if (!packages.size) {
        throw new Error('No bundled dependencies identified');
    }

    const notices = [
        'Farcaster Session Signer — third-party notices',
        '',
        'Original project code is MIT licensed.',
        'Bundled dependencies retain their respective licenses.',
        ''
    ];

    const records = [...packages.values()].sort(
        (a, b) => `${a.pkg.name}@${a.pkg.version}`.localeCompare(
            `${b.pkg.name}@${b.pkg.version}`
        )
    );

    for (const { dir, pkg } of records) {
        const license = pkg.license;

        const terms = typeof license === 'string'
            ? license.replace(/[()]/g, '')
                .split(/\s+(?:OR|AND)\s+/)
            : [];

        if (
            !terms.length ||
            !terms.every(term => allowed.has(term))
        ) {
            throw new Error(
                `Manual license review required: ` +
                `${pkg.name}@${pkg.version}: ${license}`
            );
        }

        const files = (await fs.readdir(
            dir,
            { withFileTypes: true }
        )).filter(entry =>
            entry.isFile() &&
            /^(license|licence|copying|notice|copyright)/i
                .test(entry.name)
        ).map(entry => entry.name).sort();

        let upstreamLicense = null;

        if (!files.some(
            name => /^(license|licence|copying)/i.test(name)
        )) {
            if (
                pkg.name === '@farcaster/core' &&
                pkg.version === '0.21.0' &&
                pkg.license === 'MIT'
            ) {
                upstreamLicense = await fs.readFile(
                    new URL(
                        '../third-party/licenses/farcaster-core-0.21.0.LICENSE',
                        import.meta.url
                    ),
                    'utf8'
                );

                if (
                    !upstreamLicense.includes(
                        'Copyright (c) 2020-2025 Merkle Manufactory and others'
                    ) ||
                    !upstreamLicense.includes(
                        'Permission is hereby granted'
                    ) ||
                    !upstreamLicense.includes(
                        'THE SOFTWARE IS PROVIDED'
                    )
                ) {
                    throw new Error(
                        'Invalid vendored Farcaster license'
                    );
                }
            } else {
                throw new Error(
                    `Missing license text: ${pkg.name}@${pkg.version}`
                );
            }
        }

        notices.push(
            '='.repeat(72),
            `${pkg.name}@${pkg.version}`,
            `Declared license: ${license}`,
            ''
        );

        if (upstreamLicense !== null) {
            notices.push(
                'Upstream license source:',
                'https://github.com/farcasterxyz/hub-monorepo/blob/3d19a20654c4223546c7f25b8a1c43211fde3d6d/LICENSE',
                upstreamLicense,
                ''
            );
        }

        for (const file of files) {
            notices.push(
                `--- ${file} ---`,
                await fs.readFile(
                    path.join(dir, file),
                    'utf8'
                ),
                ''
            );
        }

        console.log(
            `PASS: ${pkg.name}@${pkg.version} — ${license}`
        );
    }

    await fs.writeFile(
        'dist-demo/THIRD-PARTY-NOTICES.txt',
        notices.join('\n')
    );

    console.log(
        `PASS: ${records.length} bundled dependency license records`
    );
}
