import { Actor } from 'apify';
import { randomUUID } from 'node:crypto';
import { mkdir, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const mime = {
  txt: 'text/plain; charset=utf-8',
} as const;

export type Extension = keyof typeof mime;

export function safeName(name: string, ext: Extension): string {
  const stem = name
    .split(/[\\/]/)
    .pop()!
    .replace(/\.(txt|md)$/i, '')
    .replace(/[^a-zA-Z0-9_-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 100);
  return (stem || 'llms') + '.' + ext;
}

export async function storeArtifact(
  buffer: Buffer,
  ext: Extension,
  options: { fileName?: string; includeBase64?: boolean },
  batch: boolean,
) {
  if (!buffer.length) throw new Error('Generated file is empty');
  const name = safeName(options.fileName ?? 'llms.txt', ext);
  const fileName = batch ? name : `${randomUUID()}-${name}`;
  const mimeType = mime[ext];
  let downloadUrl: string | undefined;

  if (batch || Actor.isAtHome()) {
    await Actor.setValue(fileName, buffer, { contentType: mimeType });
    downloadUrl = (await Actor.openKeyValueStore()).getPublicUrl(fileName);
  } else if (process.env.SEOFORGE_OUTPUT_DIR) {
    const dir = resolve(process.env.SEOFORGE_OUTPUT_DIR);
    await mkdir(dir, { recursive: true });
    const filePath = resolve(dir, fileName);
    await writeFile(filePath, buffer, { flag: 'wx' });
    downloadUrl = pathToFileURL(filePath).href;
  }

  const base64 = options.includeBase64 || !downloadUrl ? buffer.toString('base64') : undefined;
  return {
    fileName,
    mimeType,
    sizeBytes: buffer.length,
    downloadUrl: downloadUrl ?? `data:${mimeType};base64,${base64}`,
    ...(options.includeBase64 ? { base64 } : {}),
  };
}
