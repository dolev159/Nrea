import { createHash } from 'node:crypto';
import { lstatSync, readFileSync, writeFileSync } from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';
import { parse } from 'parse5';

const MiB = 1024 * 1024;
const htmlNamespace = 'http://www.w3.org/1999/xhtml';

class PolicyError extends Error {}

function requireThat(condition, reason) {
  if (!condition) throw new PolicyError(reason);
}

function readRegular(path, limit) {
  const info = lstatSync(path);
  requireThat(info.isFile(), 'not_regular');
  requireThat(info.size <= limit, 'byte_limit');
  const bytes = readFileSync(path);
  requireThat(bytes.length === info.size, 'size_changed');
  return bytes;
}

function localFile(root, reference) {
  const parts = reference.replace(/^(?:\.\/|\/)/, '').split('/');
  requireThat(parts.length <= 32 && reference.length <= 1024, 'unsupported_url');
  let path = root;
  for (const [index, part] of parts.entries()) {
    requireThat(/^[a-zA-Z0-9_~-][a-zA-Z0-9_.~-]*$/.test(part) && !part.endsWith('.') &&
      !/^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)/i.test(part), 'unsupported_url');
    path = join(path, part);
    if (index < parts.length - 1) requireThat(lstatSync(path).isDirectory(), 'not_directory');
  }
  return path;
}

function resource(node, attrs) {
  if (node.tagName === 'script') return attrs.get('src');
  const rel = (attrs.get('rel') ?? '').toLowerCase().split(/[\t\n\f\r ]+/);
  if (rel.includes('stylesheet') || rel.includes('modulepreload') ||
      (rel.includes('preload') && ['script', 'style'].includes(attrs.get('as')?.toLowerCase()))) {
    requireThat(attrs.has('href'), 'missing_href');
    return attrs.get('href');
  }
  return undefined;
}

function transform(html, root, stamp) {
  const document = parse(html, {
    sourceCodeLocationInfo: true,
    onParseError: () => { throw new PolicyError('invalid_html'); },
  });
  const queue = [document];
  const digests = new Map();
  const insertions = [];
  let references = 0;
  let remaining = 128 * MiB;
  while (queue.length) {
    const node = queue.pop();
    for (const child of node.childNodes ?? []) queue.push(child);
    if (node.content) queue.push(node.content);
    requireThat(node.tagName !== 'base', 'base_url');
    if (!['script', 'link'].includes(node.tagName)) continue;
    requireThat(node.namespaceURI === htmlNamespace, 'foreign_resource');
    const attrs = new Map(node.attrs.map(({ name, value }) => [name, value]));
    const reference = resource(node, attrs);
    if (reference === undefined) continue;
    references += 1;
    requireThat(references <= 512, 'reference_limit');
    const path = localFile(root, reference);
    if (!digests.has(path)) {
      const bytes = readRegular(path, Math.min(32 * MiB, remaining));
      remaining -= bytes.length;
      digests.set(path, `sha384-${createHash('sha384').update(bytes).digest('base64')}`);
    }
    const expected = digests.get(path);
    if (attrs.has('integrity')) {
      requireThat(attrs.get('integrity') === expected, 'integrity_mismatch');
    } else {
      requireThat(stamp, 'missing_integrity');
      const offset = node.sourceCodeLocation.startTag.startOffset + 1 + node.tagName.length;
      insertions.push({ offset, value: ` integrity="${expected}"` });
    }
  }
  requireThat(references > 0, 'no_resources');
  let previous = 0;
  const chunks = [];
  for (const { offset, value } of insertions.sort((left, right) => left.offset - right.offset)) {
    chunks.push(html.slice(previous, offset), value);
    previous = offset;
  }
  chunks.push(html.slice(previous));
  return { output: chunks.join(''), references, files: digests.size, added: insertions.length };
}

function run([mode, input, output, ...rest]) {
  if (!input || rest.length || !(mode === 'stamp' ? output : mode === 'check' && output === undefined)) {
    console.error('Usage: node sri.mjs stamp <input.html> <new.html> | check <input.html>');
    process.exitCode = 2;
    return;
  }
  const source = resolve(input);
  const root = dirname(source);
  requireThat(lstatSync(root).isDirectory(), 'not_directory');
  requireThat(/\.html$/i.test(basename(input)), 'html_path');
  const html = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(readRegular(source, MiB));
  const result = transform(html, root, mode === 'stamp');
  if (mode === 'stamp') {
    const destination = resolve(output);
    requireThat(dirname(destination) === root && /^[a-zA-Z0-9_-][a-zA-Z0-9_.-]*\.html$/i.test(basename(destination)), 'output_path');
    requireThat(Buffer.byteLength(result.output) <= MiB, 'byte_limit');
    writeFileSync(destination, result.output, { flag: 'wx' });
  }
  console.log(JSON.stringify({ ok: true, references: result.references, files: result.files, added: result.added }));
}

try {
  run(process.argv.slice(2));
} catch (error) {
  console.log(JSON.stringify({ ok: false, reason: error instanceof PolicyError ? error.message : 'invalid_input_or_io' }));
  process.exitCode = 1;
}
