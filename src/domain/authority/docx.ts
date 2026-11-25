// SPDX-License-Identifier: Apache-2.0

import { posix } from 'node:path';
import { crc32, inflateRawSync } from 'node:zlib';

// This first intake slice accepts text-oriented OOXML packages. The allowlist
// excludes embedded files, macros, add-ins, active fields and external links.
const PART = /^(?:\[Content_Types\]\.xml|_rels\/\.rels|docProps\/(?:app|core|custom)\.xml|word\/(?:_rels\/document\.xml\.rels|theme\/theme\d+\.xml|(?:document|styles|stylesWithEffects|fontTable|settings|webSettings|numbering|comments|footnotes|endnotes|header\d+|footer\d+)\.xml))$/;
const MAX_ENTRIES = 64;
const MAX_EXPANDED_BYTES = 16 * 1024 * 1024;
const MAX_XML_ELEMENTS = 50_000;
const DECODER = new TextDecoder('utf-8', { fatal: true });
const W = 'http://schemas.openxmlformats.org/wordprocessingml/2006/main';
const TYPES = 'http://schemas.openxmlformats.org/package/2006/content-types';
const RELS = 'http://schemas.openxmlformats.org/package/2006/relationships';
const OFFICE = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships/';
const MAIN_TYPE = 'application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml';
const INTERNAL_RELS = new Set([
  ...['officeDocument', 'styles', 'numbering', 'fontTable', 'theme', 'settings', 'webSettings', 'footnotes', 'endnotes',
    'header', 'footer', 'comments', 'extended-properties', 'custom-properties'].map((name) => OFFICE + name),
  RELS + '/metadata/core-properties',
]);

function requireDocx(condition: unknown): asserts condition {
  if (!condition) throw new Error('invalid or unsupported DOCX');
}

function inflate(packed: Buffer, size: number): Buffer {
  // With info: true the pinned Node runtime also reports consumed input bytes.
  const result = inflateRawSync(packed, { info: true, maxOutputLength: size }) as unknown as {
    readonly buffer: Buffer;
    readonly engine: { readonly bytesWritten: number };
  };
  requireDocx(result.engine.bytesWritten === packed.length);
  return result.buffer;
}

function unpack(input: Buffer): Map<string, Buffer> {
  // Support single-disk, non-ZIP64 packages with complete local headers.
  const end = input.length - 22;
  requireDocx(end >= 0 && input.readUInt32LE(end) === 0x06054b50);
  requireDocx(input.readUInt32LE(end + 4) === 0 && input.readUInt16LE(end + 20) === 0);
  const count = input.readUInt16LE(end + 10);
  const directory = input.readUInt32LE(end + 16);
  requireDocx(count >= 3 && count <= MAX_ENTRIES && input.readUInt16LE(end + 8) === count);
  requireDocx(directory + input.readUInt32LE(end + 12) === end);
  let cursor = directory;
  let expanded = 0;
  const files = new Map<string, Buffer>();
  const spans: { start: number; end: number }[] = [];
  for (let index = 0; index < count; index += 1) {
    requireDocx(cursor + 46 <= end && input.readUInt32LE(cursor) === 0x02014b50);
    const flags = input.readUInt16LE(cursor + 8);
    const method = input.readUInt16LE(cursor + 10);
    const crc = input.readUInt32LE(cursor + 16);
    const packedSize = input.readUInt32LE(cursor + 20);
    const size = input.readUInt32LE(cursor + 24);
    const nameLength = input.readUInt16LE(cursor + 28);
    const extraLength = input.readUInt16LE(cursor + 30);
    const commentLength = input.readUInt16LE(cursor + 32);
    const local = input.readUInt32LE(cursor + 42);
    const next = cursor + 46 + nameLength + extraLength + commentLength;
    requireDocx(next <= end && input.readUInt16LE(cursor + 34) === 0 && extraLength === 0);
    requireDocx((flags & ~0x0806) === 0 && (method === 0 || method === 8));
    const nameBytes = input.subarray(cursor + 46, cursor + 46 + nameLength);
    const name = DECODER.decode(nameBytes);
    requireDocx(PART.test(name) && Buffer.from(name, 'ascii').equals(nameBytes) && !files.has(name));
    expanded += size;
    requireDocx(size > 0 && expanded <= MAX_EXPANDED_BYTES);
    requireDocx(local + 30 + nameLength <= directory && input.readUInt32LE(local) === 0x04034b50);
    requireDocx(input.readUInt16LE(local + 6) === flags && input.readUInt16LE(local + 8) === method);
    requireDocx(input.readUInt32LE(local + 14) === crc && input.readUInt32LE(local + 18) === packedSize
      && input.readUInt32LE(local + 22) === size);
    requireDocx(input.readUInt16LE(local + 26) === nameLength && input.readUInt16LE(local + 28) === 0);
    requireDocx(input.subarray(local + 30, local + 30 + nameLength).equals(nameBytes));
    const start = local + 30 + nameLength;
    const stop = start + packedSize;
    requireDocx(stop <= directory);
    const packed = input.subarray(start, stop);
    const bytes = method === 0 ? packed : inflate(packed, size);
    requireDocx(bytes.length === size && crc32(bytes) === crc);
    files.set(name, bytes);
    spans.push({ start: local, end: stop });
    cursor = next;
  }
  requireDocx(cursor === end);
  let offset = 0;
  for (const span of spans.sort((left, right) => left.start - right.start)) {
    requireDocx(span.start === offset);
    offset = span.end;
  }
  requireDocx(offset === directory);
  return files;
}

interface Element {
  readonly name: string;
  readonly attributes: ReadonlyMap<string, string>;
  readonly depth: number;
}

function inspectXml(input: Buffer, shallow: boolean): Element[] {
  const source = DECODER.decode(input).replace(/^\s*<\?xml\s+version\s*=\s*(?:"1\.0"|'1\.0')(?:\s+encoding\s*=\s*(?:"[Uu][Tt][Ff]-8"|'[Uu][Tt][Ff]-8'))?(?:\s+standalone\s*=\s*(?:"(?:yes|no)"|'(?:yes|no)'))?\s*\?>/, '');
  requireDocx(!/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/.test(source));
  const token = /<!--(?:(?!--)[\s\S])*-->|<\/([A-Za-z_][\w.:-]*)\s*>|<([A-Za-z_][\w.:-]*)((?:\s+[A-Za-z_][\w.:-]*\s*=\s*(?:"[^"<]*"|'[^'<]*'))*)\s*(\/?)>|([^<]+)/y;
  const attr = /\s+([A-Za-z_][\w.:-]*)\s*=\s*(?:"([^"<]*)"|'([^'<]*)')/g;
  const safeReferences = /&(?!amp;|lt;|gt;|quot;|apos;|#[0-9]{1,7};|#x[0-9a-fA-F]{1,6};)/;
  const stack: string[] = [];
  const elements: Element[] = [];
  let offset = 0;
  let count = 0;
  while (offset < source.length) {
    token.lastIndex = offset;
    const match = token.exec(source);
    requireDocx(match);
    offset = token.lastIndex;
    const [, close, open, attributes, selfClosing, text] = match;
    if (text !== undefined) {
      requireDocx(((stack.length > 0 && !shallow) || text.trim() === '') && !safeReferences.test(text) && !text.includes(']]>'));
    } else if (close !== undefined) {
      requireDocx(stack.pop() === close);
    } else if (open !== undefined) {
      requireDocx(++count <= MAX_XML_ELEMENTS && stack.length <= (shallow ? 1 : 128));
      requireDocx(stack.length > 0 || elements.length === 0);
      const local = open.split(':').at(-1);
      requireDocx(local && !/^(?:object|altchunk|control|oleobject|script|attachedtemplate|instrtext|fldsimple|fldchar)$/i.test(local));
      const parsed = new Map<string, string>();
      for (const part of (attributes ?? '').matchAll(attr)) {
        const name = part[1];
        const value = part[2] ?? part[3];
        requireDocx(name && value !== undefined && !parsed.has(name) && !safeReferences.test(value));
        parsed.set(name, value);
      }
      if (stack.length <= 1) elements.push({ name: open, attributes: parsed, depth: stack.length });
      if (selfClosing !== '/') stack.push(open);
    }
  }
  requireDocx(stack.length === 0 && elements.length > 0);
  return elements;
}

function assertManifest(elements: readonly Element[], files: ReadonlyMap<string, Buffer>): void {
  const root = elements[0];
  requireDocx(root?.name === 'Types' && root.attributes.get('xmlns') === TYPES && root.attributes.size === 1);
  const declarations = new Set<string>();
  let main = false;
  for (const item of elements.slice(1)) {
    const type = item.attributes.get('ContentType');
    const part = item.attributes.get(item.name === 'Override' ? 'PartName' : 'Extension');
    requireDocx(type && part && !declarations.has(part) && item.attributes.size === 2);
    requireDocx(item.name === 'Default' ? ['rels', 'xml'].includes(part) :
      item.name === 'Override' && part.startsWith('/') && files.has(part.slice(1)));
    requireDocx(/^(?:application\/xml|text\/xml|application\/vnd\.openxmlformats-(?:package|officedocument)\.[A-Za-z0-9.-]+\+xml)$/.test(type));
    if (item.name === 'Default') {
      requireDocx(part === 'rels' ? type === 'application/vnd.openxmlformats-package.relationships+xml' :
        type === 'application/xml' || type === 'text/xml');
    }
    declarations.add(part);
    if (part === '/word/document.xml') {
      requireDocx(type === MAIN_TYPE);
      main = true;
    }
  }
  requireDocx(main);
  for (const path of files.keys()) {
    requireDocx(path === '[Content_Types].xml' || declarations.has('/' + path)
      || declarations.has(path.endsWith('.rels') ? 'rels' : 'xml'));
  }
}

function assertRelationships(path: string, elements: readonly Element[], files: ReadonlyMap<string, Buffer>): boolean {
  const root = elements[0];
  requireDocx(root?.name === 'Relationships' && root.attributes.get('xmlns') === RELS && root.attributes.size === 1);
  let main = false;
  const ids = new Set<string>();
  for (const item of elements.slice(1)) {
    const type = item.attributes.get('Type');
    const target = item.attributes.get('Target');
    const id = item.attributes.get('Id');
    const mode = item.attributes.get('TargetMode');
    requireDocx(item.name === 'Relationship' && type && INTERNAL_RELS.has(type) && id && !ids.has(id));
    requireDocx(target && /^[A-Za-z0-9._/-]+$/.test(target) && (mode === undefined || mode === 'Internal'));
    requireDocx(item.attributes.size === (mode === undefined ? 3 : 4));
    ids.add(id);
    const resolved = target.startsWith('/') ? posix.normalize(target).slice(1) :
      posix.normalize(posix.join(path === '_rels/.rels' ? '' : 'word', target));
    requireDocx(files.has(resolved) && !resolved.endsWith('.rels') && resolved !== '[Content_Types].xml');
    if (type === OFFICE + 'officeDocument') {
      requireDocx(path === '_rels/.rels' && resolved === 'word/document.xml' && !main);
      main = true;
    }
  }
  return main;
}

/** Validate the supported DOCX subset without extracting entries to disk or following links. */
export function isSupportedDocx(input: Buffer): boolean {
  try {
    const files = unpack(input);
    let mainLink = false;
    for (const [path, bytes] of files) {
      const elements = inspectXml(bytes, path === '[Content_Types].xml' || path.endsWith('.rels'));
      if (path === '[Content_Types].xml') assertManifest(elements, files);
      if (path.endsWith('.rels')) mainLink = assertRelationships(path, elements, files) || mainLink;
      if (path === 'word/document.xml') {
        const root = elements[0];
        requireDocx(root?.name === 'w:document' && root.attributes.get('xmlns:w') === W);
        requireDocx(elements.some((element) => element.name === 'w:body' && element.depth === 1));
      }
    }
    return files.has('[Content_Types].xml') && files.has('word/document.xml') && mainLink;
  } catch {
    return false;
  }
}
