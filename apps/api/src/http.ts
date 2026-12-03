import { isUtf8 } from 'node:buffer';

const TOKEN_CHAR_REGEXP = /^[!#$%&'*+.^_`|~0-9A-Za-z-]$/;

function skipHeaderOws(value: string, index: number) {
  while (index < value.length) {
    const code = value.charCodeAt(index);
    if (code !== 0x20 && code !== 0x09) break;
    index++;
  }
  return index;
}

function isHeaderTextByte(code: number) {
  return code === 0x09 || (code >= 0x20 && code <= 0x7e) || (code >= 0x80 && code <= 0xff);
}

/** Validate RFC 9110 Content-Type parameters and permit omitted or single case-insensitive charset=utf-8. */
export function hasValidUtf8Charset(contentType: string): boolean {
  let index = contentType.indexOf(';');
  if (index === -1) return true;
  let seenCharset = false;
  while (index < contentType.length) {
    if (contentType.charCodeAt(index) !== 0x3b) return false;
    index = skipHeaderOws(contentType, index + 1);
    if (index >= contentType.length) break;
    if (contentType.charCodeAt(index) === 0x3b) continue;

    const nameStart = index;
    while (index < contentType.length && TOKEN_CHAR_REGEXP.test(contentType[index])) index++;
    if (index === nameStart) return false;
    const name = contentType.slice(nameStart, index).toLowerCase();

    index = skipHeaderOws(contentType, index);
    if (contentType.charCodeAt(index) !== 0x3d) return false;
    index = skipHeaderOws(contentType, index + 1);
    if (index >= contentType.length) return false;

    let value = '';
    if (contentType.charCodeAt(index) === 0x22) {
      index++;
      let closed = false;
      while (index < contentType.length) {
        const code = contentType.charCodeAt(index++);
        if (code === 0x22) {
          closed = true;
          break;
        }
        if (code === 0x5c) {
          if (index >= contentType.length) return false;
          const escaped = contentType.charCodeAt(index++);
          if (!isHeaderTextByte(escaped)) return false;
          value += String.fromCharCode(escaped);
          continue;
        }
        if (!isHeaderTextByte(code)) return false;
        value += String.fromCharCode(code);
      }
      if (!closed) return false;
    } else {
      const valueStart = index;
      while (index < contentType.length && TOKEN_CHAR_REGEXP.test(contentType[index])) index++;
      if (index === valueStart) return false;
      value = contentType.slice(valueStart, index);
    }

    index = skipHeaderOws(contentType, index);
    if (index < contentType.length && contentType.charCodeAt(index) !== 0x3b) return false;

    if (name === 'charset') {
      if (seenCharset || value.toLowerCase() !== 'utf-8') return false;
      seenCharset = true;
    }
  }
  return true;
}

function hexNibble(code: number): number {
  if (code >= 0x30 && code <= 0x39) return code - 0x30;
  if (code >= 0x41 && code <= 0x46) return code - 0x37;
  if (code >= 0x61 && code <= 0x66) return code - 0x57;
  return -1;
}

function decodeUrlencodedSegment(segment: Buffer): string | undefined {
  const bytes: number[] = [];
  for (let i = 0; i < segment.length; i++) {
    const code = segment[i];
    if (code === 0x2b) {
      bytes.push(0x20);
      continue;
    }
    if (code === 0x25) {
      if (i + 2 >= segment.length) return undefined;
      const high = hexNibble(segment[i + 1]);
      const low = hexNibble(segment[i + 2]);
      if (high === -1 || low === -1) return undefined;
      bytes.push((high << 4) | low);
      i += 2;
      continue;
    }
    bytes.push(code);
  }
  const decoded = Buffer.from(bytes);
  return isUtf8(decoded) ? decoded.toString('utf8') : undefined;
}

/** Parse an application/x-www-form-urlencoded buffer strictly as UTF-8, rejecting duplicates and malformed encoding. */
export function parseStrictUrlencodedForm(body: Buffer): Map<string, string> | undefined {
  if (!isUtf8(body)) return undefined;
  const form = new Map<string, string>();
  let start = 0;
  while (start <= body.length) {
    const end = body.indexOf(0x26, start);
    const segmentEnd = end === -1 ? body.length : end;
    if (segmentEnd > start) {
      const separator = body.subarray(start, segmentEnd).indexOf(0x3d);
      const nameSlice = separator === -1
        ? body.subarray(start, segmentEnd)
        : body.subarray(start, start + separator);
      const name = decodeUrlencodedSegment(nameSlice);
      if (name === undefined || form.has(name)) return undefined;
      const value = separator === -1
        ? ''
        : decodeUrlencodedSegment(body.subarray(start + separator + 1, segmentEnd));
      if (value === undefined) return undefined;
      form.set(name, value);
    }
    if (end === -1) break;
    start = end + 1;
  }
  return form;
}
