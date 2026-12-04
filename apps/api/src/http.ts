import { isUtf8 } from 'node:buffer';

const TOKEN_CHAR_REGEXP = /^[!#$%&'*+.^_`|~0-9A-Za-z-]$/;
const MEDIA_TYPE_REGEXP = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+\/[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;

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

/** Validate RFC 9110 Content-Type media type and UTF-8/parameterless parameters. */
export function isValidUtf8ContentType(contentType: string): boolean {
  const parameterStart = contentType.indexOf(';');
  const mediaType = (parameterStart === -1 ? contentType : contentType.slice(0, parameterStart))
    .replace(/^[ \t]+|[ \t]+$/g, '');
  return MEDIA_TYPE_REGEXP.test(mediaType) && hasValidUtf8Charset(contentType);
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

function skipWhitespace(text: string, index: number) {
  while (index < text.length) {
    const code = text.charCodeAt(index);
    if (code !== 0x20 && code !== 0x09 && code !== 0x0a && code !== 0x0d) break;
    index++;
  }
  return index;
}

function scanStringEnd(text: string, start: number) {
  let index = start + 1;
  while (index < text.length) {
    const code = text.charCodeAt(index);
    if (code === 0x22) return index + 1;
    if (code === 0x5c) {
      index += 2;
      continue;
    }
    if (code < 0x20) return -1;
    index++;
  }
  return -1;
}

function decodeJsonString(text: string, start: number, end: number): string | undefined {
  const backslash = text.indexOf('\\', start + 1);
  if (backslash === -1 || backslash >= end - 1) return text.slice(start + 1, end - 1);
  try {
    const value: unknown = JSON.parse(text.slice(start, end));
    return typeof value === 'string' ? value : undefined;
  } catch {
    return undefined;
  }
}

function isPrimitiveChar(code: number) {
  return (code >= 0x30 && code <= 0x39) ||
    (code >= 0x41 && code <= 0x5a) ||
    (code >= 0x61 && code <= 0x7a) ||
    code === 0x2d || code === 0x2b || code === 0x2e;
}

/** Reject repeated Credential Request parameter names and repeated members within proofs. */
export function hasDuplicateJsonMembers(text: string): boolean {
  let index = skipWhitespace(text, 0);
  if (text.charCodeAt(index) !== 0x7b) return false;
  let inspectProofs = false;

  const stack: Array<{ kind: 'object'; keys: Set<string> } | { kind: 'array' }> = [];
  let state: 'value' | 'key' | 'afterValue' = 'value';

  while (index <= text.length) {
    index = skipWhitespace(text, index);
    if (state === 'value') {
      if (index >= text.length) return false;
      const code = text.charCodeAt(index);
      if (code === 0x7b) {
        index = skipWhitespace(text, index + 1);
        if (text.charCodeAt(index) === 0x7d) {
          index++;
          state = 'afterValue';
        } else {
          stack.push({ kind: 'object', keys: new Set() });
          state = 'key';
        }
      } else if (code === 0x5b) {
        index = skipWhitespace(text, index + 1);
        if (text.charCodeAt(index) === 0x5d) {
          index++;
          state = 'afterValue';
        } else {
          stack.push({ kind: 'array' });
          state = 'value';
        }
      } else if (code === 0x22) {
        const end = scanStringEnd(text, index);
        if (end === -1) return false;
        index = end;
        state = 'afterValue';
      } else {
        const start = index;
        while (index < text.length && isPrimitiveChar(text.charCodeAt(index))) index++;
        if (index === start) return false;
        state = 'afterValue';
      }
      continue;
    }

    if (state === 'key') {
      if (index >= text.length || text.charCodeAt(index) !== 0x22) return false;
      const end = scanStringEnd(text, index);
      if (end === -1) return false;
      const top = stack[stack.length - 1];
      if (!top || top.kind !== 'object') return false;
      if (stack.length === 1 || inspectProofs) {
        const key = decodeJsonString(text, index, end);
        if (key === undefined) return false;
        if (top.keys.has(key)) return true;
        top.keys.add(key);
        // Traverse other values for structure without inspecting their member names.
        if (stack.length === 1) inspectProofs = key === 'proofs';
      }
      index = skipWhitespace(text, end);
      if (index >= text.length || text.charCodeAt(index) !== 0x3a) return false;
      index++;
      state = 'value';
      continue;
    }

    if (stack.length === 0 || index >= text.length) return false;
    const top = stack[stack.length - 1];
    const code = text.charCodeAt(index);
    if (top.kind === 'object') {
      if (code === 0x2c) {
        index++;
        state = 'key';
      } else if (code === 0x7d) {
        index++;
        stack.pop();
      } else {
        return false;
      }
    } else if (code === 0x2c) {
      index++;
      state = 'value';
    } else if (code === 0x5d) {
      index++;
      stack.pop();
    } else {
      return false;
    }
  }
  return false;
}
