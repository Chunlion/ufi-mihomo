'use strict';

function readSourceSection(source, name) {
  const startMarker = `// @f50-section:start ${name}`;
  const endMarker = `// @f50-section:end ${name}`;
  const start = source.indexOf(startMarker);
  if (start < 0) throw new Error(`Missing source section start sentinel: ${name}`);
  const bodyStart = source.indexOf('\n', start);
  if (bodyStart < 0) throw new Error(`Missing source section body: ${name}`);
  const end = source.indexOf(endMarker, bodyStart + 1);
  if (end < 0) throw new Error(`Missing source section end sentinel: ${name}`);
  return source.slice(bodyStart + 1, end);
}

function readSourceRange(source, name, startMarker, endMarker) {
  const section = readSourceSection(source, name);
  return readDelimitedRange(section, startMarker, endMarker, `section ${name}`);
}

function readDelimitedRange(source, startMarker, endMarker, label = 'source') {
  const start = source.indexOf(startMarker);
  const end = source.indexOf(endMarker, start + String(startMarker).length);
  if (start < 0 || end <= start) {
    throw new Error(`Missing source boundary in ${label}: ${startMarker} -> ${endMarker}`);
  }
  return source.slice(start, end);
}

function readSourceBlock(source, name, marker) {
  const section = readSourceSection(source, name);
  const start = section.indexOf(marker);
  if (start < 0) throw new Error(`Missing source block in section ${name}: ${marker}`);
  const open = section.indexOf('{', start);
  let depth = 0;
  for (let i = open; i < section.length; i++) {
    if (section[i] === '{') depth++;
    else if (section[i] === '}') {
      depth--;
      if (depth === 0) return section.slice(open, i + 1);
    }
  }
  throw new Error(`Unbalanced source block in section ${name}: ${marker}`);
}

module.exports = { readSourceSection, readSourceRange, readDelimitedRange, readSourceBlock };
