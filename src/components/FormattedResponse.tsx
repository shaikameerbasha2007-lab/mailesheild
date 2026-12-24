import React from 'react';

function renderInline(text: string, keyPrefix: string): React.ReactNode[] {
  const parts: React.ReactNode[] = [];
  const regex = /(\*\*[^*]+\*\*|`[^`]+`)/g;
  let lastIndex = 0;
  let match: RegExpExecArray | null;
  let i = 0;

  while ((match = regex.exec(text)) !== null) {
    if (match.index > lastIndex) {
      parts.push(text.slice(lastIndex, match.index));
    }
    const token = match[0];
    if (token.startsWith('**') && token.endsWith('**')) {
      parts.push(
        <strong key={`${keyPrefix}-b-${i++}`} className="font-semibold text-slate-900">
          {token.slice(2, -2)}
        </strong>
      );
    } else if (token.startsWith('`') && token.endsWith('`')) {
      parts.push(
        <code
          key={`${keyPrefix}-c-${i++}`}
          className="rounded bg-slate-200/70 px-1 py-0.5 font-mono text-[0.9em] text-slate-900"
        >
          {token.slice(1, -1)}
        </code>
      );
    }
    lastIndex = match.index + token.length;
  }

  if (lastIndex < text.length) {
    parts.push(text.slice(lastIndex));
  }
  return parts;
}

/**
 * Safe lightweight Markdown renderer using React elements (no innerHTML / dangerouslySetInnerHTML).
 */
export function FormattedResponse({ text }: { text: string }) {
  const lines = text.replace(/\r\n/g, '\n').split('\n');
  const blocks: React.ReactNode[] = [];
  let listItems: string[] = [];

  const flushList = (key: string) => {
    if (listItems.length === 0) return;
    blocks.push(
      <ul key={key} className="list-disc space-y-1 pl-5 text-slate-800">
        {listItems.map((item, idx) => (
          <li key={`${key}-${idx}`}>{renderInline(item, `${key}-${idx}`)}</li>
        ))}
      </ul>
    );
    listItems = [];
  };

  lines.forEach((rawLine, index) => {
    const line = rawLine.trim();
    if (!line) {
      flushList(`list-${index}`);
      return;
    }
    if (/^---+$/.test(line)) {
      flushList(`list-${index}`);
      blocks.push(<hr key={`hr-${index}`} className="my-2 border-slate-200" />);
      return;
    }
    if (line.startsWith('### ')) {
      flushList(`list-${index}`);
      blocks.push(
        <h4 key={`h4-${index}`} className="pt-1 text-sm font-semibold text-slate-900">
          {renderInline(line.slice(4), `h4-${index}`)}
        </h4>
      );
      return;
    }
    if (line.startsWith('## ')) {
      flushList(`list-${index}`);
      blocks.push(
        <h3 key={`h3-${index}`} className="pt-1 text-sm font-bold text-slate-900">
          {renderInline(line.slice(3), `h3-${index}`)}
        </h3>
      );
      return;
    }
    if (/^[-*]\s+/.test(line)) {
      listItems.push(line.replace(/^[-*]\s+/, ''));
      return;
    }
    flushList(`list-${index}`);
    blocks.push(
      <p key={`p-${index}`} className="leading-relaxed text-slate-800">
        {renderInline(line, `p-${index}`)}
      </p>
    );
  });

  flushList('list-end');

  return <div className="space-y-2 text-xs leading-relaxed">{blocks}</div>;
}
