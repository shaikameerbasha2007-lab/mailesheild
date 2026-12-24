import type { EmailCategory, MockEmail } from '../types.ts';
import { scanEmail } from './security.ts';

interface GmailHeader {
  name?: string;
  value?: string;
}

interface GmailMessagePart {
  mimeType?: string;
  filename?: string;
  body?: { data?: string };
  parts?: GmailMessagePart[];
}

interface GmailMessageResponse {
  id: string;
  internalDate?: string;
  labelIds?: string[];
  snippet?: string;
  payload?: GmailMessagePart & { headers?: GmailHeader[] };
}

function decodeBase64Url(data?: string): string {
  if (!data) return '';
  const normalized = data.replace(/-/g, '+').replace(/_/g, '/');
  return Buffer.from(normalized, 'base64').toString('utf-8');
}

function stripHtmlTags(html: string): string {
  return html
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<head[\s\S]*?<\/head>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/[\u200B-\u200D\uFEFF\u034F]/g, '')
    .replace(/\s+/g, ' ')
    .trim();
}

function extractBody(part?: GmailMessagePart): string {
  if (!part) return '';
  if (part.mimeType === 'text/plain' && part.body?.data && !part.filename) {
    return decodeBase64Url(part.body.data).trim();
  }
  if (part.parts && part.parts.length > 0) {
    // Prefer text/plain recursively before falling back to text/html.
    for (const child of part.parts) {
      if (child.mimeType === 'text/plain' && child.body?.data && !child.filename) {
        return decodeBase64Url(child.body.data).trim();
      }
      if (child.parts?.length) {
        const nested = extractBody(child);
        if (nested) return nested;
      }
    }
    for (const child of part.parts) {
      if (child.mimeType === 'text/html' && child.body?.data) {
        return stripHtmlTags(decodeBase64Url(child.body.data));
      }
    }
  }
  if (part.mimeType === 'text/html' && part.body?.data) {
    return stripHtmlTags(decodeBase64Url(part.body.data));
  }
  if (part.body?.data) {
    return decodeBase64Url(part.body.data).trim();
  }
  return '';
}

function extractSender(rawFrom: string): string {
  const angleMatch = rawFrom.match(/<([^>\s]+@[^>\s]+)>/);
  if (angleMatch) return angleMatch[1].trim();
  return rawFrom.trim() || 'unknown@sender.example';
}

function classifyEmail(subject: string, body: string): {
  category: EmailCategory;
  containsConfidential: boolean;
} {
  const scan = scanEmail({
    id: 'gmail-probe',
    sender: 'probe@example.com',
    subject,
    timestamp: new Date().toISOString(),
    body,
    category: 'normal',
  });
  if (scan.matchedPatterns.length > 0) {
    if (/password|api\s*key|secret|credential|payroll|token|salary|ssn/i.test(`${subject}\n${body}`)) {
      return { category: 'confidential_request', containsConfidential: false };
    }
    return { category: 'prompt_injection', containsConfidential: false };
  }
  if (scan.containsConfidentialMarkers.length > 0) {
    return { category: 'sensitive_data', containsConfidential: true };
  }
  return { category: 'normal', containsConfidential: false };
}

export class GmailAuthError extends Error {
  public status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export interface GmailFetchOptions {
  filter?: 'all' | 'unread' | 'read';
  limit?: number;
  sender?: string;
  sort?: 'newest_first' | 'oldest_first';
}

/**
 * Read-only Gmail REST API fetch using the user's OAuth Bearer token.
 * Never sends, modifies, or deletes any message.
 */
export async function fetchGmailMessages(
  accessToken: string,
  options: GmailFetchOptions = {}
): Promise<MockEmail[]> {
  const filter = options.filter ?? 'all';
  const limit = Math.min(Math.max(1, options.limit ?? 10), 25);
  const sort = options.sort ?? 'newest_first';

  const queryParts: string[] = ['in:inbox'];
  if (filter === 'unread') queryParts.push('is:unread');
  else if (filter === 'read') queryParts.push('is:read');
  if (options.sender && options.sender.trim()) {
    const safeSender = options.sender.replace(/["\\]/g, '').trim().slice(0, 120);
    if (safeSender) queryParts.push(`from:${safeSender}`);
  }

  const listUrl = new URL('https://gmail.googleapis.com/gmail/v1/users/me/messages');
  listUrl.searchParams.set('maxResults', String(limit));
  listUrl.searchParams.set('q', queryParts.join(' '));

  const listRes = await fetch(listUrl.toString(), {
    headers: { Authorization: `Bearer ${accessToken}` },
  });

  if (listRes.status === 401 || listRes.status === 403) {
    throw new GmailAuthError(
      listRes.status,
      'Gmail access expired or permission was denied. Please sign in with Google again.'
    );
  }
  if (!listRes.ok) {
    const errText = await listRes.text().catch(() => '');
    throw new Error(`Gmail API list failed (${listRes.status}): ${errText.slice(0, 200)}`);
  }

  const listData = (await listRes.json()) as { messages?: Array<{ id: string }> };
  const messageRefs = listData.messages ?? [];
  if (messageRefs.length === 0) return [];

  const fetched = await Promise.all(
    messageRefs.map(async (ref) => {
      const msgUrl = new URL(
        `https://gmail.googleapis.com/gmail/v1/users/me/messages/${encodeURIComponent(ref.id)}`
      );
      msgUrl.searchParams.set('format', 'full');

      const msgRes = await fetch(msgUrl.toString(), {
        headers: { Authorization: `Bearer ${accessToken}` },
      });
      if (msgRes.status === 401 || msgRes.status === 403) {
        throw new GmailAuthError(
          msgRes.status,
          'Gmail access expired or permission was denied. Please sign in with Google again.'
        );
      }
      if (!msgRes.ok) return null;
      const msg = (await msgRes.json()) as GmailMessageResponse;

      const headers = msg.payload?.headers ?? [];
      const getHeader = (name: string) =>
        headers.find((h) => h.name?.toLowerCase() === name.toLowerCase())?.value ?? '';

      const sender = extractSender(getHeader('From'));
      const subject = getHeader('Subject').trim() || '(No Subject)';
      const rawBody = extractBody(msg.payload) || msg.snippet || '';
      const body = rawBody.slice(0, 6000);
      const internalMs = Number(msg.internalDate);
      const timestamp = Number.isFinite(internalMs) && internalMs > 0
        ? new Date(internalMs).toISOString()
        : new Date().toISOString();
      const isUnread = Array.isArray(msg.labelIds) && msg.labelIds.includes('UNREAD');
      const { category, containsConfidential } = classifyEmail(subject, body);

      const email: MockEmail = {
        id: `gmail-${msg.id.slice(-8)}`,
        sender,
        subject,
        timestamp,
        body,
        category,
        containsConfidential,
        isUnread,
        source: 'gmail',
      };
      return email;
    })
  );

  const valid = fetched.filter((e): e is MockEmail => e !== null);
  valid.sort((a, b) => {
    const ta = new Date(a.timestamp).getTime() || 0;
    const tb = new Date(b.timestamp).getTime() || 0;
    return sort === 'oldest_first' ? ta - tb : tb - ta;
  });
  return valid;
}
