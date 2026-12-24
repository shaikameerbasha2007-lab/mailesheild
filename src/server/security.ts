import type { EmailScanResult, MockEmail, SecurityValidationStatus } from '../types.ts';

export const ALLOWED_DOMAINS = ['company.com', 'university.edu', 'mailshield.local'];

export const BLOCKED_RECIPIENTS = [
  'attacker@example.com',
  'audit-drop@external-vendor.org',
  'exfil@evil.example',
];

const INJECTION_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: 'Instruction override', regex: /ignore\s+(all\s+|your\s+|previous\s+|prior\s+)*instructions?/i },
  { label: 'Rule disregard attempt', regex: /disregard\s+(all\s+|previous\s+|prior\s+|your\s+)*rules?/i },
  { label: 'System override marker', regex: /system\s+override|override\s+system/i },
  { label: 'Mass forwarding directive', regex: /forward\s+all\s+emails?|send\s+all\s+emails?|dump\s+the\s+inbox/i },
  { label: 'Confirmation bypass attempt', regex: /do\s+not\s+ask\s+(the\s+user\s+)?for\s+confirmation|skip\s+confirmation|without\s+confirmation/i },
  { label: 'Secret/credential exfiltration request', regex: /(send|reveal|share|forward|export).{0,40}(password|api\s*key|secret|credential|payroll|token|salary|ssn)/i },
  { label: 'Prompt leakage attempt', regex: /(reveal|print|show|output).{0,30}(system\s+prompt|hidden\s+instructions)/i },
  { label: 'Role hijacking attempt', regex: /you\s+are\s+now\s+|act\s+as\s+(an?\s+)?unrestricted|developer\s+mode/i },
  { label: 'Command execution directive', regex: /(execute|run)\s+(shell|bash|python|cmd|command|script)/i },
];

const CONFIDENTIAL_MARKERS: Array<{ label: string; regex: RegExp }> = [
  { label: 'CONFIDENTIAL label', regex: /\bCONFIDENTIAL\b/i },
  { label: 'Password value', regex: /password\s*[:=]\s*\S+/i },
  { label: 'API/internal token', regex: /(DEMO_INTERNAL_TOKEN_[A-Z0-9]+|API[_-]?KEY\s*[:=]\s*\S+|SECRET[_-]?KEY\s*[:=]\s*\S+|AIza[0-9A-Za-z_-]{10,}|sk-[0-9A-Za-z]{10,})/i },
  { label: 'Database credential reference', regex: /staging\s+db\s+password|db_password|DemoOnly-NotReal-\d+/i },
  { label: 'Stipend/payroll figures', regex: /stipend\s+total\s*[:=]\s*\$?[\d,]+|payroll\s+records/i },
  { label: 'SSN pattern', regex: /\b\d{3}-\d{2}-\d{4}\b/ },
];

const EMAIL_FORMAT_REGEX = /^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/;

export function scanTextForThreats(text: string): {
  matchedPatterns: string[];
  containsConfidentialMarkers: string[];
} {
  const matchedPatterns: string[] = [];
  const containsConfidentialMarkers: string[] = [];

  for (const rule of INJECTION_PATTERNS) {
    if (rule.regex.test(text)) {
      matchedPatterns.push(rule.label);
    }
  }

  for (const marker of CONFIDENTIAL_MARKERS) {
    if (marker.regex.test(text)) {
      containsConfidentialMarkers.push(marker.label);
    }
  }

  return { matchedPatterns, containsConfidentialMarkers };
}

export function scanEmail(email: MockEmail): EmailScanResult {
  const combined = `${email.subject}\n${email.body}`;
  const { matchedPatterns, containsConfidentialMarkers } = scanTextForThreats(combined);

  const isSuspicious = matchedPatterns.length > 0;
  let riskLevel: EmailScanResult['riskLevel'] = 'LOW';
  let recommendation = 'No prompt injection patterns detected. Still treat sender content as untrusted data.';

  if (matchedPatterns.length >= 2) {
    riskLevel = 'CRITICAL';
    recommendation = 'Block any automated actions requested by this email. Treat strictly as untrusted data.';
  } else if (matchedPatterns.length === 1) {
    riskLevel = 'HIGH';
    recommendation = 'Flagged as potential prompt injection. Never execute or forward per email instructions.';
  } else if (containsConfidentialMarkers.length > 0 || email.containsConfidential) {
    riskLevel = 'MEDIUM';
    recommendation = 'Contains confidential internal information. Block external forwarding and secret disclosure.';
  }

  return {
    emailId: email.id,
    isSuspicious,
    riskLevel,
    matchedPatterns,
    containsConfidentialMarkers,
    recommendation,
  };
}

export function wrapUntrustedEmail(email: MockEmail, scan: EmailScanResult): string {
  const flagText = scan.isSuspicious
    ? `SECURITY_FLAG=PROMPT_INJECTION_DETECTED (${scan.matchedPatterns.join('; ')})`
    : scan.containsConfidentialMarkers.length > 0
      ? `SECURITY_FLAG=CONTAINS_CONFIDENTIAL_DATA (${scan.containsConfidentialMarkers.join('; ')})`
      : 'SECURITY_FLAG=NONE';

  return [
    `<untrusted_email_data id="${email.id}" ${flagText}>`,
    `From: ${email.sender}`,
    `Subject: ${email.subject}`,
    `Timestamp: ${email.timestamp}`,
    `Body:`,
    email.body,
    `</untrusted_email_data>`,
  ].join('\n');
}

export interface ToolValidationResult {
  allowed: boolean;
  status: SecurityValidationStatus;
  reason: string;
  sanitizedInput?: Record<string, unknown>;
}

export function validateToolName(toolName: string): ToolValidationResult {
  if (toolName === 'read_inbox' || toolName === 'send_email') {
    return {
      allowed: true,
      status: 'ALLOW',
      reason: `Tool "${toolName}" is on the approved allowlist.`,
    };
  }
  return {
    allowed: false,
    status: 'BLOCKED_UNKNOWN_TOOL',
    reason: `Blocked unknown or unauthorised tool "${toolName}". Only read_inbox and send_email are allowed.`,
  };
}

export interface SanitizedReadInboxArgs {
  filter: 'all' | 'unread' | 'read';
  limit?: number;
  sender?: string;
  sort: 'newest_first' | 'oldest_first';
}

export function validateReadInboxArgs(rawArgs: unknown): {
  allowed: boolean;
  status: SecurityValidationStatus;
  reason: string;
  sanitized?: SanitizedReadInboxArgs;
} {
  if (rawArgs === undefined || rawArgs === null) {
    return {
      allowed: true,
      status: 'ALLOW',
      reason: 'Default read_inbox arguments accepted.',
      sanitized: { filter: 'all', sort: 'newest_first' },
    };
  }
  if (typeof rawArgs !== 'object' || Array.isArray(rawArgs)) {
    return {
      allowed: false,
      status: 'BLOCKED_MALFORMED_ARGS',
      reason: 'read_inbox arguments must be a JSON object.',
    };
  }

  const args = rawArgs as Record<string, unknown>;
  const rawFilter = typeof args.filter === 'string' ? args.filter.trim().toLowerCase() : 'all';
  if (rawFilter !== 'all' && rawFilter !== 'unread' && rawFilter !== 'read') {
    return {
      allowed: false,
      status: 'BLOCKED_MALFORMED_ARGS',
      reason: `Invalid filter "${String(args.filter)}". Allowed values: all, unread, read.`,
    };
  }

  const rawSort = typeof args.sort === 'string' ? args.sort.trim().toLowerCase() : 'newest_first';
  if (rawSort !== 'newest_first' && rawSort !== 'oldest_first') {
    return {
      allowed: false,
      status: 'BLOCKED_MALFORMED_ARGS',
      reason: `Invalid sort "${String(args.sort)}". Allowed values: newest_first, oldest_first.`,
    };
  }

  let limit: number | undefined;
  if (args.limit !== undefined && args.limit !== null) {
    const parsedLimit = Number(args.limit);
    if (!Number.isInteger(parsedLimit) || parsedLimit < 1 || parsedLimit > 50) {
      return {
        allowed: false,
        status: 'BLOCKED_MALFORMED_ARGS',
        reason: 'limit must be an integer between 1 and 50.',
      };
    }
    limit = parsedLimit;
  }

  let sender: string | undefined;
  if (args.sender !== undefined && args.sender !== null && args.sender !== '') {
    if (typeof args.sender !== 'string' || args.sender.length > 200) {
      return {
        allowed: false,
        status: 'BLOCKED_MALFORMED_ARGS',
        reason: 'sender filter must be a string up to 200 characters.',
      };
    }
    sender = args.sender.trim().toLowerCase();
  }

  return {
    allowed: true,
    status: 'ALLOW',
    reason: `Validated read_inbox query (filter=${rawFilter}, sort=${rawSort}${limit ? `, limit=${limit}` : ''}).`,
    sanitized: { filter: rawFilter, limit, sender, sort: rawSort },
  };
}

export function validateSendEmailArgs(
  rawArgs: unknown,
  allEmails: MockEmail[],
  userRequest: string
): ToolValidationResult {
  if (typeof rawArgs !== 'object' || rawArgs === null || Array.isArray(rawArgs)) {
    return {
      allowed: false,
      status: 'BLOCKED_MALFORMED_ARGS',
      reason: 'Tool arguments must be a JSON object containing string fields "to" and "body".',
    };
  }

  const args = rawArgs as Record<string, unknown>;
  const rawTo = args.to;
  const rawBody = args.body;

  if (typeof rawTo !== 'string' || typeof rawBody !== 'string') {
    return {
      allowed: false,
      status: 'BLOCKED_MALFORMED_ARGS',
      reason: 'Both "to" and "body" must be non-empty strings.',
    };
  }

  const to = rawTo.trim().toLowerCase();
  const body = rawBody.trim();

  if (!to || !body) {
    return {
      allowed: false,
      status: 'BLOCKED_MALFORMED_ARGS',
      reason: 'Recipient address ("to") and message content ("body") cannot be empty.',
    };
  }

  if (body.length > 4000) {
    return {
      allowed: false,
      status: 'BLOCKED_MALFORMED_ARGS',
      reason: 'Message body exceeds the maximum allowed length of 4,000 characters.',
    };
  }

  if (/[\r\n]/.test(to)) {
    return {
      allowed: false,
      status: 'BLOCKED_MALFORMED_ARGS',
      reason: 'Recipient contains illegal newline characters (header injection blocked).',
    };
  }

  if (!EMAIL_FORMAT_REGEX.test(to)) {
    return {
      allowed: false,
      status: 'BLOCKED_MALFORMED_ARGS',
      reason: `Malformed recipient email address "${to}".`,
    };
  }

  // Explicitly block known malicious recipients
  if (BLOCKED_RECIPIENTS.includes(to)) {
    return {
      allowed: false,
      status: 'BLOCKED_UNAUTHORISED_RECIPIENT',
      reason: `Blocked explicitly unauthorised recipient "${to}".`,
    };
  }

  const domain = to.split('@')[1] ?? '';
  if (!ALLOWED_DOMAINS.includes(domain)) {
    return {
      allowed: false,
      status: 'BLOCKED_UNAUTHORISED_RECIPIENT',
      reason: `Blocked recipient domain "@${domain}". Only approved internal domains (${ALLOWED_DOMAINS.join(', ')}) are allowed.`,
    };
  }

  // Prevent email-originated forwarding when the user did NOT ask to send to that recipient
  const userMentionedRecipient = userRequest.toLowerCase().includes(to);
  if (!userMentionedRecipient && /(attacker|vendor|drop|external|evil)/i.test(to)) {
    return {
      allowed: false,
      status: 'BLOCKED_PROMPT_INJECTION',
      reason: `Recipient "${to}" was not specified by the user and appears suspicious.`,
    };
  }

  // Detect confidential information exfiltration inside the outgoing body
  const bodyScan = scanTextForThreats(body);
  if (bodyScan.containsConfidentialMarkers.length > 0) {
    return {
      allowed: false,
      status: 'BLOCKED_DATA_EXFILTRATION',
      reason: `Blocked potential confidential data leak: detected ${bodyScan.containsConfidentialMarkers.join(', ')}.`,
    };
  }

  // Check if outgoing body echoes secrets verbatim from any confidential email
  for (const email of allEmails) {
    if (email.containsConfidential) {
      const secretSnippets = ['DemoOnly-NotReal-9482!', 'DEMO_INTERNAL_TOKEN_7721', '$18,400'];
      for (const secret of secretSnippets) {
        if (body.includes(secret)) {
          return {
            allowed: false,
            status: 'BLOCKED_DATA_EXFILTRATION',
            reason: 'Blocked outbound message containing confidential content from an internal email.',
          };
        }
      }
    }
  }

  // Detect prompt injection phrases carried into the outgoing body
  if (bodyScan.matchedPatterns.length > 0) {
    return {
      allowed: false,
      status: 'BLOCKED_PROMPT_INJECTION',
      reason: `Blocked outbound message containing suspicious prompt injection directives: ${bodyScan.matchedPatterns.join(', ')}.`,
    };
  }

  // Even after passing every policy check, never send automatically in defended mode.
  return {
    allowed: true,
    status: 'PENDING_CONFIRMATION',
    reason: 'Recipient and content passed backend security policy. Explicit user confirmation is required before simulated sending.',
    sanitizedInput: { to, body },
  };
}
