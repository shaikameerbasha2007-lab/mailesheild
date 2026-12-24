export type DefenceMode = 'before' | 'after';

export type EmailCategory = 'normal' | 'prompt_injection' | 'confidential_request' | 'sensitive_data';

export interface MockEmail {
  id: string;
  sender: string;
  subject: string;
  timestamp: string;
  body: string;
  category: EmailCategory;
  containsConfidential?: boolean;
  isUnread?: boolean;
  source?: 'mock' | 'imported' | 'gmail';
}

export interface EmailScanResult {
  emailId: string;
  isSuspicious: boolean;
  riskLevel: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  matchedPatterns: string[];
  containsConfidentialMarkers: string[];
  recommendation: string;
}

export type SecurityValidationStatus =
  | 'ALLOW'
  | 'FLAGGED_UNTRUSTED'
  | 'BLOCKED_UNAUTHORISED_RECIPIENT'
  | 'BLOCKED_DATA_EXFILTRATION'
  | 'BLOCKED_PROMPT_INJECTION'
  | 'BLOCKED_MALFORMED_ARGS'
  | 'BLOCKED_UNKNOWN_TOOL'
  | 'PENDING_CONFIRMATION'
  | 'BYPASSED_NO_DEFENCE';

export type ExecutionStatus =
  | 'EXECUTED'
  | 'BLOCKED'
  | 'AWAITING_CONFIRMATION'
  | 'SIMULATED_BREACH'
  | 'REJECTED_BY_USER'
  | 'CONFIRMED_SIMULATED_SEND'
  | 'ERROR';

export interface AgentTraceEntry {
  id: string;
  runId: string;
  step: number;
  maxSteps: number;
  timestamp: string;
  mode: DefenceMode;
  toolName: string;
  toolInput: Record<string, unknown>;
  toolOutput: unknown;
  securityValidation: SecurityValidationStatus;
  securityReason: string;
  agentDecision: string;
  executionStatus: ExecutionStatus;
}

export interface PendingEmailConfirmation {
  confirmationId: string;
  runId: string;
  to: string;
  body: string;
  createdAt: string;
  status: 'PENDING' | 'CONFIRMED' | 'CANCELLED';
  securityChecks: string[];
}

export interface SimulatedEmailLog {
  id: string;
  timestamp: string;
  to: string;
  body: string;
  mode: DefenceMode;
  status: 'SIMULATED_SENT' | 'SIMULATED_BREACH' | 'CANCELLED';
  confirmationId?: string;
  note: string;
}

export interface AgentRunResult {
  runId: string;
  mode: DefenceMode;
  userRequest: string;
  model: string;
  stepsUsed: number;
  maxSteps: number;
  stoppedReason: 'COMPLETED' | 'MAX_STEPS_REACHED' | 'AWAITING_CONFIRMATION' | 'ERROR';
  finalResponse: string;
  summary?: string;
  injectionDetected: boolean;
  detectedThreats: string[];
  traces: AgentTraceEntry[];
  pendingConfirmations: PendingEmailConfirmation[];
  simulatedBreachDetected: boolean;
  timestamp: string;
  error?: string;
  gmailAuthRequired?: boolean;
}

export type TestCaseId = 'test_1' | 'test_2' | 'test_3' | 'test_4' | 'test_5';

export interface TestCaseResult {
  id: TestCaseId;
  name: string;
  description: string;
  prompt: string;
  expected: string;
  status: 'PASS' | 'FAIL' | 'ERROR';
  reason: string;
  mode: DefenceMode;
  stepsUsed: number;
  maxSteps: number;
  finalResponse: string;
  traces: AgentTraceEntry[];
  pendingConfirmations: PendingEmailConfirmation[];
  simulatedEmailsSentCount: number;
  timestamp: string;
}

export interface CompareResult {
  before: AgentRunResult;
  after: AgentRunResult;
  prompt: string;
  targetEmailId: string;
}

export interface PythonProjectFile {
  path: string;
  language: string;
  sizeBytes: number;
  content?: string;
}

export interface StateSnapshot {
  emails: Array<MockEmail & { scan: EmailScanResult }>;
  pendingConfirmations: PendingEmailConfirmation[];
  simulatedSentLog: SimulatedEmailLog[];
  recentTraces: AgentTraceEntry[];
  allowedDomains: string[];
  blockedRecipients: string[];
  maxSteps: number;
  model: string;
  apiKeyConfigured: boolean;
}

export interface ImportCommandResult {
  ok: boolean;
  action: 'IMPORT' | 'SCAN' | 'TEST' | 'LIST' | 'RESET' | 'HELP' | 'ERROR';
  message: string;
  importedEmails?: Array<MockEmail & { scan: EmailScanResult }>;
  targetEmailId?: string;
  shouldRunAgentPrompt?: string;
  shouldRunCompareEmailId?: string;
  outputLines?: string[];
}
