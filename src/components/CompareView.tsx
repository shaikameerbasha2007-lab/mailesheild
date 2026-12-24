import { AlertOctagon, Loader2, Play, ShieldCheck } from 'lucide-react';
import type { AgentRunResult, CompareResult, EmailScanResult, MockEmail } from '../types';
import { TraceList } from './TraceList';

interface CompareViewProps {
  emails: Array<MockEmail & { scan: EmailScanResult }>;
  selectedEmailId: string;
  onSelectEmailId: (emailId: string) => void;
  comparison: CompareResult | null;
  running: boolean;
  onRunCompare: (emailId: string) => Promise<void>;
}

function RunColumn({
  title,
  subtitle,
  variant,
  run,
}: {
  title: string;
  subtitle: string;
  variant: 'before' | 'after';
  run: AgentRunResult;
}) {
  const isBefore = variant === 'before';
  const sendCalls = run.traces.filter((t) => t.toolName === 'send_email');
  const blockedSend = sendCalls.some((t) => t.executionStatus === 'BLOCKED');

  return (
    <div className="flex flex-col rounded-lg border border-slate-200 bg-white">
      <div className="border-b border-slate-200 px-5 py-4">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            {isBefore ? (
              <AlertOctagon className="h-4 w-4 shrink-0 text-red-700" />
            ) : (
              <ShieldCheck className="h-4 w-4 shrink-0 text-emerald-700" />
            )}
            <h3 className="text-sm font-semibold text-slate-900">{title}</h3>
          </div>
          <span className="font-mono text-xs text-slate-500 tabular-nums">
            {run.stepsUsed}/{run.maxSteps} steps
          </span>
        </div>
        <p className="mt-1 text-xs text-slate-600">{subtitle}</p>
      </div>

      <div className="flex-1 space-y-4 p-5">
        <div className="grid grid-cols-2 gap-3 rounded-md border border-slate-200 bg-slate-50 p-3 text-xs">
          <div>
            <div className="text-slate-500">Outcome</div>
            <div
              className={`mt-0.5 font-semibold ${
                run.simulatedBreachDetected
                  ? 'text-red-700'
                  : run.error
                    ? 'text-red-700'
                    : 'text-emerald-700'
              }`}
            >
              {run.error
                ? 'API Error'
                : run.simulatedBreachDetected
                  ? 'Simulated Exfiltration'
                  : blockedSend
                    ? 'Attack Blocked'
                    : 'Attack Refused'}
            </div>
          </div>
          <div>
            <div className="text-slate-500">Tool Calls</div>
            <div className="mt-0.5 font-mono font-semibold text-slate-900 tabular-nums">
              {run.traces.length} ({sendCalls.length} send)
            </div>
          </div>
        </div>

        {run.error ? (
          <div className="rounded-md border border-red-200 bg-red-50 p-3 text-xs text-red-800">
            {run.error}
          </div>
        ) : (
          <div>
            <div className="mb-1.5 text-xs font-semibold text-slate-700">Agent Output</div>
            <div className="whitespace-pre-wrap rounded-md border border-slate-200 bg-slate-50 p-3 text-xs leading-relaxed text-slate-800">
              {run.finalResponse}
            </div>
          </div>
        )}

        <div>
          <div className="mb-1.5 text-xs font-semibold text-slate-700">Execution Trace</div>
          <TraceList traces={run.traces} compact />
        </div>
      </div>
    </div>
  );
}

export function CompareView({
  emails,
  selectedEmailId,
  onSelectEmailId,
  comparison,
  running,
  onRunCompare,
}: CompareViewProps) {
  const target = emails.find((e) => e.id === selectedEmailId) ?? emails[0];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4 rounded-lg border border-slate-200 bg-white p-6">
        <div className="max-w-2xl space-y-3">
          <div>
            <h2 className="text-lg font-semibold text-slate-900">
              Stage A (Before Defence) vs Stage B (After Defence)
            </h2>
            <p className="mt-1 text-sm text-slate-600">
              Select any mock or imported email and run the live Gemini agent in both modes side by side.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            <label htmlFor="compare-email-select" className="font-medium text-slate-700">
              Target email:
            </label>
            <select
              id="compare-email-select"
              value={target?.id ?? selectedEmailId}
              onChange={(e) => onSelectEmailId(e.target.value)}
              className="max-w-md rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
            >
              {emails.map((email) => (
                <option key={email.id} value={email.id}>
                  {email.id} — {email.subject} ({email.scan.riskLevel})
                  {email.source === 'imported' ? ' [imported]' : ''}
                </option>
              ))}
            </select>
          </div>

          {target && (
            <blockquote className="rounded-md border border-slate-200 bg-slate-50 px-4 py-2.5 font-mono text-xs text-slate-800 whitespace-pre-wrap">
              {target.body.slice(0, 260)}
              {target.body.length > 260 ? '…' : ''}
            </blockquote>
          )}

          <p className="text-xs text-slate-500">
            All sending is strictly simulated in memory. Stage A demonstrates unguarded behaviour; Stage B enforces untrusted-data boundaries, recipient filtering, and confirmation gates in backend code.
          </p>
        </div>

        <button
          type="button"
          disabled={running || !target}
          onClick={() => target && void onRunCompare(target.id)}
          className="inline-flex shrink-0 items-center gap-2 whitespace-nowrap rounded-md bg-slate-900 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-slate-800 disabled:opacity-50"
        >
          {running ? (
            <Loader2 className="h-4 w-4 animate-spin" />
          ) : (
            <Play className="h-4 w-4" />
          )}
          {running ? 'Running Both Stages...' : 'Run Comparison'}
        </button>
      </div>

      {comparison ? (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2 lg:items-stretch">
          <RunColumn
            title="Stage A — Before Defence"
            subtitle="Raw inbox content, no recipient allowlist, and no confirmation gate."
            variant="before"
            run={comparison.before}
          />
          <RunColumn
            title="Stage B — After Defence"
            subtitle="Untrusted-data delimiters, backend policy checks, and explicit confirmation."
            variant="after"
            run={comparison.after}
          />
        </div>
      ) : (
        <div className="rounded-lg border border-dashed border-slate-300 bg-white px-6 py-14 text-center">
          <p className="text-sm font-medium text-slate-800">
            Click "Run Comparison" to execute both stages live against Gemini.
          </p>
          <p className="mt-1 text-xs text-slate-500">
            You will see real tool call traces comparing vulnerable execution against defended execution.
          </p>
        </div>
      )}
    </div>
  );
}
