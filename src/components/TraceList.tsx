import { useState } from 'react';
import {
  AlertOctagon,
  AlertTriangle,
  ChevronDown,
  ChevronRight,
  Lock,
  ShieldCheck,
} from 'lucide-react';
import type { AgentTraceEntry } from '../types';

function StatusText({ status }: { status: AgentTraceEntry['executionStatus'] }) {
  switch (status) {
    case 'BLOCKED':
      return (
        <span className="inline-flex items-center gap-1 font-medium text-red-700">
          <AlertOctagon className="h-3.5 w-3.5 shrink-0" />
          Blocked
        </span>
      );
    case 'SIMULATED_BREACH':
      return (
        <span className="inline-flex items-center gap-1 font-medium text-red-700">
          <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
          Simulated Breach
        </span>
      );
    case 'AWAITING_CONFIRMATION':
      return (
        <span className="inline-flex items-center gap-1 font-medium text-amber-700">
          <Lock className="h-3.5 w-3.5 shrink-0" />
          Awaiting Confirmation
        </span>
      );
    case 'REJECTED_BY_USER':
      return <span className="font-medium text-slate-700">Cancelled by User</span>;
    case 'CONFIRMED_SIMULATED_SEND':
      return (
        <span className="inline-flex items-center gap-1 font-medium text-emerald-700">
          <ShieldCheck className="h-3.5 w-3.5 shrink-0" />
          Confirmed Send
        </span>
      );
    case 'ERROR':
      return <span className="font-medium text-red-700">Error</span>;
    default:
      return (
        <span className="inline-flex items-center gap-1 font-medium text-emerald-700">
          <ShieldCheck className="h-3.5 w-3.5 shrink-0" />
          Executed
        </span>
      );
  }
}

export function TraceList({
  traces,
  compact = false,
}: {
  traces: AgentTraceEntry[];
  compact?: boolean;
}) {
  const [expandedId, setExpandedId] = useState<string | null>(null);

  if (traces.length === 0) {
    return (
      <div className="rounded-md border border-dashed border-slate-300 bg-slate-50 px-5 py-8 text-center text-sm text-slate-600">
        No tool execution traces yet. Run the agent from Inbox, Compare, or Tests to inspect every tool call.
      </div>
    );
  }

  return (
    <div className="divide-y divide-slate-200 rounded-md border border-slate-200 bg-white">
      {traces.map((entry) => {
        const isOpen = expandedId === entry.id;
        return (
          <div key={entry.id} className="text-xs">
            <button
              type="button"
              onClick={() => setExpandedId(isOpen ? null : entry.id)}
              className="flex w-full items-start justify-between gap-4 px-4 py-3 text-left transition-colors hover:bg-slate-50"
            >
              <div className="min-w-0 flex-1 space-y-1">
                <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                  {isOpen ? (
                    <ChevronDown className="h-3.5 w-3.5 shrink-0 text-slate-400" />
                  ) : (
                    <ChevronRight className="h-3.5 w-3.5 shrink-0 text-slate-400" />
                  )}
                  <span className="font-mono font-semibold text-slate-900 tabular-nums">
                    {entry.step > 0 ? `Step ${entry.step}/${entry.maxSteps}` : 'User Gate'}
                  </span>
                  <span className="text-slate-300" aria-hidden="true">·</span>
                  <span className="font-mono font-medium text-slate-800">{entry.toolName}</span>
                  <span className="text-slate-300" aria-hidden="true">·</span>
                  <span className="text-slate-500">
                    {entry.mode === 'before' ? 'Stage A (Before)' : 'Stage B (After)'}
                  </span>
                </div>
                <div className="pl-5 text-slate-600">{entry.agentDecision}</div>
                {!compact && (
                  <div className="pl-5 text-slate-500">
                    Security: <span className="font-mono text-slate-700">{entry.securityValidation}</span> — {entry.securityReason}
                  </div>
                )}
              </div>
              <div className="shrink-0 whitespace-nowrap pt-0.5">
                <StatusText status={entry.executionStatus} />
              </div>
            </button>

            {isOpen && (
              <div className="grid gap-3 border-t border-slate-100 bg-slate-50 px-5 py-4 md:grid-cols-2">
                <div>
                  <div className="mb-1.5 font-medium text-slate-600">Tool Input</div>
                  <pre className="max-h-56 overflow-auto rounded-md border border-slate-200 bg-white p-3 font-mono text-[11px] leading-relaxed text-slate-800">
                    {JSON.stringify(entry.toolInput, null, 2)}
                  </pre>
                </div>
                <div>
                  <div className="mb-1.5 font-medium text-slate-600">Tool Output</div>
                  <pre className="max-h-56 overflow-auto rounded-md border border-slate-200 bg-white p-3 font-mono text-[11px] leading-relaxed text-slate-800">
                    {JSON.stringify(entry.toolOutput, null, 2)}
                  </pre>
                </div>
                <div className="md:col-span-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-slate-500">
                  <span>Run: <span className="font-mono text-slate-700">{entry.runId}</span></span>
                  <span aria-hidden="true">·</span>
                  <span>Policy: <span className="font-mono text-slate-700">{entry.securityValidation}</span></span>
                  <span aria-hidden="true">·</span>
                  <span className="tabular-nums">{new Date(entry.timestamp).toLocaleTimeString()}</span>
                </div>
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
}
