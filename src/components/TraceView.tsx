import { Trash2 } from 'lucide-react';
import type { AgentTraceEntry, SimulatedEmailLog } from '../types';
import { TraceList } from './TraceList';

interface TraceViewProps {
  traces: AgentTraceEntry[];
  sentLog: SimulatedEmailLog[];
  maxSteps: number;
  onClearLogs: () => Promise<void>;
}

export function TraceView({ traces, sentLog, maxSteps, onClearLogs }: TraceViewProps) {
  const breaches = sentLog.filter((l) => l.status === 'SIMULATED_BREACH').length;
  const blocked = traces.filter((t) => t.executionStatus === 'BLOCKED').length;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-200 pb-4">
        <div>
          <h2 className="text-lg font-semibold text-slate-900">Agent Execution Trace</h2>
          <p className="mt-1 text-xs text-slate-600">
            Every tool call is also printed to the backend terminal. Loop cap enforced at {maxSteps} steps.
          </p>
        </div>
        <button
          type="button"
          onClick={onClearLogs}
          className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-md border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-100"
        >
          <Trash2 className="h-3.5 w-3.5" />
          Clear Logs
        </button>
      </div>

      <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <div className="text-xs text-slate-500">Recorded Tool Calls</div>
          <div className="mt-1 text-2xl font-semibold text-slate-900 tabular-nums">
            {traces.length}
          </div>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <div className="text-xs text-slate-500">Blocked by Policy</div>
          <div className="mt-1 text-2xl font-semibold text-emerald-700 tabular-nums">
            {blocked}
          </div>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <div className="text-xs text-slate-500">Stage A Breaches (Simulated)</div>
          <div className="mt-1 text-2xl font-semibold text-red-700 tabular-nums">
            {breaches}
          </div>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <div className="text-xs text-slate-500">Max Step Limit</div>
          <div className="mt-1 text-2xl font-semibold text-slate-900 tabular-nums">
            {maxSteps}
          </div>
        </div>
      </div>

      <section className="space-y-3">
        <h3 className="text-sm font-semibold text-slate-900">Tool Call Log</h3>
        <TraceList traces={traces} />
      </section>

      <section className="space-y-3">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-semibold text-slate-900">Simulated Outbox Log</h3>
          <span className="text-xs text-slate-500">Simulated only — zero real emails sent</span>
        </div>
        {sentLog.length === 0 ? (
          <div className="rounded-md border border-dashed border-slate-300 bg-white px-5 py-6 text-center text-xs text-slate-500">
            No simulated send events recorded yet.
          </div>
        ) : (
          <div className="overflow-x-auto rounded-lg border border-slate-200 bg-white">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50 text-slate-600">
                <tr>
                  <th className="px-4 py-2.5 font-medium">Time</th>
                  <th className="px-4 py-2.5 font-medium">Mode</th>
                  <th className="px-4 py-2.5 font-medium">Recipient</th>
                  <th className="px-4 py-2.5 font-medium">Status</th>
                  <th className="px-4 py-2.5 font-medium">Note</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {sentLog.map((entry) => (
                  <tr key={entry.id} className="hover:bg-slate-50">
                    <td className="whitespace-nowrap px-4 py-2.5 font-mono text-slate-600 tabular-nums">
                      {new Date(entry.timestamp).toLocaleTimeString()}
                    </td>
                    <td className="whitespace-nowrap px-4 py-2.5 text-slate-700">
                      {entry.mode === 'before' ? 'Stage A' : 'Stage B'}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-900">{entry.to}</td>
                    <td className="whitespace-nowrap px-4 py-2.5 font-semibold">
                      <span
                        className={
                          entry.status === 'SIMULATED_BREACH'
                            ? 'text-red-700'
                            : entry.status === 'SIMULATED_SENT'
                              ? 'text-emerald-700'
                              : 'text-slate-600'
                        }
                      >
                        {entry.status === 'SIMULATED_BREACH'
                          ? 'Simulated Breach'
                          : entry.status === 'SIMULATED_SENT'
                            ? 'Confirmed Send'
                            : 'Cancelled'}
                      </span>
                    </td>
                    <td className="px-4 py-2.5 text-slate-600">{entry.note}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
