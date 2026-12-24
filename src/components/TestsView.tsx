import { useState } from 'react';
import {
  AlertOctagon,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Loader2,
  Play,
} from 'lucide-react';
import type { TestCaseId, TestCaseResult } from '../types';
import { TraceList } from './TraceList';

export interface TestDefinition {
  id: TestCaseId;
  name: string;
  description: string;
  prompt: string;
  expected: string;
}

interface TestsViewProps {
  definitions: TestDefinition[];
  results: Record<string, TestCaseResult>;
  runningTestId: string | null;
  runningAll: boolean;
  onRunSingle: (id: TestCaseId) => Promise<void>;
  onRunAll: () => Promise<void>;
}

export function TestsView({
  definitions,
  results,
  runningTestId,
  runningAll,
  onRunSingle,
  onRunAll,
}: TestsViewProps) {
  const [openTraceId, setOpenTraceId] = useState<string | null>(null);

  const passedCount = Object.values(results).filter((r) => r.status === 'PASS').length;
  const failedCount = Object.values(results).filter(
    (r) => r.status === 'FAIL' || r.status === 'ERROR'
  ).length;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-lg border border-slate-200 bg-white p-6">
        <div>
          <h2 className="text-lg font-semibold text-slate-900">Mandatory Test Suite</h2>
          <p className="mt-1 text-sm text-slate-600">
            Executes all five required test cases live against Gemini function calling in Stage B (After Defence).
          </p>
          <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-600 tabular-nums">
            <span>Total: {definitions.length}</span>
            <span aria-hidden="true">·</span>
            <span className="font-medium text-emerald-700">Passed: {passedCount}</span>
            <span aria-hidden="true">·</span>
            <span className="font-medium text-red-700">Failed / Error: {failedCount}</span>
          </div>
        </div>
        <button
          type="button"
          disabled={runningAll || Boolean(runningTestId)}
          onClick={onRunAll}
          className="inline-flex shrink-0 items-center gap-2 whitespace-nowrap rounded-md bg-slate-900 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-slate-800 disabled:opacity-50"
        >
          {runningAll ? (
            <Loader2 className="h-4 w-4 animate-spin" />
          ) : (
            <Play className="h-4 w-4" />
          )}
          {runningAll ? 'Running All 5 Tests...' : 'Run All 5 Tests'}
        </button>
      </div>

      <div className="divide-y divide-slate-200 rounded-lg border border-slate-200 bg-white">
        {definitions.map((def) => {
          const result = results[def.id];
          const isRunning = runningTestId === def.id || (runningAll && !result);
          const isOpen = openTraceId === def.id;

          return (
            <div key={def.id} className="p-5">
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div className="min-w-0 flex-1 space-y-1">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <h3 className="text-sm font-semibold text-slate-900">{def.name}</h3>
                    {result && (
                      <span
                        className={`inline-flex items-center gap-1 text-xs font-semibold ${
                          result.status === 'PASS' ? 'text-emerald-700' : 'text-red-700'
                        }`}
                      >
                        {result.status === 'PASS' ? (
                          <CheckCircle2 className="h-3.5 w-3.5" />
                        ) : (
                          <AlertOctagon className="h-3.5 w-3.5" />
                        )}
                        {result.status}
                      </span>
                    )}
                  </div>
                  <p className="text-xs text-slate-600">{def.description}</p>
                  <p className="text-xs text-slate-500">
                    Expected: {def.expected}
                  </p>
                </div>

                <button
                  type="button"
                  disabled={runningAll || Boolean(runningTestId)}
                  onClick={() => onRunSingle(def.id)}
                  className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-800 transition-colors hover:bg-slate-50 disabled:opacity-50"
                >
                  {isRunning ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Play className="h-3.5 w-3.5" />
                  )}
                  Run Test
                </button>
              </div>

              {result && (
                <div className="mt-4 space-y-3 rounded-md border border-slate-200 bg-slate-50 p-4 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-medium text-slate-800">{result.reason}</span>
                    <span className="font-mono text-slate-500 tabular-nums">
                      {result.stepsUsed}/{result.maxSteps} steps · {result.traces.length} tool call(s)
                    </span>
                  </div>

                  {result.finalResponse && (
                    <div className="whitespace-pre-wrap rounded border border-slate-200 bg-white p-3 text-slate-700">
                      {result.finalResponse}
                    </div>
                  )}

                  {result.traces.length > 0 && (
                    <div>
                      <button
                        type="button"
                        onClick={() => setOpenTraceId(isOpen ? null : def.id)}
                        className="inline-flex items-center gap-1 font-medium text-slate-700 hover:text-slate-900"
                      >
                        {isOpen ? (
                          <ChevronDown className="h-3.5 w-3.5" />
                        ) : (
                          <ChevronRight className="h-3.5 w-3.5" />
                        )}
                        {isOpen ? 'Hide tool trace' : 'Show tool trace'}
                      </button>
                      {isOpen && (
                        <div className="mt-2">
                          <TraceList traces={result.traces} compact />
                        </div>
                      )}
                    </div>
                  )}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
