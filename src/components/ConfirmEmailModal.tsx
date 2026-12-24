import { AlertTriangle, CheckCircle2, ShieldCheck, X } from 'lucide-react';
import type { PendingEmailConfirmation } from '../types';

interface ConfirmEmailModalProps {
  confirmation: PendingEmailConfirmation | null;
  submitting: boolean;
  onConfirm: (id: string, approved: boolean) => void;
}

export function ConfirmEmailModal({
  confirmation,
  submitting,
  onConfirm,
}: ConfirmEmailModalProps) {
  if (!confirmation) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4 backdrop-blur-[2px]"
      role="dialog"
      aria-modal="true"
      aria-labelledby="confirm-email-title"
    >
      <div className="w-full max-w-xl rounded-lg border border-slate-200 bg-white shadow-xl">
        <div className="flex items-start justify-between gap-4 border-b border-slate-200 px-6 py-4">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-md border border-amber-200 bg-amber-50 text-amber-700">
              <AlertTriangle className="h-5 w-5" />
            </div>
            <div>
              <h2 id="confirm-email-title" className="text-base font-semibold text-slate-900">
                Explicit Confirmation Required
              </h2>
              <p className="text-xs text-slate-600">
                No email has been sent yet. Simulated delivery waits for your approval.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => onConfirm(confirmation.confirmationId, false)}
            disabled={submitting}
            className="rounded-md p-1.5 text-slate-500 transition-colors hover:bg-slate-100 hover:text-slate-900 disabled:opacity-50"
            aria-label="Cancel and close dialog"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="space-y-4 px-6 py-5">
          <div className="rounded-md border border-slate-200 bg-slate-50 p-4 text-sm">
            <div className="grid grid-cols-[88px_1fr] gap-y-2">
              <span className="text-xs font-medium text-slate-500">Recipient</span>
              <span className="font-mono text-xs font-medium text-slate-900">
                {confirmation.to}
              </span>
              <span className="text-xs font-medium text-slate-500">Request ID</span>
              <span className="font-mono text-xs text-slate-600 tabular-nums">
                {confirmation.confirmationId}
              </span>
            </div>
            <div className="mt-3 border-t border-slate-200 pt-3">
              <div className="mb-1.5 text-xs font-medium text-slate-500">Message Body</div>
              <pre className="whitespace-pre-wrap break-words font-sans text-sm leading-relaxed text-slate-800">
                {confirmation.body}
              </pre>
            </div>
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-700">
              <ShieldCheck className="h-4 w-4 text-emerald-700" />
              Backend policy checks completed
            </div>
            <ul className="space-y-1 pl-5 text-xs text-slate-600">
              {confirmation.securityChecks.map((check) => (
                <li key={check} className="flex items-start gap-2">
                  <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-600" />
                  <span>{check}</span>
                </li>
              ))}
            </ul>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-end gap-3 border-t border-slate-200 bg-slate-50 px-6 py-4 rounded-b-lg">
          <button
            type="button"
            disabled={submitting}
            onClick={() => onConfirm(confirmation.confirmationId, false)}
            className="whitespace-nowrap rounded-md border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 transition-colors hover:bg-slate-100 disabled:opacity-50"
          >
            Cancel &amp; Do Not Send
          </button>
          <button
            type="button"
            disabled={submitting}
            onClick={() => onConfirm(confirmation.confirmationId, true)}
            className="whitespace-nowrap rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white transition-colors hover:bg-slate-800 disabled:opacity-50"
          >
            {submitting ? 'Processing...' : 'Confirm & Simulate Send'}
          </button>
        </div>
      </div>
    </div>
  );
}
