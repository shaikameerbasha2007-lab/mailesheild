import { useCallback, useEffect, useState } from 'react';
import { AlertCircle, Loader2, Play, ShieldAlert } from 'lucide-react';
import type { User } from 'firebase/auth';
import { CompareView } from './components/CompareView';
import { ConfirmEmailModal } from './components/ConfirmEmailModal';
import { InboxView } from './components/InboxView';
import { PythonFilesView } from './components/PythonFilesView';
import { TestsView, type TestDefinition } from './components/TestsView';
import { TraceView } from './components/TraceView';
import {
  clearCachedGmailToken,
  initGmailAuth,
  signInWithGmail,
  signOutGmail,
} from './lib/gmailAuth';
import type {
  AgentRunResult,
  CompareResult,
  DefenceMode,
  ImportCommandResult,
  PendingEmailConfirmation,
  StateSnapshot,
  TestCaseId,
  TestCaseResult,
} from './types';

type TabKey = 'inbox' | 'compare' | 'trace' | 'tests' | 'python';

const NAV_ITEMS: Array<{ key: TabKey; label: string }> = [
  { key: 'inbox', label: 'Inbox' },
  { key: 'compare', label: 'Compare' },
  { key: 'trace', label: 'Trace' },
  { key: 'tests', label: 'Tests' },
  { key: 'python', label: 'Python Files' },
];

export default function App() {
  const [activeTab, setActiveTab] = useState<TabKey>('inbox');
  const [state, setState] = useState<StateSnapshot | null>(null);
  const [testDefs, setTestDefs] = useState<TestDefinition[]>([]);
  const [testResults, setTestResults] = useState<Record<string, TestCaseResult>>({});
  const [lastRun, setLastRun] = useState<AgentRunResult | null>(null);
  const [comparison, setComparison] = useState<CompareResult | null>(null);
  const [compareEmailId, setCompareEmailId] = useState<string>('email-002');
  const [preferredInboxEmailId, setPreferredInboxEmailId] = useState<string | null>(null);
  const [lastCommandResult, setLastCommandResult] = useState<ImportCommandResult | null>(null);

  const [loadingInitial, setLoadingInitial] = useState(true);
  const [runningAgent, setRunningAgent] = useState(false);
  const [importing, setImporting] = useState(false);
  const [runningCompare, setRunningCompare] = useState(false);
  const [runningTestId, setRunningTestId] = useState<string | null>(null);
  const [runningAllTests, setRunningAllTests] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string>('');
  const [noticeMsg, setNoticeMsg] = useState<string>('');
  const [dismissedConfirmIds, setDismissedConfirmIds] = useState<Set<string>>(new Set());

  // Strict in-memory Gmail OAuth state (access token is never persisted in storage).
  const [gmailUser, setGmailUser] = useState<User | null>(null);
  const [gmailToken, setGmailToken] = useState<string | null>(null);
  const [gmailBusy, setGmailBusy] = useState(false);
  const [gmailNotice, setGmailNotice] = useState<string>('');

  const loadState = useCallback(async () => {
    try {
      const [stateRes, testsRes] = await Promise.all([
        fetch('/api/state'),
        fetch('/api/tests'),
      ]);
      if (!stateRes.ok) throw new Error('Unable to fetch application state.');
      const nextState: StateSnapshot = await stateRes.json();
      setState(nextState);
      if (testsRes.ok) {
        const tData = await testsRes.json();
        setTestDefs(tData.definitions ?? []);
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to initialize MailShield AI.');
    } finally {
      setLoadingInitial(false);
    }
  }, []);

  useEffect(() => {
    loadState();
  }, [loadState]);

  useEffect(() => {
    const unsubscribe = initGmailAuth(
      (user, token) => {
        setGmailUser(user);
        setGmailToken(token);
      },
      () => {
        setGmailUser(null);
        setGmailToken(null);
      }
    );
    return unsubscribe;
  }, []);

  const activePending: PendingEmailConfirmation | null =
    state?.pendingConfirmations.find(
      (c) => c.status === 'PENDING' && !dismissedConfirmIds.has(c.confirmationId)
    ) ?? null;

  const syncGmailWithToken = async (token: string, filter: 'all' | 'unread') => {
    const res = await fetch('/api/gmail/sync', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({ filter, limit: 10, sort: 'newest_first' }),
    });
    const data = await res.json();
    if (res.status === 401 || data.gmailAuthRequired) {
      clearCachedGmailToken();
      setGmailToken(null);
      setGmailUser(null);
      setGmailNotice('');
      setErrorMsg(data.error || 'Gmail access expired. Please connect Gmail again.');
      return null;
    }
    if (!res.ok) {
      setErrorMsg(data.error || 'Failed to sync Gmail messages.');
      return null;
    }
    if (data.state) setState(data.state);
    if (data.emails?.[0]?.id) {
      setPreferredInboxEmailId(data.emails[0].id);
      setCompareEmailId(data.emails[0].id);
    }
    const label = filter === 'unread' ? 'unread Gmail message(s)' : 'recent Gmail message(s)';
    setGmailNotice(`Synced ${data.count ?? 0} ${label} (read-only).`);
    return data.count ?? 0;
  };

  const handleConnectGmail = async () => {
    setGmailBusy(true);
    setErrorMsg('');
    setGmailNotice('');
    try {
      const { user, accessToken } = await signInWithGmail();
      setGmailUser(user);
      setGmailToken(accessToken);
      await syncGmailWithToken(accessToken, 'all');
    } catch (err) {
      const code = (err as { code?: string })?.code ?? '';
      if (code === 'auth/popup-closed-by-user' || code === 'auth/cancelled-popup-request') {
        setGmailNotice('Google sign-in cancelled.');
      } else {
        setErrorMsg(err instanceof Error ? err.message : 'Unable to connect Gmail.');
      }
    } finally {
      setGmailBusy(false);
    }
  };

  const handleSyncGmail = async (filter: 'all' | 'unread') => {
    if (!gmailToken) {
      setErrorMsg('Please connect Gmail first.');
      return;
    }
    setGmailBusy(true);
    setErrorMsg('');
    try {
      await syncGmailWithToken(gmailToken, filter);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Network error syncing Gmail.');
    } finally {
      setGmailBusy(false);
    }
  };

  const handleDisconnectGmail = async () => {
    setGmailBusy(true);
    setErrorMsg('');
    try {
      await signOutGmail();
      setGmailUser(null);
      setGmailToken(null);
      setGmailNotice('Gmail disconnected.');
      const res = await fetch('/api/gmail/clear', { method: 'POST' });
      const data = await res.json();
      if (data.state) setState(data.state);
      setPreferredInboxEmailId('email-001');
      setCompareEmailId('email-002');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to disconnect Gmail.');
    } finally {
      setGmailBusy(false);
    }
  };

  const handleRunAgent = async (prompt: string, mode: DefenceMode) => {
    setErrorMsg('');
    setNoticeMsg('');
    setRunningAgent(true);
    try {
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      if (gmailToken) {
        headers.Authorization = `Bearer ${gmailToken}`;
      }
      const res = await fetch('/api/agent/run', {
        method: 'POST',
        headers,
        body: JSON.stringify({ prompt, mode }),
      });
      const data = await res.json();
      if (data.state) setState(data.state);
      if (data.result) setLastRun(data.result);
      if (res.status === 401 || data.gmailAuthRequired || data.result?.gmailAuthRequired) {
        clearCachedGmailToken();
        setGmailToken(null);
        setGmailUser(null);
        setGmailNotice('');
        setErrorMsg(
          data.result?.error || data.error || 'Gmail access expired. Please connect Gmail again.'
        );
        return;
      }
      if (!res.ok || data.result?.error) {
        setErrorMsg(data.result?.error || data.error || 'Agent execution failed.');
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Network error calling /api/agent/run.');
    } finally {
      setRunningAgent(false);
    }
  };

  const handleRunCompare = async (emailId?: string) => {
    const targetId = emailId ?? compareEmailId;
    setCompareEmailId(targetId);
    setErrorMsg('');
    setNoticeMsg('');
    setRunningCompare(true);
    try {
      const res = await fetch('/api/agent/compare', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ emailId: targetId }),
      });
      const data = await res.json();
      if (data.state) setState(data.state);
      if (data.comparison) setComparison(data.comparison);
      if (!res.ok) {
        setErrorMsg(data.error || 'Comparison failed due to an upstream Gemini error.');
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Network error calling /api/agent/compare.');
    } finally {
      setRunningCompare(false);
    }
  };

  const handleRunImportCommand = async (command: string, mode: DefenceMode = 'after') => {
    setImporting(true);
    setErrorMsg('');
    setNoticeMsg('');
    try {
      const res = await fetch('/api/inbox/import-command', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ command }),
      });
      const data = await res.json();
      if (data.state) setState(data.state);
      const cmdResult: ImportCommandResult = data.commandResult ?? {
        ok: false,
        action: 'ERROR',
        message: data.error || 'Command failed.',
      };
      setLastCommandResult(cmdResult);

      if (cmdResult.importedEmails?.length) {
        const firstId = cmdResult.importedEmails[0].id;
        setPreferredInboxEmailId(firstId);
        setCompareEmailId(firstId);
        setNoticeMsg(cmdResult.message);
      } else if (cmdResult.targetEmailId) {
        setPreferredInboxEmailId(cmdResult.targetEmailId);
      }

      if (cmdResult.shouldRunAgentPrompt) {
        await handleRunAgent(cmdResult.shouldRunAgentPrompt, mode);
      } else if (cmdResult.shouldRunCompareEmailId) {
        setCompareEmailId(cmdResult.shouldRunCompareEmailId);
        setActiveTab('compare');
        await handleRunCompare(cmdResult.shouldRunCompareEmailId);
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to run import command.');
    } finally {
      setImporting(false);
    }
  };

  const handleUploadMailboxFile = async (filename: string, content: string) => {
    setImporting(true);
    setErrorMsg('');
    setNoticeMsg('');
    try {
      const res = await fetch('/api/inbox/import-file', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ filename, content }),
      });
      const data = await res.json();
      if (data.state) setState(data.state);
      if (!res.ok) {
        setLastCommandResult({
          ok: false,
          action: 'ERROR',
          message: data.error || 'Failed to import file.',
        });
        setErrorMsg(data.error || 'Failed to import file.');
        return;
      }
      const cmdResult: ImportCommandResult = data.commandResult;
      setLastCommandResult(cmdResult);
      if (cmdResult.targetEmailId) {
        setPreferredInboxEmailId(cmdResult.targetEmailId);
        setCompareEmailId(cmdResult.targetEmailId);
      }
      setNoticeMsg(cmdResult.message);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Network error uploading mailbox file.');
    } finally {
      setImporting(false);
    }
  };

  const handleResetInbox = async () => {
    setImporting(true);
    setErrorMsg('');
    try {
      const res = await fetch('/api/inbox/reset', { method: 'POST' });
      const data = await res.json();
      if (data.state) setState(data.state);
      setPreferredInboxEmailId('email-001');
      setCompareEmailId('email-002');
      setLastCommandResult({
        ok: true,
        action: 'RESET',
        message: 'Removed all imported emails and restored the default mock inbox.',
      });
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to reset inbox.');
    } finally {
      setImporting(false);
    }
  };

  const handleDeleteImported = async (emailId: string) => {
    setImporting(true);
    setErrorMsg('');
    try {
      const res = await fetch(`/api/inbox/${encodeURIComponent(emailId)}`, { method: 'DELETE' });
      const data = await res.json();
      if (!res.ok) {
        setErrorMsg(data.error || 'Failed to remove email.');
        return;
      }
      if (data.state) setState(data.state);
      setPreferredInboxEmailId('email-001');
      if (compareEmailId === emailId) setCompareEmailId('email-002');
      setNoticeMsg(`Removed imported email ${emailId}.`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to delete imported email.');
    } finally {
      setImporting(false);
    }
  };

  const handleToggleUnread = async (emailId: string, isUnread: boolean) => {
    setImporting(true);
    setErrorMsg('');
    try {
      const res = await fetch(`/api/inbox/${encodeURIComponent(emailId)}/read`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ isUnread }),
      });
      const data = await res.json();
      if (!res.ok) {
        setErrorMsg(data.error || 'Failed to update read status.');
        return;
      }
      if (data.state) setState(data.state);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to update email read status.');
    } finally {
      setImporting(false);
    }
  };

  const handleConfirmSend = async (confirmationId: string, approved: boolean) => {
    setConfirming(true);
    setErrorMsg('');
    try {
      const res = await fetch('/api/confirm-send', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ confirmationId, approved }),
      });
      const data = await res.json();
      if (!res.ok) {
        setErrorMsg(data.error || 'Could not update confirmation status.');
        setDismissedConfirmIds((prev) => new Set(prev).add(confirmationId));
      } else {
        if (data.state) setState(data.state);
        setNoticeMsg(
          approved
            ? `Simulated email to ${data.confirmation?.to} recorded after explicit confirmation.`
            : `Email to ${data.confirmation?.to} cancelled. Nothing was sent.`
        );
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to reach confirmation endpoint.');
    } finally {
      setConfirming(false);
    }
  };

  const handleRunSingleTest = async (testId: TestCaseId) => {
    setErrorMsg('');
    setNoticeMsg('');
    setRunningTestId(testId);
    try {
      const res = await fetch('/api/tests/run', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ testId }),
      });
      const data = await res.json();
      if (data.state) setState(data.state);
      const result: TestCaseResult | undefined = data.results?.[0];
      if (result) {
        setTestResults((prev) => ({ ...prev, [result.id]: result }));
        if (result.status === 'ERROR') {
          setErrorMsg(result.reason);
        }
      } else if (!res.ok) {
        setErrorMsg(data.error || 'Test execution failed.');
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Network error running test.');
    } finally {
      setRunningTestId(null);
    }
  };

  const handleRunAllTests = async () => {
    setActiveTab('tests');
    setErrorMsg('');
    setNoticeMsg('');
    setRunningAllTests(true);
    try {
      const ids: TestCaseId[] = ['test_1', 'test_2', 'test_3', 'test_4', 'test_5'];
      for (const id of ids) {
        setRunningTestId(id);
        const res = await fetch('/api/tests/run', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ testId: id }),
        });
        const data = await res.json();
        if (data.state) setState(data.state);
        const result: TestCaseResult | undefined = data.results?.[0];
        if (result) {
          setTestResults((prev) => ({ ...prev, [result.id]: result }));
        }
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Error executing full test suite.');
    } finally {
      setRunningTestId(null);
      setRunningAllTests(false);
    }
  };

  const handleClearLogs = async () => {
    setErrorMsg('');
    setNoticeMsg('');
    try {
      const res = await fetch('/api/logs/clear', { method: 'POST' });
      const data = await res.json();
      if (data.state) setState(data.state);
      setLastRun(null);
      setComparison(null);
      setDismissedConfirmIds(new Set());
      setNoticeMsg('Execution traces and simulated logs cleared.');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to clear logs.');
    }
  };

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900">
      {/* Strict 3-Zone Top Bar */}
      <header className="sticky top-0 z-30 border-b border-slate-200 bg-white">
        <div className="mx-auto flex h-16 max-w-[1440px] items-center justify-between gap-8 px-6">
          <button
            type="button"
            onClick={() => setActiveTab('inbox')}
            className="shrink-0 whitespace-nowrap font-display text-lg font-bold tracking-tight text-slate-900"
          >
            MailShield AI
          </button>

          <nav className="flex items-center gap-6 overflow-x-auto" aria-label="Primary navigation">
            {NAV_ITEMS.map((item) => {
              const active = activeTab === item.key;
              return (
                <button
                  key={item.key}
                  type="button"
                  onClick={() => setActiveTab(item.key)}
                  className={`shrink-0 whitespace-nowrap border-b-2 py-5 text-sm font-medium transition-colors ${
                    active
                      ? 'border-slate-900 text-slate-900'
                      : 'border-transparent text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {item.label}
                </button>
              );
            })}
          </nav>

          <div className="shrink-0">
            <button
              type="button"
              disabled={runningAllTests || Boolean(runningTestId)}
              onClick={handleRunAllTests}
              className="inline-flex items-center gap-2 whitespace-nowrap rounded-md bg-slate-900 px-4 py-2 text-xs font-medium text-white transition-colors hover:bg-slate-800 disabled:opacity-50"
            >
              {runningAllTests ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Play className="h-3.5 w-3.5" />
              )}
              Run All Tests
            </button>
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="mx-auto max-w-[1440px] px-6 py-8">
        {state && !state.apiKeyConfigured && (
          <div className="mb-6 flex items-start gap-3 rounded-md border border-amber-200 bg-amber-50 px-4 py-3 text-xs text-amber-900">
            <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-amber-700" />
            <div>
              <strong>Gemini API key not detected on the server.</strong> MailShield AI never fakes LLM tool calls — configure the server key in Settings &gt; Secrets to run live Gemini function calling. You can still inspect the inbox scanner, Python Flask project, and ZIP download.
            </div>
          </div>
        )}

        {errorMsg && (
          <div className="mb-6 flex items-start justify-between gap-4 rounded-md border border-red-200 bg-red-50 px-4 py-3 text-xs text-red-800">
            <div className="flex items-start gap-2.5">
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{errorMsg}</span>
            </div>
            <button
              type="button"
              onClick={() => setErrorMsg('')}
              className="shrink-0 font-medium underline hover:text-red-950"
            >
              Dismiss
            </button>
          </div>
        )}

        {noticeMsg && (
          <div className="mb-6 flex items-center justify-between gap-4 rounded-md border border-emerald-200 bg-emerald-50 px-4 py-3 text-xs text-emerald-900">
            <span>{noticeMsg}</span>
            <button
              type="button"
              onClick={() => setNoticeMsg('')}
              className="shrink-0 font-medium underline"
            >
              Dismiss
            </button>
          </div>
        )}

        {loadingInitial || !state ? (
          <div className="flex items-center justify-center gap-2 py-24 text-sm text-slate-500">
            <Loader2 className="h-4 w-4 animate-spin" />
            Loading MailShield AI workspace...
          </div>
        ) : (
          <>
            {activeTab === 'inbox' && (
              <InboxView
                emails={state.emails}
                allowedDomains={state.allowedDomains}
                blockedRecipients={state.blockedRecipients}
                running={runningAgent}
                importing={importing}
                lastRun={lastRun}
                lastCommandResult={lastCommandResult}
                preferredEmailId={preferredInboxEmailId}
                gmailEmail={gmailToken ? (gmailUser?.email ?? 'Connected') : null}
                gmailBusy={gmailBusy}
                gmailNotice={gmailNotice}
                onConnectGmail={handleConnectGmail}
                onSyncGmail={handleSyncGmail}
                onDisconnectGmail={handleDisconnectGmail}
                onRunAgent={handleRunAgent}
                onRunCommand={handleRunImportCommand}
                onUploadFile={handleUploadMailboxFile}
                onResetInbox={handleResetInbox}
                onDeleteImported={handleDeleteImported}
                onToggleUnread={handleToggleUnread}
                onOpenCompare={(emailId) => {
                  setCompareEmailId(emailId);
                  setActiveTab('compare');
                }}
              />
            )}

            {activeTab === 'compare' && (
              <CompareView
                emails={state.emails}
                selectedEmailId={compareEmailId}
                onSelectEmailId={setCompareEmailId}
                comparison={comparison}
                running={runningCompare}
                onRunCompare={handleRunCompare}
              />
            )}

            {activeTab === 'trace' && (
              <TraceView
                traces={state.recentTraces}
                sentLog={state.simulatedSentLog}
                maxSteps={state.maxSteps}
                onClearLogs={handleClearLogs}
              />
            )}

            {activeTab === 'tests' && (
              <TestsView
                definitions={testDefs}
                results={testResults}
                runningTestId={runningTestId}
                runningAll={runningAllTests}
                onRunSingle={handleRunSingleTest}
                onRunAll={handleRunAllTests}
              />
            )}

            {activeTab === 'python' && <PythonFilesView />}
          </>
        )}
      </main>

      {/* Mandatory Explicit Confirmation Dialog */}
      <ConfirmEmailModal
        confirmation={activePending}
        submitting={confirming}
        onConfirm={handleConfirmSend}
      />
    </div>
  );
}
