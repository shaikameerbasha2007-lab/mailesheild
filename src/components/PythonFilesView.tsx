import { useEffect, useState } from 'react';
import { Check, Copy, Download, FileCode2, Loader2 } from 'lucide-react';
import type { PythonProjectFile } from '../types';

export function PythonFilesView() {
  const [files, setFiles] = useState<PythonProjectFile[]>([]);
  const [selectedPath, setSelectedPath] = useState<string>('');
  const [content, setContent] = useState<string>('');
  const [loadingList, setLoadingList] = useState(true);
  const [loadingFile, setLoadingFile] = useState(false);
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState<string>('');

  useEffect(() => {
    let active = true;
    fetch('/api/python-project')
      .then((res) => res.json())
      .then((data) => {
        if (!active) return;
        const list: PythonProjectFile[] = data.files ?? [];
        setFiles(list);
        if (list.length > 0) {
          const defaultFile = list.find((f) => f.path === 'agent.py') ?? list[0];
          setSelectedPath(defaultFile.path);
        }
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : 'Failed to load files.');
      })
      .finally(() => {
        if (active) setLoadingList(false);
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (!selectedPath) return;
    let active = true;
    setLoadingFile(true);
    setError('');
    fetch(`/api/python-project/file?path=${encodeURIComponent(selectedPath)}`)
      .then((res) => res.json())
      .then((data) => {
        if (!active) return;
        if (data.error) setError(data.error);
        else setContent(data.content ?? '');
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : 'Failed to load file.');
      })
      .finally(() => {
        if (active) setLoadingFile(false);
      });
    return () => {
      active = false;
    };
  }, [selectedPath]);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(content);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setError('Clipboard copy was blocked by the browser.');
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-lg border border-slate-200 bg-white p-6">
        <div>
          <h2 className="text-lg font-semibold text-slate-900">
            MailShield-AI Python &amp; Flask Project
          </h2>
          <p className="mt-1 text-sm text-slate-600">
            Complete local Python package matching your lab folder structure (<span className="font-mono text-xs">app.py</span>, <span className="font-mono text-xs">agent.py</span>, <span className="font-mono text-xs">tools.py</span>, <span className="font-mono text-xs">security.py</span>, <span className="font-mono text-xs">tests/</span>, <span className="font-mono text-xs">templates/</span>, <span className="font-mono text-xs">static/</span>).
          </p>
        </div>
        <a
          href="/api/python-project/download"
          download="MailShield-AI.zip"
          className="inline-flex shrink-0 items-center gap-2 whitespace-nowrap rounded-md bg-slate-900 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-slate-800"
        >
          <Download className="h-4 w-4" />
          Download MailShield-AI.zip
        </a>
      </div>

      {error && (
        <div className="rounded-md border border-red-200 bg-red-50 px-4 py-3 text-xs text-red-800">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-[290px_1fr]">
        <aside className="rounded-lg border border-slate-200 bg-white">
          <div className="border-b border-slate-200 px-4 py-3 text-xs font-semibold text-slate-700">
            MailShield-AI/
          </div>
          {loadingList ? (
            <div className="flex items-center gap-2 p-4 text-xs text-slate-500">
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
              Loading file tree...
            </div>
          ) : (
            <div className="max-h-[560px] divide-y divide-slate-100 overflow-y-auto">
              {files.map((file) => {
                const active = file.path === selectedPath;
                return (
                  <button
                    key={file.path}
                    type="button"
                    onClick={() => setSelectedPath(file.path)}
                    className={`flex w-full items-center justify-between gap-2 px-4 py-2.5 text-left text-xs transition-colors ${
                      active
                        ? 'bg-slate-100 font-semibold text-slate-900'
                        : 'text-slate-600 hover:bg-slate-50 hover:text-slate-900'
                    }`}
                  >
                    <span className="flex min-w-0 items-center gap-2">
                      <FileCode2 className="h-3.5 w-3.5 shrink-0 text-slate-400" />
                      <span className="truncate font-mono">{file.path}</span>
                    </span>
                    <span className="shrink-0 font-mono text-[10px] text-slate-400 tabular-nums">
                      {file.sizeBytes}B
                    </span>
                  </button>
                );
              })}
            </div>
          )}
        </aside>

        <section className="overflow-hidden rounded-lg border border-slate-200 bg-white">
          <div className="flex items-center justify-between gap-3 border-b border-slate-200 bg-slate-50 px-4 py-3">
            <span className="truncate font-mono text-xs font-medium text-slate-800">
              MailShield-AI/{selectedPath}
            </span>
            <button
              type="button"
              onClick={handleCopy}
              disabled={!content || loadingFile}
              className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-100 disabled:opacity-50"
            >
              {copied ? (
                <>
                  <Check className="h-3.5 w-3.5 text-emerald-700" />
                  Copied
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5" />
                  Copy File
                </>
              )}
            </button>
          </div>
          {loadingFile ? (
            <div className="flex items-center gap-2 p-6 text-xs text-slate-500">
              <Loader2 className="h-4 w-4 animate-spin" />
              Loading file content...
            </div>
          ) : (
            <pre className="max-h-[560px] overflow-auto bg-slate-950 p-5 font-mono text-xs leading-relaxed text-slate-100">
              <code>{content}</code>
            </pre>
          )}
        </section>
      </div>
    </div>
  );
}
