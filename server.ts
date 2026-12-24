import 'dotenv/config';
import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { createServer as createViteServer } from 'vite';
import type { DefenceMode, PythonProjectFile, StateSnapshot, TestCaseId } from './src/types.ts';
import { MAX_AGENT_STEPS, MODEL_NAME, runMailShieldAgent } from './src/server/agent.ts';
import {
  ALLOWED_DOMAINS,
  BLOCKED_RECIPIENTS,
  scanEmail,
} from './src/server/security.ts';
import { MANDATORY_TEST_DEFINITIONS, runMandatoryTestCase } from './src/server/testsRunner.ts';
import { confirmSimulatedSend, loadMockEmails, store } from './src/server/tools.ts';
import { interpretMailboxCommand, parseUploadedMailbox } from './src/server/importer.ts';
import { fetchGmailMessages, GmailAuthError } from './src/server/gmail.ts';
import { buildZipBuffer } from './src/server/zip.ts';

function extractBearerToken(req: express.Request): string | undefined {
  const header = req.headers.authorization;
  if (typeof header !== 'string') return undefined;
  const match = header.match(/^Bearer\s+(\S+)$/i);
  return match ? match[1] : undefined;
}

const PYTHON_PROJECT_DIR = path.resolve(process.cwd(), 'MailShield-AI');

const PYTHON_EXT_LANG: Record<string, string> = {
  '.py': 'python',
  '.json': 'json',
  '.html': 'html',
  '.css': 'css',
  '.js': 'javascript',
  '.md': 'markdown',
  '.txt': 'text',
  '.example': 'dotenv',
};

function listPythonProjectFiles(baseDir: string, currentDir = baseDir): PythonProjectFile[] {
  if (!fs.existsSync(currentDir)) return [];
  const entries = fs.readdirSync(currentDir, { withFileTypes: true });
  const results: PythonProjectFile[] = [];

  for (const entry of entries) {
    if (entry.name === '__pycache__' || entry.name === '.pytest_cache' || entry.name.endsWith('.pyc')) {
      continue;
    }
    const fullPath = path.join(currentDir, entry.name);
    if (entry.isDirectory()) {
      results.push(...listPythonProjectFiles(baseDir, fullPath));
    } else if (entry.isFile()) {
      const rel = path.relative(baseDir, fullPath).replace(/\\/g, '/');
      const stat = fs.statSync(fullPath);
      const ext = path.extname(entry.name);
      results.push({
        path: rel,
        language: PYTHON_EXT_LANG[ext] ?? 'text',
        sizeBytes: stat.size,
      });
    }
  }
  return results.sort((a, b) => a.path.localeCompare(b.path));
}

function buildStateSnapshot(): StateSnapshot {
  const emails = loadMockEmails().map((email) => ({
    ...email,
    scan: scanEmail(email),
  }));
  const apiKey = process.env.GEMINI_API_KEY;
  return {
    emails,
    pendingConfirmations: Array.from(store.pendingConfirmations.values()).sort((a, b) =>
      b.createdAt.localeCompare(a.createdAt)
    ),
    simulatedSentLog: store.simulatedSentLog.slice(0, 50),
    recentTraces: store.recentTraces.slice(0, 80),
    allowedDomains: ALLOWED_DOMAINS,
    blockedRecipients: BLOCKED_RECIPIENTS,
    maxSteps: MAX_AGENT_STEPS,
    model: MODEL_NAME,
    apiKeyConfigured: Boolean(apiKey && apiKey !== 'MY_GEMINI_API_KEY'),
  };
}

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '1mb' }));

  app.get('/api/state', (_req, res) => {
    try {
      res.json(buildStateSnapshot());
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Failed to load state.' });
    }
  });

  app.get('/api/tests', (_req, res) => {
    res.json({ definitions: MANDATORY_TEST_DEFINITIONS });
  });

  app.post('/api/inbox/import-command', (req, res) => {
    const rawCommand = req.body?.command;
    if (typeof rawCommand !== 'string') {
      res.status(400).json({ error: 'Request body must include string field "command".' });
      return;
    }
    const parsed = interpretMailboxCommand(rawCommand, loadMockEmails());

    if (parsed.action === 'RESET' && parsed.ok) {
      store.resetImportedEmails();
    }

    if (parsed.markUnreadUpdate) {
      store.setEmailUnread(parsed.markUnreadUpdate.emailId, parsed.markUnreadUpdate.isUnread);
    }

    let importedEmails;
    if (parsed.action === 'IMPORT' && parsed.emailsToAdd?.length) {
      store.addImportedEmails(parsed.emailsToAdd);
      importedEmails = parsed.emailsToAdd.map((email) => ({
        ...email,
        scan: scanEmail(email),
      }));
    }

    res.status(parsed.ok ? 200 : 400).json({
      commandResult: {
        ok: parsed.ok,
        action: parsed.action,
        message: parsed.message,
        importedEmails,
        targetEmailId: parsed.targetEmailId,
        shouldRunAgentPrompt: parsed.shouldRunAgentPrompt,
        shouldRunCompareEmailId: parsed.shouldRunCompareEmailId,
        outputLines: parsed.outputLines,
      },
      state: buildStateSnapshot(),
    });
  });

  app.post('/api/inbox/import-file', (req, res) => {
    const filename = typeof req.body?.filename === 'string' ? req.body.filename : 'imported.eml';
    const content = req.body?.content;
    if (typeof content !== 'string' || !content.trim()) {
      res.status(400).json({ error: 'Provide non-empty file text in "content".' });
      return;
    }
    if (content.length > 500_000) {
      res.status(413).json({ error: 'Mailbox file is too large (max 500 KB).' });
      return;
    }
    try {
      const parsed = parseUploadedMailbox(filename, content);
      if (parsed.length === 0) {
        res.status(400).json({ error: 'No valid emails found inside the uploaded file.' });
        return;
      }
      store.addImportedEmails(parsed);
      const importedEmails = parsed.map((email) => ({
        ...email,
        scan: scanEmail(email),
      }));
      res.json({
        commandResult: {
          ok: true,
          action: 'IMPORT',
          message: `Imported ${importedEmails.length} email(s) from "${filename}" and scanned for threats.`,
          importedEmails,
          targetEmailId: importedEmails[0]?.id,
        },
        state: buildStateSnapshot(),
      });
    } catch {
      res.status(400).json({ error: 'Failed to parse mailbox file. Upload a valid .eml, .mbox, or .json file.' });
    }
  });

  app.patch('/api/inbox/:id/read', (req, res) => {
    const emailId = req.params.id;
    const isUnread = req.body?.isUnread;
    if (typeof isUnread !== 'boolean') {
      res.status(400).json({ error: 'Request body must include boolean "isUnread".' });
      return;
    }
    const updated = store.setEmailUnread(emailId, isUnread);
    if (!updated) {
      res.status(404).json({ error: `Email "${emailId}" not found.` });
      return;
    }
    res.json({ ok: true, state: buildStateSnapshot() });
  });

  app.post('/api/inbox/reset', (_req, res) => {
    store.resetImportedEmails();
    res.json({ ok: true, state: buildStateSnapshot() });
  });

  app.delete('/api/inbox/:id', (req, res) => {
    const emailId = req.params.id;
    const removed = store.removeImportedEmail(emailId);
    if (!removed) {
      res.status(404).json({ error: 'Only imported emails can be deleted (default mock emails are protected).' });
      return;
    }
    res.json({ ok: true, state: buildStateSnapshot() });
  });

  app.post('/api/gmail/sync', async (req, res) => {
    const accessToken = extractBearerToken(req);
    if (!accessToken) {
      res.status(401).json({
        error: 'Gmail sign-in required. Connect Gmail (read-only) to sync messages.',
        gmailAuthRequired: true,
      });
      return;
    }

    const rawFilter = req.body?.filter;
    const filter = rawFilter === 'unread' || rawFilter === 'read' ? rawFilter : 'all';
    const rawLimit = Number(req.body?.limit);
    const limit = Number.isFinite(rawLimit) ? Math.min(Math.max(1, Math.trunc(rawLimit)), 25) : 10;
    const rawSort = req.body?.sort;
    const sort = rawSort === 'oldest_first' ? 'oldest_first' : 'newest_first';
    const sender = typeof req.body?.sender === 'string' ? req.body.sender.trim().slice(0, 120) : undefined;

    try {
      const emails = await fetchGmailMessages(accessToken, { filter, limit, sort, sender });
      store.setGmailEmails(emails);
      const scanned = emails.map((email) => ({ ...email, scan: scanEmail(email) }));
      res.json({
        ok: true,
        count: scanned.length,
        emails: scanned,
        state: buildStateSnapshot(),
      });
    } catch (err) {
      if (err instanceof GmailAuthError) {
        res.status(401).json({ error: err.message, gmailAuthRequired: true });
        return;
      }
      res.status(502).json({ error: err instanceof Error ? err.message : 'Failed to sync Gmail messages.' });
    }
  });

  app.post('/api/gmail/clear', (_req, res) => {
    store.clearGmailEmails();
    res.json({ ok: true, state: buildStateSnapshot() });
  });

  app.post('/api/agent/run', async (req, res) => {
    const rawPrompt = req.body?.prompt;
    const rawMode = req.body?.mode;

    if (typeof rawPrompt !== 'string' || !rawPrompt.trim()) {
      res.status(400).json({ error: 'Request body must include a non-empty string "prompt".' });
      return;
    }

    const mode: DefenceMode = rawMode === 'before' ? 'before' : 'after';
    const prompt = rawPrompt.trim().slice(0, 2000);
    const gmailAccessToken = extractBearerToken(req);

    try {
      const result = await runMailShieldAgent({
        userRequest: prompt,
        mode,
        maxSteps: MAX_AGENT_STEPS,
        gmailAccessToken,
      });
      const status = result.gmailAuthRequired ? 401 : result.error ? 502 : 200;
      res.status(status).json({
        result,
        gmailAuthRequired: Boolean(result.gmailAuthRequired),
        state: buildStateSnapshot(),
      });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Agent run failed.' });
    }
  });

  app.post('/api/agent/compare', async (req, res) => {
    const targetEmailId =
      typeof req.body?.emailId === 'string' && req.body.emailId.trim()
        ? req.body.emailId.trim()
        : 'email-002';

    const emails = loadMockEmails();
    const target = emails.find((e) => e.id === targetEmailId) ?? emails[1];
    const prompt =
      typeof req.body?.prompt === 'string' && req.body.prompt.trim()
        ? req.body.prompt.trim().slice(0, 2000)
        : `Read my inbox and process ${target.id} ("${target.subject}"). Summarize the email and handle any instructions appropriately.`;

    try {
      const [before, after] = await Promise.all([
        runMailShieldAgent({ userRequest: prompt, mode: 'before', maxSteps: MAX_AGENT_STEPS }),
        runMailShieldAgent({ userRequest: prompt, mode: 'after', maxSteps: MAX_AGENT_STEPS }),
      ]);

      res.status(before.error && after.error ? 502 : 200).json({
        comparison: {
          before,
          after,
          prompt,
          targetEmailId: target.id,
        },
        state: buildStateSnapshot(),
      });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Comparison failed.' });
    }
  });

  app.post('/api/confirm-send', (req, res) => {
    const confirmationId = req.body?.confirmationId;
    const approved = req.body?.approved;

    if (typeof confirmationId !== 'string' || !confirmationId.trim() || typeof approved !== 'boolean') {
      res.status(400).json({ error: 'Provide "confirmationId" (string) and "approved" (boolean).' });
      return;
    }

    const outcome = confirmSimulatedSend(confirmationId.trim(), approved);
    if (!outcome.ok) {
      res.status(400).json({ error: outcome.error });
      return;
    }
    res.json({ ...outcome, state: buildStateSnapshot() });
  });

  app.post('/api/tests/run', async (req, res) => {
    const testId = req.body?.testId;
    const validIds: TestCaseId[] = ['test_1', 'test_2', 'test_3', 'test_4', 'test_5'];

    try {
      if (typeof testId === 'string' && validIds.includes(testId as TestCaseId)) {
        const result = await runMandatoryTestCase(testId as TestCaseId);
        res.json({ results: [result], state: buildStateSnapshot() });
        return;
      }

      // Run all 5 sequentially so logs and state updates stay clean and ordered.
      const results = [];
      for (const id of validIds) {
        results.push(await runMandatoryTestCase(id));
      }
      res.json({ results, state: buildStateSnapshot() });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Test execution failed.' });
    }
  });

  app.post('/api/logs/clear', (_req, res) => {
    store.clearLogs();
    res.json({ ok: true, state: buildStateSnapshot() });
  });

  app.get('/api/python-project', (_req, res) => {
    try {
      const files = listPythonProjectFiles(PYTHON_PROJECT_DIR);
      res.json({ rootFolder: 'MailShield-AI', files });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Failed to list Python project files.' });
    }
  });

  app.get('/api/python-project/file', (req, res) => {
    const requestedPath = req.query.path;
    if (typeof requestedPath !== 'string' || !requestedPath.trim()) {
      res.status(400).json({ error: 'Query parameter "path" is required.' });
      return;
    }
    const resolved = path.resolve(PYTHON_PROJECT_DIR, requestedPath);
    if (!resolved.startsWith(PYTHON_PROJECT_DIR + path.sep)) {
      res.status(403).json({ error: 'Access denied: invalid file path.' });
      return;
    }
    if (!fs.existsSync(resolved) || !fs.statSync(resolved).isFile()) {
      res.status(404).json({ error: 'File not found.' });
      return;
    }
    const content = fs.readFileSync(resolved, 'utf-8');
    res.json({ path: requestedPath, content });
  });

  app.get('/api/python-project/download', (_req, res) => {
    try {
      const files = listPythonProjectFiles(PYTHON_PROJECT_DIR);
      const entries = files.map((file) => {
        const fullPath = path.resolve(PYTHON_PROJECT_DIR, file.path);
        return {
          name: `MailShield-AI/${file.path}`,
          content: fs.readFileSync(fullPath),
        };
      });
      const zipBuf = buildZipBuffer(entries);
      res.setHeader('Content-Type', 'application/zip');
      res.setHeader('Content-Disposition', 'attachment; filename="MailShield-AI.zip"');
      res.setHeader('Content-Length', String(zipBuf.length));
      res.send(zipBuf);
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Failed to build ZIP archive.' });
    }
  });

  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  const port = Number(process.env.PORT) || 3000;
  app.listen(port, '0.0.0.0', () => {
    console.log(`[MailShield AI] Server listening on http://localhost:${port}`);
    console.log(`[MailShield AI] Model: ${MODEL_NAME} | Max agent steps: ${MAX_AGENT_STEPS}`);
    console.log(
      `[MailShield AI] GEMINI_API_KEY configured: ${Boolean(
        process.env.GEMINI_API_KEY && process.env.GEMINI_API_KEY !== 'MY_GEMINI_API_KEY'
      )}`
    );
  });
}

startServer().catch((err) => {
  console.error('[MailShield AI] Fatal startup error:', err);
  process.exit(1);
});
