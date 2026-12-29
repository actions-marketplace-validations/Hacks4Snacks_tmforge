import { CopilotAccessError, copilotAccessStates, type AskCopilot, type CopilotAccess } from './dfd/editorContext';
import { MAX_CHAT_BYTES } from './dfd/assistant';

async function request(action: 'chat' | 'status' | 'login', onData: (value: string) => void, signal: AbortSignal, prompt?: string) {
  const response = await fetch(`/copilot/${action}`, {
    method: 'POST', credentials: 'omit', redirect: 'error', signal,
    headers: { 'Content-Type': 'text/plain;charset=UTF-8', 'X-TMForge-Studio': 'copilot' }, body: prompt,
  });
  if (response.status === 429) throw new Error('Another Copilot request is running. Try again when it finishes.');
  if (!response.ok || !response.body || !response.headers.get('content-type')?.startsWith('application/x-ndjson')) {
    throw new Error('Copilot service unavailable. Check the local Studio launcher.');
  }
  const reader = response.body.pipeThrough(new TextDecoderStream('utf-8', { fatal: true })).getReader();
  let buffer = '';
  let complete = false;
  let access: CopilotAccess | undefined;
  let issued = false;
  let length = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      signal.throwIfAborted();
      if (done) break;
      buffer += value;
      const lines = buffer.split('\n');
      buffer = lines.pop()!;
      if (buffer.length > MAX_CHAT_BYTES * 6) throw new Error('Copilot reply is too large.');
      for (const line of lines) {
        if (!line.trim()) continue;
        if (complete) throw new Error('Unexpected data after Copilot reply.');
        const frame = JSON.parse(line);
        if (typeof frame.error === 'string') throw new Error(frame.error);
        const status = copilotAccessStates.find(state => state === frame.status);
        if (status) {
          const login = typeof frame.login === 'string' && /^[a-z0-9_-]{1,100}$/i.test(frame.login) ? frame.login : undefined;
          access = { status, login };
          complete = true;
        } else if (action === 'login' && !issued && typeof frame.userCode === 'string' && /^[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(frame.userCode)) {
          issued = true;
          onData(frame.userCode);
        } else if (action === 'chat' && frame.done === true) complete = true;
        else if (action === 'chat' && typeof frame.text === 'string') {
          length += frame.text.length;
          if (length > MAX_CHAT_BYTES) throw new Error('Copilot reply is too large.');
          onData(frame.text);
        } else throw new Error('Invalid Copilot stream.');
      }
    }
    if (!complete || buffer.trim()) throw new Error('Copilot reply was interrupted. Nothing was applied.');
    return access;
  } finally {
    await reader.cancel();
  }
}

const chat: AskCopilot = async (prompt, onText, signal) => {
  const access = await request('chat', onText, signal, prompt);
  if (access) throw new CopilotAccessError(access);
};

const access: NonNullable<AskCopilot['access']> = async (action, onCode, signal) => {
  const result = await request(action, onCode, signal);
  if (!result) throw new Error('Missing Copilot status.');
  return result;
};

export const browserCopilot = Object.assign(chat, { access });
