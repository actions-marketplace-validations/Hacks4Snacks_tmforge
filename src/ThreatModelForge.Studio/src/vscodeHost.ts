import type { TmForgeModel } from './dfd/types';
import type { PreflightResult } from './dfd/engineClient';
import type { AskCopilot } from './dfd/editorContext';

export function listenForHostMessages(receive: (message: Record<string, unknown>) => void): () => void {
  const trustedOrigin = window.origin;
  const listener = (event: MessageEvent) => {
    if (!trustedOrigin || trustedOrigin === 'null' || event.origin !== trustedOrigin) return;
    if (event.data && typeof event.data === 'object' && !Array.isArray(event.data)) receive(event.data);
  };
  window.addEventListener('message', listener);
  return () => window.removeEventListener('message', listener);
}

export interface StudioDocument {
  version: number;
  copilotEnabled?: boolean;
  dirty: boolean;
  fileName: string;
  theme: 'light' | 'dark';
  format?: 'tm7' | 'tmforge-json';
  warnings?: string[];
  model?: TmForgeModel;
  error?: string;
  preflight?: PreflightResult;
}

export class StudioBridge {
  onDocument: (document: StudioDocument) => void = () => {};
  onStatus: (status: Omit<StudioDocument, 'model'>) => void = () => {};
  onError: (error: string) => void = () => {};
  private version = 0;
  private generation = 0;
  private sequence = 0;
  private edits: Promise<void> = Promise.resolve();
  private readonly pending = new Map<number, { resolve(value: unknown): void; reject(error: Error): void; timer?: ReturnType<typeof setTimeout>; onText?: (text: string) => void }>();

  constructor(private readonly post: (message: unknown) => void) {}

  receive(message: Record<string, unknown>): void {
    if (message.type === 'copilotText' && typeof message.text === 'string') {
      this.pending.get(message.id as number)?.onText?.(message.text);
    } else if (message.type === 'response') {
      const pending = this.pending.get(message.id as number);
      if (!pending) return;
      this.pending.delete(message.id as number);
      clearTimeout(pending.timer);
      if (typeof message.error === 'string') pending.reject(new Error(message.error));
      else pending.resolve(message.result);
    } else if (message.type === 'document' && typeof message.version === 'number' && message.version >= this.version) {
      this.version = message.version;
      this.generation++;
      this.onDocument(message as unknown as StudioDocument);
    } else if (message.type === 'status' && typeof message.version === 'number' && message.version >= this.version) {
      this.onStatus(message as unknown as StudioDocument);
    }
  }

  readonly askCopilot: AskCopilot = async (prompt, onText, signal) => {
    await this.edits;
    signal.throwIfAborted();
    return this.request<void>('copilot', { prompt, version: this.version }, { onText, signal });
  };

  request<Result>(method: string, params: Record<string, unknown> = {}, stream?: { onText: (text: string) => void; signal: AbortSignal }): Promise<Result> {
    const id = ++this.sequence;
    const cancel = () => {
      if (!this.pending.has(id)) return;
      this.pending.get(id)?.reject(new DOMException('Stopped', 'AbortError'));
      this.pending.delete(id);
      this.post({ type: 'cancelCopilot', id });
    };
    return new Promise<Result>((resolve, reject) => {
      const timer = method === 'engine' || method === 'edit' ? setTimeout(() => {
        this.pending.delete(id);
        reject(new Error('VS Code did not finish the request. Reopen the model to retry.'));
      }, 35000) : undefined;
      this.pending.set(id, { resolve: value => resolve(value as Result), reject, timer, onText: stream?.onText });
      stream?.signal.addEventListener('abort', cancel, { once: true });
      this.post({ type: 'request', id, method, params });
    }).finally(() => stream?.signal.removeEventListener('abort', cancel));
  }

  edit(previous: TmForgeModel, next: TmForgeModel): void {
    const generation = this.generation;
    this.edits = this.edits.then(async () => {
      if (generation !== this.generation) return;
      const status = await this.request<StudioDocument>('edit', { version: this.version, previous, next });
      if (generation !== this.generation) return;
      this.version = status.version;
      this.onStatus(status);
    }).catch(error => {
      this.generation++;
      this.onError(error instanceof Error ? error.message : String(error));
      this.post({ type: 'ready' });
    });
  }

  async afterEdits<Result>(method: string): Promise<Result> {
    await this.edits;
    return this.request<Result>(method);
  }

  async command(method: string): Promise<void> {
    await this.afterEdits(method);
  }

  dispose(): void {
    this.generation++;
    for (const pending of this.pending.values()) {
      clearTimeout(pending.timer);
      pending.reject(new Error('Studio was closed.'));
    }
    this.pending.clear();
  }
}
