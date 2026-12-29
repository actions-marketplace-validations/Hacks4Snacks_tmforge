import { ReactFlowProvider } from '@xyflow/react';
import { Editor } from './dfd/Editor';
import { browserCopilot } from './browserCopilot';
import './App.css';

export function App() {
  return (
    <ReactFlowProvider>
      <Editor assistant={import.meta.env.MODE === 'copilot' && location.hostname === '127.0.0.1' ? browserCopilot : undefined} />
    </ReactFlowProvider>
  );
}
