import { useContext } from 'react';
import { Handle, NodeResizer, Position, type NodeProps } from '@xyflow/react';
import { StencilIcon } from '../icons';
import { lensAttributes, type LensMark } from '../lens';
import { useWalkRole } from '../Walkthrough';
import { DfdActionsContext, DfdReadOnlyContext, useInlineLabelEdit } from '../editorContext';
import type { DfdKind, DfdNode } from '../types';

/** Four ports; ConnectionMode.Loose lets any port be a source or a target. */
const PORTS = [
  { id: 't', position: Position.Top },
  { id: 'r', position: Position.Right },
  { id: 'b', position: Position.Bottom },
  { id: 'l', position: Position.Left },
] as const;

export function ShapePorts() {
  return PORTS.map(port => <Handle key={port.id} id={port.id} type="source" position={port.position} className="dfd-port" />);
}

/** Humanizes a stencil id for a subtle on-node caption (azure-app-service -> "app service"). */
function stencilCaption(id: string | undefined): string | null {
  if (!id) {
    return null;
  }
  return id.replace(/^azure-/, '').replace(/-/g, ' ');
}

/** Renders Process / Data Store / External Entity (class per node type). Double-click to rename in place. */
export function ShapeNode({ id, type, data, selected, mark }: NodeProps<DfdNode> & { mark?: LensMark }) {
  const caption = stencilCaption(data.stencilType);
  const walkRole = useWalkRole(id);
  const actions = useContext(DfdActionsContext);
  const readOnly = useContext(DfdReadOnlyContext);
  const rename = useInlineLabelEdit(data.label, value => actions.renameNode(id, value));

  return (
    <div
      className={`dfd-node dfd-${type}${selected ? ' selected' : ''}`}
      {...lensAttributes(mark)} title={mark?.description}
      data-walk-node={walkRole}
      data-stencil={data.stencilType}
      onDoubleClick={(event) => {
        event.stopPropagation();
        rename.start();
      }}
    >
      <NodeResizer
        isVisible={selected && !readOnly}
        minWidth={72}
        minHeight={48}
        lineClassName="dfd-resize-line"
        handleClassName="dfd-resize-handle"
      />
      <ShapePorts />
      <span className="dfd-icon" aria-hidden>
        <StencilIcon id={data.stencilType} base={(type ?? 'process') as DfdKind} size={22} />
      </span>
      {caption && <span className="dfd-stencil">{caption}</span>}
      {rename.editing ? (
        <input className="dfd-label-input nodrag" autoFocus {...rename.input} />
      ) : (
        <span className="dfd-label">{data.label}</span>
      )}
    </div>
  );
}
