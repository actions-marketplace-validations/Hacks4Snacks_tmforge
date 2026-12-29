import { useContext } from 'react';
import { NodeResizer, type NodeProps } from '@xyflow/react';
import { DfdActionsContext, DfdReadOnlyContext, useInlineLabelEdit } from '../editorContext';
import { DetailContext } from '../DiagramDetail';
import { lensAttributes } from '../lens';
import { StudioIcon } from '../icons';
import type { DfdNode } from '../types';

/** A resizable dashed region that sits behind the other nodes (zIndex 0). Double-click the label to rename. */
export function TrustBoundaryNode({ id, data, selected }: NodeProps<DfdNode>) {
  const actions = useContext(DfdActionsContext);
  const readOnly = useContext(DfdReadOnlyContext);
  const detail = useContext(DetailContext);
  const mark = detail?.lens?.nodes.get(id);
  const rename = useInlineLabelEdit(data.label, value => actions.renameNode(id, value));

  return (
    <div className="dfd-boundary" {...lensAttributes(mark)} title={mark?.description}>
      {detail && !rename.editing && <button type="button" className="boundary-detail nodrag nopan nokey" aria-haspopup="dialog"
        title={`Detail for ${data.label}`} aria-label={`Detail for ${data.label}`}
        onClick={event => { event.stopPropagation(); detail.inspect({ kind: 'zone', id }); }}><StudioIcon name="branch" /></button>}
      <NodeResizer
        isVisible={selected && !readOnly}
        minWidth={140}
        minHeight={90}
        lineClassName="dfd-resize-line"
        handleClassName="dfd-resize-handle"
      />
      {rename.editing ? (
        <input className="dfd-boundary-label-input nodrag" autoFocus {...rename.input} />
      ) : (
        <span
          className="dfd-boundary-label"
          onClick={readOnly && detail ? () => detail.inspect({ kind: 'zone', id }) : undefined}
          onDoubleClick={(event) => {
            event.stopPropagation();
            rename.start();
          }}
        >
          {data.label}
        </span>
      )}
    </div>
  );
}
