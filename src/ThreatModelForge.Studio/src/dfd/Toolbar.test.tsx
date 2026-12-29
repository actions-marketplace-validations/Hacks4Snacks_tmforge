import { describe, it, expect, vi } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import { Toolbar, REPORT_OPTIONS } from './Toolbar';
import { REPORT_DOWNLOADS } from './Editor';

function renderToolbar(onReport: (id: string) => void, onTidy = vi.fn(), engineOnline = true, tidying = false, docsUrl?: string) {
  const onExport = vi.fn();
  render(
    <Toolbar
      onImport={vi.fn()}
      onSave={vi.fn()}
      onShare={vi.fn()}
      onExport={onExport}
      onMerge={vi.fn()}
      onCompare={vi.fn()}
      onLoadWorkflowPaths={vi.fn()}
      onAnalyze={vi.fn()}
      onReport={onReport}
      onClear={vi.fn()}
      onUndo={vi.fn()}
      onRedo={vi.fn()}
      onTidy={onTidy}
      tidying={tidying}
      onToggleTheme={vi.fn()}
      canUndo={false}
      canRedo={false}
      dirty={false}
      fileName={null}
      exportFormats={engineOnline ? [
        { id: 'tmforge-json', displayName: 'Threat Model Forge JSON', extensions: ['.tmforge.json'] },
        { id: 'custom', displayName: 'Custom model', extensions: ['.custom'] },
      ] : []}
      engineOnline={engineOnline}
      engineLabel="test"
      theme="light"
      demo={false}
      docsUrl={docsUrl}
    />,
  );
  return onExport;
}

describe('Export menu', () => {
  it('offers a standalone interactive HTML export without engine conversion formats', () => {
    const report = vi.fn();
    const onExport = renderToolbar(report, undefined, false);
    fireEvent.click(screen.getByRole('button', { name: /^Export/ }));
    expect(screen.getByRole('menuitem', { name: 'Model formats' })).toBeDisabled();
    fireEvent.click(screen.getByRole('menuitem', { name: /Interactive threat model.*HTML/ }));
    expect(onExport).toHaveBeenCalledWith('interactive-html');
    expect(report).not.toHaveBeenCalled();
  });

  it('navigates both ways by keyboard and restores the parent item before closing', () => {
    const report = vi.fn();
    const onExport = renderToolbar(report);
    const trigger = screen.getByRole('button', { name: 'Export' });
    const press = (key: string) => fireEvent.keyDown(document.activeElement!, { key });
    fireEvent.click(trigger);
    press('End');
    for (const key of ['ArrowLeft', 'Escape']) {
      expect(screen.getByRole('menuitem', { name: 'Model formats' })).toHaveFocus();
      press('ArrowRight');
      expect(screen.getByRole('menuitem', { name: 'TMForge JSON' })).toHaveFocus();
      expect(screen.getByText('JSON')).toBeVisible();
      press(key);
    }
    expect(screen.getByRole('menuitem', { name: 'Model formats' })).toHaveFocus();
    press('Escape');
    expect(screen.queryByRole('menu')).toBeNull();
    expect(trigger).toHaveFocus();
    expect(onExport).not.toHaveBeenCalled();
    expect(report).not.toHaveBeenCalled();
  });

  it('resets on dismissal and routes new engine formats by ID, not display name or suffix', () => {
    const report = vi.fn();
    const onExport = renderToolbar(report);
    const trigger = screen.getByRole('button', { name: 'Export' });
    fireEvent.click(trigger);
    fireEvent.click(screen.getByRole('menuitem', { name: 'Analysis findings' }));
    fireEvent.mouseDown(document.body);
    expect(screen.queryByRole('menu')).toBeNull();
    fireEvent.click(trigger);
    expect(screen.getByRole('menuitem', { name: 'Interactive threat model HTML' })).toHaveFocus();
    fireEvent.click(screen.getByRole('menuitem', { name: 'Model formats' }));
    fireEvent.click(screen.getByRole('menuitem', { name: 'Custom model CUSTOM' }));
    expect(onExport).toHaveBeenCalledExactlyOnceWith('custom');
    expect(report).not.toHaveBeenCalled();
    expect(screen.queryByRole('menu')).toBeNull();
  });

  it('keeps Clear under Document and separates Review actions from canvas controls', () => {
    renderToolbar(vi.fn(), vi.fn(), false);
    expect(screen.getByText('Untitled model')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Fit' })).toBeNull();
    expect(screen.queryByRole('menuitem')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Document' }));
    expect(screen.queryByRole('menuitem', { name: 'Documentation' })).toBeNull();
    fireEvent.click(screen.getByRole('menuitem', { name: 'Clear workspace' }));
    fireEvent.click(screen.getByRole('button', { name: 'Review' }));
    expect(screen.getByRole('menuitem', { name: /Compare/ })).toBeDisabled();
    expect(screen.getByRole('menuitem', { name: 'Merge' })).toHaveFocus();
  });

  it('opens the configured Pages guides separately and keeps the link keyboard accessible', () => {
    renderToolbar(vi.fn(), undefined, true, false, '/project/docs/');
    fireEvent.click(screen.getByRole('button', { name: 'Document' }));
    fireEvent.keyDown(document.activeElement!, { key: 'ArrowDown' });
    const docs = screen.getByRole('menuitem', { name: 'Documentation' });
    expect(docs).toHaveFocus();
    expect(docs).toHaveAttribute('href', '/project/docs/');
    expect(docs).toHaveAttribute('target', '_blank');
    expect(docs).toHaveAttribute('rel', 'noopener noreferrer');
  });

  it('drills into findings in place and returns focus to the compact disclosure after download', () => {
    const report = vi.fn();
    const onExport = renderToolbar(report);
    const more = screen.getByRole('button', { name: 'More commands' });
    fireEvent.click(more);
    expect(more).toHaveAttribute('aria-expanded', 'true');
    fireEvent.click(screen.getByRole('button', { name: /^Export/ }));
    expect(screen.getAllByRole('menuitem')).toHaveLength(5);
    expect(screen.queryByRole('button', { name: /^Report/ })).toBeNull();
    fireEvent.click(screen.getByRole('menuitem', { name: 'Analysis findings' }));
    expect(screen.getAllByRole('menu')).toHaveLength(1);
    expect(screen.queryByText('Interactive threat model')).toBeNull();
    fireEvent.keyDown(document.activeElement!, { key: 'End' });
    const json = screen.getByRole('menuitem', { name: /Machine-readable.*JSON/ });
    expect(json).toHaveFocus();
    let focusAtDispatch: Element | null = null;
    json.addEventListener('click', () => { focusAtDispatch = document.activeElement; }, { once: true });
    fireEvent.click(json);
    expect(focusAtDispatch).toBe(json);
    expect(report).toHaveBeenCalledWith('findings-json');
    expect(onExport).not.toHaveBeenCalled();
    expect(more).toHaveAttribute('aria-expanded', 'false');
    expect(more).toHaveFocus();
  });

  it('offers the threat model report, the diagram, and every findings artifact', () => {
    expect(REPORT_OPTIONS.map((option) => option.id)).toEqual([
      'html',
      'svg',
      'findings-html',
      'findings-sarif',
      'findings-json',
    ]);
  });

  it('labels SVG as diagram output rather than a threat report', () => {
    const svg = REPORT_OPTIONS.find((option) => option.id === 'svg');

    // The old fixed button implied every download was a threat report; the diagram is not one.
    expect(svg?.label).toMatch(/diagram/i);
    expect(svg?.label).not.toMatch(/threat/i);
    expect(svg?.hint).toMatch(/no analysis/i);
  });

  it('maps every menu option to a download', () => {
    for (const option of REPORT_OPTIONS) {
      expect(REPORT_DOWNLOADS[option.id], option.id).toBeDefined();
    }
  });

  it('routes findings artifacts to the analysis report operation and the rest to the model report', () => {
    expect(REPORT_DOWNLOADS['html']).toEqual({ format: 'html', fileName: 'threat-model-report.html', analysis: false });
    expect(REPORT_DOWNLOADS['svg'].analysis).toBe(false);
    expect(REPORT_DOWNLOADS['findings-sarif']).toEqual({
      format: 'sarif',
      fileName: 'findings.sarif',
      analysis: true,
    });
    expect(REPORT_DOWNLOADS['findings-json'].analysis).toBe(true);
    expect(REPORT_DOWNLOADS['findings-html'].analysis).toBe(true);
  });

  it.each([
    ['Printable assessment HTML', 'html'],
    ['Diagram only SVG', 'svg'],
    ['Findings report HTML', 'findings-html'],
    ['Code scanning SARIF', 'findings-sarif'],
    ['Machine-readable JSON', 'findings-json'],
  ])('routes %s to its report download and closes Export', (name, id) => {
    const onReport = vi.fn();
    const onExport = renderToolbar(onReport);
    const trigger = screen.getByRole('button', { name: /^Export/ });
    fireEvent.click(trigger);
    if (id.startsWith('findings-')) fireEvent.click(screen.getByRole('menuitem', { name: 'Analysis findings' }));
    fireEvent.click(screen.getByRole('menuitem', { name }));
    expect(onReport).toHaveBeenCalledExactlyOnceWith(id);
    expect(onExport).not.toHaveBeenCalled();
    expect(screen.queryAllByRole('menuitem')).toHaveLength(0);
    expect(trigger).toHaveFocus();
  });
});

describe('Tidy menu', () => {
  it('tidies the existing arrangement with one click', () => {
    const onTidy = vi.fn();
    renderToolbar(vi.fn(), onTidy);

    fireEvent.click(screen.getByRole('button', { name: 'Tidy' }));

    expect(onTidy).toHaveBeenCalledWith('tidy');
    expect(screen.queryAllByRole('menuitem')).toHaveLength(0);
  });

  it('offers only labels-only cleanup in the secondary menu, not rearrangement', () => {
    const onTidy = vi.fn();
    renderToolbar(vi.fn(), onTidy);

    fireEvent.click(screen.getByRole('button', { name: 'Tidy options' }));
    expect(screen.getAllByRole('menuitem')).toHaveLength(1);
    expect(screen.queryByRole('menuitem', { name: /Arrange/ })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('menuitem', { name: /Labels only/ }));
    expect(onTidy).toHaveBeenCalledWith('labels');
  });

  it('keeps labels-only cleanup available offline without promising a safe arrangement', () => {
    renderToolbar(vi.fn(), vi.fn(), false);

    expect(screen.getByRole('button', { name: 'Tidy' })).toBeDisabled();
    fireEvent.click(screen.getByRole('button', { name: 'Tidy options' }));

    expect(screen.getByRole('menuitem', { name: /Labels only/ })).toBeEnabled();
  });

  it('locks both controls while tidying without changing the visible caption', () => {
    renderToolbar(vi.fn(), vi.fn(), true, true);

    const tidy = screen.getByRole('button', { name: /Tidying/, busy: true });
    expect(tidy).toHaveTextContent(/^Tidy$/);
    expect(tidy).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Tidy options' })).toBeDisabled();
  });
});
