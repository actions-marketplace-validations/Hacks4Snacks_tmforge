import '@testing-library/jest-dom/vitest';
import { describe, it, expect, vi } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import { CanvasSearch, type SearchItem } from './CanvasSearch';

const ITEMS: SearchItem[] = [
  { id: 'p1', name: 'Gateway', kind: 'process', pageId: 'pg1', pageName: 'Context' },
  { id: 's1', name: 'User DB', kind: 'datastore', pageId: 'pg1', pageName: 'Context' },
  { id: 'f1', name: 'login request', kind: 'flow', pageId: 'pg2', pageName: 'Auth' },
];

const LABEL = 'Find an element or flow on the canvas';

function setup(onJump: (item: SearchItem) => void = vi.fn()) {
  render(<CanvasSearch items={ITEMS} onJump={onJump} />);
  return screen.getByLabelText(LABEL) as HTMLInputElement;
}

describe('CanvasSearch', () => {
  it('keeps the diagram unobstructed when an action returns focus to search', () => {
    render(<CanvasSearch items={ITEMS} onJump={vi.fn()} actions={[{ name: 'Ask Copilot', run: vi.fn() }]} />);
    const input = screen.getByRole('combobox');
    fireEvent.focus(input);
    expect(input).toHaveAttribute('aria-expanded', 'false');
    fireEvent.keyDown(input, { key: 'ArrowDown' });
    expect(screen.getByRole('option')).toHaveTextContent('Ask Copilot');
    fireEvent.keyDown(input, { key: 'Enter' });
    fireEvent.blur(input);
    fireEvent.focus(input);
    expect(screen.queryByRole('listbox')).toBeNull();
  });

  it('offers actions from the keyboard, restores focus on Escape and keeps flow lookup separate', () => {
    const run = vi.fn();
    const jump = vi.fn();
    render(<><button>Origin</button><CanvasSearch items={ITEMS} onJump={jump} shortcut
      actions={[{ name: 'Show gateway details', run }, { name: 'Find flow', run }]} /></>);
    const origin = screen.getByRole('button', { name: 'Origin' });
    const input = screen.getByRole('combobox');
    origin.focus();
    fireEvent.keyDown(origin, { key: 'k', metaKey: true });
    expect(input).toHaveFocus();
    expect(screen.getAllByRole('option')).toHaveLength(2);
    fireEvent.keyDown(input, { key: 'Escape' });
    expect(origin).toHaveFocus();
    expect(screen.queryByRole('listbox')).toBeNull();
    fireEvent.keyDown(origin, { key: 'k', ctrlKey: true });
    fireEvent.change(input, { target: { value: 'gateway' } });
    fireEvent.keyDown(input, { key: 'Enter' });
    expect(jump).toHaveBeenCalledWith(ITEMS[0]);
    expect(run).not.toHaveBeenCalled();
    fireEvent.change(input, { target: { value: 'details show' } });
    fireEvent.keyDown(input, { key: 'Enter' });
    expect(run).toHaveBeenCalledTimes(1);
    expect(screen.queryByRole('listbox')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Go to flow' }));
    expect(screen.getAllByRole('option')).toHaveLength(1);
    expect(screen.getByRole('option')).toHaveTextContent('login request');
    fireEvent.click(screen.getByRole('button', { name: 'Go to flow' }));
    expect(screen.queryByRole('listbox')).toBeNull();
  });

  it('browses only flows by stable address and gives canonical hits precedence over local labels', () => {
    const jump = vi.fn();
    const flows = [{ ...ITEMS[2], id: 'later', name: 'F2: Other', alias: 'F96' }, { ...ITEMS[2], id: 'first', name: 'F1: Start', alias: 'F2' }];
    render(<CanvasSearch items={[ITEMS[0], ...flows]} onJump={jump} />);
    fireEvent.click(screen.getByRole('button', { name: 'Go to flow' }));
    expect(screen.getAllByRole('option').map(option => option.textContent)).toEqual([expect.stringContaining('Start'), expect.stringContaining('Other')]);
    const input = screen.getByRole('combobox', { name: 'Search model-wide flow index' });
    fireEvent.change(input, { target: { value: 'F2' } });
    fireEvent.keyDown(input, { key: 'Enter' });
    expect(jump).toHaveBeenCalledWith(flows[1]);
    expect(screen.queryByRole('listbox')).toBeNull();
  });

  it('resolves exact stable or displayed flow IDs across sheets and shows both endpoints', () => {
    const jump = vi.fn();
    const flow = { ...ITEMS[2], id: 'native-guid', alias: 'F8', name: 'F1: Deliver action', endpoints: 'Task hub → Backend' };
    render(<CanvasSearch items={[{ ...flow, id: 'other', alias: 'F80', name: 'F80: Read job' }, flow]} onJump={jump} />);
    const input = screen.getByRole('combobox');
    for (const query of ['f8', 'F1 auth', 'task backend']) {
      fireEvent.change(input, { target: { value: query } });
      const option = screen.getByRole('option', { name: /Deliver action.*Auth.*F8.*Task hub.*Backend/ });
      if (query === 'f8') expect(screen.getAllByRole('option')).toHaveLength(1);
      fireEvent.click(option);
      expect(jump).toHaveBeenLastCalledWith(flow);
    }
  });

  it('finds page-qualified names and reaches matches beyond the first twelve by keyboard or paging', () => {
    const items = Array.from({ length: 14 }, (_, index) => ({ ...ITEMS[0], id: `obj${index}`, pageId: `page${index}`, pageName: `Region ${index + 1}` }));
    const jump = vi.fn();
    render(<CanvasSearch items={items} onJump={jump} />);
    const input = screen.getByRole('combobox');
    fireEvent.change(input, { target: { value: 'gateway' } });
    expect(screen.getAllByRole('option')).toHaveLength(12);
    fireEvent.click(screen.getByRole('button', { name: 'Next matches' }));
    expect(screen.getAllByRole('option')).toHaveLength(2);
    fireEvent.keyDown(input, { key: 'ArrowDown' });
    fireEvent.keyDown(input, { key: 'Enter' });
    expect(jump).toHaveBeenLastCalledWith(items[13]);
    fireEvent.change(input, { target: { value: 'region 13 gateway' } });
    expect(screen.getAllByRole('option')).toHaveLength(1);
    fireEvent.keyDown(input, { key: 'Enter' });
    expect(jump).toHaveBeenLastCalledWith(items[12]);
  });

  it('shows no results dropdown until the user types', () => {
    setup();
    expect(screen.queryByRole('listbox')).toBeNull();
  });

  it('filters by name (case-insensitive) and by kind label', () => {
    const input = setup();
    fireEvent.change(input, { target: { value: 'GATE' } });
    expect(screen.getByText('Gateway')).toBeInTheDocument();
    expect(screen.queryByText('User DB')).toBeNull();

    fireEvent.change(input, { target: { value: 'flow' } });
    expect(screen.getByText('login request')).toBeInTheDocument();
    expect(screen.queryByText('Gateway')).toBeNull();
  });

  it('jumps on click and clears the query', () => {
    const onJump = vi.fn();
    const input = setup(onJump);
    fireEvent.change(input, { target: { value: 'user' } });
    fireEvent.click(screen.getByText('User DB'));
    expect(onJump).toHaveBeenCalledWith(expect.objectContaining({ id: 's1' }));
    expect(input.value).toBe('');
  });

  it('jumps to the first match on Enter', () => {
    const onJump = vi.fn();
    const input = setup(onJump);
    fireEvent.change(input, { target: { value: 'gateway' } });
    fireEvent.keyDown(input, { key: 'Enter' });
    expect(onJump).toHaveBeenCalledWith(expect.objectContaining({ id: 'p1' }));
  });

  it('shows a no-matches message when nothing matches', () => {
    const input = setup();
    fireEvent.change(input, { target: { value: 'zzz' } });
    expect(screen.getByText('No matches')).toBeInTheDocument();
  });
});
