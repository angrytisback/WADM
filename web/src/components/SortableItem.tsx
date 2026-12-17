import type { CSSProperties, ReactNode } from 'react';
import { useSortable } from '@dnd-kit/sortable';
import { CSS } from '@dnd-kit/utilities';
import { FaGripVertical } from 'react-icons/fa';

interface SortableItemProps {
  id: string;
  /** Human label announced to assistive tech for the drag handle. */
  label: string;
  /** When false, children render as-is with no handle (normal, non-edit mode). */
  editing: boolean;
  children: ReactNode;
  className?: string;
  style?: CSSProperties;
  /** Handle position: inline before the content (sidebar) or floating on the corner (cards). */
  handle?: 'inline' | 'corner';
  /** Extra edit-mode controls (pin, hide, ...) shown next to the handle. */
  actions?: ReactNode;
}

/**
 * Reusable sortable wrapper. The drag handle is a real button so keyboard users can focus it,
 * press Space/Enter to pick the item up, use the arrow keys to move it and Space to drop.
 */
export function SortableItem({
  id,
  label,
  editing,
  children,
  className,
  style,
  handle = 'inline',
  actions,
}: SortableItemProps) {
  const { attributes, listeners, setNodeRef, transform, transition, isDragging } = useSortable({
    id,
    disabled: !editing,
  });

  const merged: CSSProperties = {
    ...style,
    transform: CSS.Translate.toString(transform),
    transition,
    opacity: isDragging ? 0.55 : style?.opacity,
    position: handle === 'corner' ? 'relative' : style?.position,
    zIndex: isDragging ? 5 : style?.zIndex,
    outline: editing ? '1px dashed var(--glass-border, rgba(148,163,184,0.45))' : undefined,
    outlineOffset: editing ? '2px' : undefined,
    borderRadius: editing ? '10px' : style?.borderRadius,
  };

  const handleButton = editing ? (
    <button
      type="button"
      aria-label={`Reorder ${label}`}
      className="drag-handle"
      style={{
        cursor: 'grab',
        background: 'transparent',
        border: 'none',
        color: 'var(--text-secondary)',
        padding: '0.25rem',
        touchAction: 'none',
      }}
      {...attributes}
      {...listeners}
    >
      <FaGripVertical aria-hidden="true" />
    </button>
  ) : null;

  if (handle === 'corner') {
    return (
      <div ref={setNodeRef} className={className} style={merged} data-sortable-id={id}>
        {editing && (
          <div
            style={{
              position: 'absolute',
              top: '0.4rem',
              right: '0.4rem',
              zIndex: 2,
              display: 'flex',
              alignItems: 'center',
              gap: '0.15rem',
              background: 'var(--surface-2, rgba(15,23,42,0.7))',
              borderRadius: '8px',
              padding: '0.1rem 0.25rem',
            }}
          >
            {actions}
            {handleButton}
          </div>
        )}
        {children}
      </div>
    );
  }

  return (
    <div ref={setNodeRef} className={className} style={merged} data-sortable-id={id}>
      <div style={{ display: 'flex', alignItems: 'center', gap: '0.1rem' }}>
        {handleButton}
        <div style={{ flex: 1, minWidth: 0 }}>{children}</div>
        {editing && actions}
      </div>
    </div>
  );
}
