import type { ReactNode } from 'react';
import {
  DndContext,
  KeyboardSensor,
  PointerSensor,
  closestCenter,
  useDroppable,
  useSensor,
  useSensors,
  type DragEndEvent,
} from '@dnd-kit/core';
import { SortableContext, sortableKeyboardCoordinates, verticalListSortingStrategy } from '@dnd-kit/sortable';
import { FaEye, FaEyeSlash, FaStar, FaRegStar } from 'react-icons/fa';
import { SortableItem } from './SortableItem';
import {
  PINNED_GROUP_ID,
  PROTECTED_NAV_IDS,
  groupDropId,
  navSortableId,
  resolveNavDrop,
  type NavDrop,
  type ResolvedNavGroup,
} from '../utils/layout';

const GROUP_LABEL_STYLE = {
  fontSize: '0.68rem',
  color: 'var(--text-secondary)',
  fontWeight: 700,
  padding: '0.35rem 0.75rem',
  letterSpacing: '0.06em',
} as const;

const ICON_BUTTON_STYLE = {
  background: 'transparent',
  border: 'none',
  color: 'var(--text-secondary)',
  cursor: 'pointer',
  padding: '0.25rem',
} as const;

interface SidebarNavProps {
  /** Full resolved layout (incl. entries the user cannot see); drop indices refer to it. */
  layoutGroups: ResolvedNavGroup[];
  /** Groups as displayed: availability- and hidden-filtered. */
  visibleGroups: ResolvedNavGroup[];
  editMode: boolean;
  labelOf: (id: string) => string;
  renderItem: (id: string) => ReactNode;
  /** Extra content rendered at the end of a group (e.g. running plugin tabs). */
  renderGroupFooter?: (groupId: string) => ReactNode;
  onMove: (drop: NavDrop) => void;
  onTogglePin: (id: string) => void;
  onToggleHide: (id: string) => void;
}

function GroupSection({
  group,
  index,
  children,
  editMode,
}: {
  group: ResolvedNavGroup;
  index: number;
  children: ReactNode;
  editMode: boolean;
}) {
  const { setNodeRef, isOver } = useDroppable({ id: groupDropId(group.id), disabled: !editMode });
  return (
    <section
      ref={setNodeRef}
      aria-label={group.label}
      style={{
        display: 'flex',
        flexDirection: 'column',
        gap: '0.15rem',
        marginTop: index === 0 ? '0.25rem' : '0.6rem',
        borderRadius: '8px',
        background: editMode && isOver ? 'rgba(122, 162, 196, 0.08)' : undefined,
      }}
    >
      <div style={GROUP_LABEL_STYLE}>{group.label}</div>
      {children}
    </section>
  );
}

export function SidebarNav({
  layoutGroups,
  visibleGroups,
  editMode,
  labelOf,
  renderItem,
  renderGroupFooter,
  onMove,
  onTogglePin,
  onToggleHide,
}: SidebarNavProps) {
  const sensors = useSensors(
    useSensor(PointerSensor, { activationConstraint: { distance: 5 } }),
    useSensor(KeyboardSensor, { coordinateGetter: sortableKeyboardCoordinates }),
  );

  const handleDragEnd = (event: DragEndEvent) => {
    const { active, over } = event;
    if (!over) return;
    const drop = resolveNavDrop(layoutGroups, String(active.id), String(over.id));
    if (drop) onMove(drop);
  };

  return (
    <DndContext sensors={sensors} collisionDetection={closestCenter} onDragEnd={handleDragEnd}>
      {visibleGroups.map((group, index) => (
        <GroupSection key={group.id} group={group} index={index} editMode={editMode}>
          <SortableContext
            items={group.items.map((i) => navSortableId(i.id, group.id))}
            strategy={verticalListSortingStrategy}
          >
            {group.items.map((item) => {
              const label = labelOf(item.id);
              const protectedItem = PROTECTED_NAV_IDS.includes(item.id);
              return (
                <SortableItem
                  key={navSortableId(item.id, group.id)}
                  id={navSortableId(item.id, group.id)}
                  label={label}
                  editing={editMode}
                  style={{ opacity: editMode && item.hidden ? 0.5 : undefined }}
                  actions={
                    <>
                      <button
                        type="button"
                        aria-label={`${item.pinned ? 'Unpin' : 'Pin'} ${label}`}
                        aria-pressed={item.pinned}
                        title={item.pinned ? 'Unpin' : 'Pin to top'}
                        style={{ ...ICON_BUTTON_STYLE, color: item.pinned ? 'var(--warning)' : undefined }}
                        onClick={() => onTogglePin(item.id)}
                      >
                        {item.pinned ? <FaStar aria-hidden="true" /> : <FaRegStar aria-hidden="true" />}
                      </button>
                      {!protectedItem && group.id !== PINNED_GROUP_ID && (
                        <button
                          type="button"
                          aria-label={`${item.hidden ? 'Show' : 'Hide'} ${label}`}
                          aria-pressed={item.hidden}
                          title={item.hidden ? 'Show in sidebar' : 'Hide from sidebar'}
                          style={ICON_BUTTON_STYLE}
                          onClick={() => onToggleHide(item.id)}
                        >
                          {item.hidden ? <FaEyeSlash aria-hidden="true" /> : <FaEye aria-hidden="true" />}
                        </button>
                      )}
                    </>
                  }
                >
                  {renderItem(item.id)}
                </SortableItem>
              );
            })}
          </SortableContext>
          {renderGroupFooter?.(group.id)}
        </GroupSection>
      ))}
    </DndContext>
  );
}
