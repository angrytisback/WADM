import React from 'react';

const overlayStyle: React.CSSProperties = {
  position: 'fixed',
  inset: 0,
  display: 'flex',
  alignItems: 'center',
  justifyContent: 'center',
  background: 'rgba(0,0,0,0.55)',
  zIndex: 1000,
};

interface DialogShellProps {
  title: string;
  titleId: string;
  onClose: () => void;
  children: React.ReactNode;
  wide?: boolean;
}

export const DialogShell: React.FC<DialogShellProps> = ({ title, titleId, onClose, children, wide }) => (
  <div style={overlayStyle} onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
    <dialog
      open
      aria-labelledby={titleId}
      className="glass-panel"
      style={{ position: 'static', width: wide ? 'min(52rem, 94vw)' : 'min(32rem, 92vw)', padding: '1.5rem', color: 'inherit' }}
    >
      <h3 id={titleId} style={{ marginTop: 0 }}>
        {title}
      </h3>
      {children}
    </dialog>
  </div>
);
