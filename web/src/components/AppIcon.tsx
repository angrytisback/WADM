import { useState } from 'react';

interface AppIconProps {
  icon?: string;
  name: string;
  size: number;
  style?: React.CSSProperties;
}

/** Deterministic hue so each app keeps the same fallback colour. */
function hueFor(name: string): number {
  let hash = 0;
  for (const ch of name) hash = (hash * 31 + ch.charCodeAt(0)) % 360;
  return hash;
}

/**
 * App icon that only loads same-origin images. The panel's CSP (`img-src 'self'`) blocks
 * third-party hosts, so remote icon URLs render a lettered avatar instead of a broken image.
 */
export default function AppIcon({ icon, name, size, style }: AppIconProps) {
  const [failed, setFailed] = useState(false);
  const local = !!icon && icon.startsWith('/') && !icon.startsWith('//');

  if (local && !failed) {
    return (
      <img
        src={icon}
        alt={name}
        onError={() => setFailed(true)}
        style={{ width: size, height: size, objectFit: 'contain', ...style }}
      />
    );
  }

  const hue = hueFor(name);
  return (
    <div
      role="img"
      aria-label={name}
      style={{
        width: size,
        height: size,
        borderRadius: size / 4,
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        fontWeight: 700,
        fontSize: size * 0.45,
        color: '#fff',
        background: `linear-gradient(135deg, hsl(${hue} 65% 45%), hsl(${(hue + 40) % 360} 65% 35%))`,
        flexShrink: 0,
        ...style,
      }}
    >
      {name.trim().charAt(0).toUpperCase()}
    </div>
  );
}
