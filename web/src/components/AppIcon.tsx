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
 * App icon that loads same-origin or HTTPS images (aligned with CSP `img-src 'self' https: data: blob:`),
 * falling back to a deterministic lettered avatar if the image fails to load.
 */
export default function AppIcon({ icon, name, size, style }: AppIconProps) {
  const [failed, setFailed] = useState(false);
  const isLocal = !!icon && icon.startsWith('/') && !icon.startsWith('//');
  const isHttps = !!icon && icon.startsWith('https://');

  if ((isLocal || isHttps) && !failed) {
    return (
      <img
        src={icon}
        alt={name}
        loading="lazy"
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
        color: '#e6edf3',
        background: `hsl(${hue} 32% 24%)`,
        border: `1px solid hsl(${hue} 36% 36%)`,
        flexShrink: 0,
        ...style,
      }}
    >
      {name.trim().charAt(0).toUpperCase()}
    </div>
  );
}
