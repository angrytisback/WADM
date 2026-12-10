import { useId, useState } from 'react';
import type { FormEvent } from 'react';
import { FaCloud, FaExternalLinkAlt } from 'react-icons/fa';
import { connectCloudflare } from '../api/dns';
import type { DnsZone } from '../api/dns';

const TOKEN_PAGE = 'https://dash.cloudflare.com/profile/api-tokens';

interface CloudflareConnectFormProps {
    onConnected: (zones: DnsZone[]) => void;
    onError: (err: unknown) => void;
    /** Called when a connection attempt starts, e.g. to clear an earlier error. */
    onStart?: () => void;
}

/** The single "paste an API token" step shared by the DNS page and the setup offers. */
export default function CloudflareConnectForm({ onConnected, onError, onStart }: CloudflareConnectFormProps) {
    const tokenId = useId();
    const [token, setToken] = useState('');
    const [busy, setBusy] = useState(false);

    const submit = async (e: FormEvent) => {
        e.preventDefault();
        if (!token.trim()) return;
        setBusy(true);
        onStart?.();
        try {
            const result = await connectCloudflare(token.trim());
            setToken('');
            onConnected(result.zones);
        } catch (err) {
            onError(err);
        } finally {
            setBusy(false);
        }
    };

    return (
        <form
            onSubmit={submit}
            className="glass-panel"
            style={{ padding: '1.75rem', borderRadius: '16px', display: 'flex', flexDirection: 'column', gap: '1rem', maxWidth: '640px' }}
        >
            <h2 style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', fontSize: '1.2rem' }}>
                <FaCloud /> Connect Cloudflare
            </h2>
            <p style={{ color: 'var(--text-secondary)', lineHeight: 1.5 }}>
                Connect once and WADM can set up DNS records and certificates for you. Create an API token
                limited to your domain with these permissions: <strong>Zone → DNS → Edit</strong> and{' '}
                <strong>Zone → Zone → Read</strong>.
            </p>
            <a href={TOKEN_PAGE} target="_blank" rel="noreferrer noopener" style={{ display: 'inline-flex', gap: '0.4rem', alignItems: 'center' }}>
                Create a token in Cloudflare <FaExternalLinkAlt size={12} />
            </a>
            <label htmlFor={tokenId} style={{ fontWeight: 600 }}>
                API token
            </label>
            <input
                id={tokenId}
                className="input-field"
                type="password"
                autoComplete="off"
                spellCheck={false}
                value={token}
                onChange={(e) => setToken(e.target.value)}
            />
            <button type="submit" className="btn btn-primary" disabled={busy || !token.trim()}>
                {busy ? 'Connecting...' : 'Connect'}
            </button>
        </form>
    );
}
