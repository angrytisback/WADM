import { KorganApiError } from '../../api/korgan';

interface ProblemAlertProps {
    error: unknown;
    id?: string;
    contextHint?: string;
}

export default function ProblemAlert({ error, id, contextHint }: ProblemAlertProps) {
    if (!error) return null;

    let title = 'Error';
    let detail = '';
    let code: string | undefined;
    let status: number | undefined;
    let fieldErrors: Array<{ field: string; reason: string }> = [];
    let retryAfterSecs: number | undefined;

    if (error instanceof KorganApiError) {
        title = error.title || 'Request Failed';
        detail = error.detail;
        code = error.code;
        status = error.status;
        fieldErrors = error.errors;
        retryAfterSecs = error.retryAfterSecs;
    } else if (error instanceof Error) {
        detail = error.message;
    } else if (typeof error === 'string') {
        detail = error;
    } else {
        detail = 'An unexpected error occurred.';
    }

    const isVerificationMismatch =
        error instanceof KorganApiError && error.title === 'Account Verification Mismatch';
    const showForbiddenHint =
        status === 403 &&
        !isVerificationMismatch &&
        !/pending.?deletion|locked|unverified|suspended|disabled|different account|step-up/i.test(detail);

    return (
        <div
            id={id}
            role="alert"
            aria-live="assertive"
            style={{
                padding: '0.85rem 1rem',
                borderRadius: 'var(--radius-sm)',
                background: 'rgba(248, 113, 113, 0.12)',
                border: '1px solid rgba(248, 113, 113, 0.35)',
                color: '#fecaca',
                fontSize: '0.88rem',
                lineHeight: 1.45,
                display: 'flex',
                flexDirection: 'column',
                gap: '0.35rem',
            }}
        >
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '0.5rem' }}>
                <strong style={{ color: '#fca5a5' }}>{title}</strong>
                {code && (
                    <span
                        style={{
                            fontFamily: 'monospace',
                            fontSize: '0.72rem',
                            padding: '0.1rem 0.45rem',
                            borderRadius: '4px',
                            background: 'rgba(0, 0, 0, 0.25)',
                            color: '#fda4af',
                        }}
                    >
                        {code}
                    </span>
                )}
            </div>
            {detail && <div>{detail}</div>}
            {showForbiddenHint && (
                <div style={{ fontSize: '0.8rem', color: '#fda4af' }}>
                    Access forbidden — account may be locked, unverified, suspended, or pending deletion.
                </div>
            )}
            {contextHint && <div style={{ fontSize: '0.8rem', color: '#fda4af' }}>{contextHint}</div>}
            {fieldErrors.length > 0 && (
                <ul style={{ margin: '0.2rem 0 0 1.1rem', padding: 0 }}>
                    {fieldErrors.map((fe, idx) => (
                        <li key={`${fe.field}-${idx}`}>
                            <code>{fe.field}</code>: {fe.reason}
                        </li>
                    ))}
                </ul>
            )}
            {retryAfterSecs !== undefined && (
                <div style={{ fontSize: '0.8rem', color: '#fde68a' }}>
                    Please retry after {retryAfterSecs} second{retryAfterSecs === 1 ? '' : 's'}.
                </div>
            )}
        </div>
    );
}
