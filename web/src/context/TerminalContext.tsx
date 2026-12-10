/* eslint-disable react-refresh/only-export-components */
import React, { createContext, useContext, useState, useEffect, useRef, useCallback } from 'react';
import { Terminal as XTerm } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import { useAuth } from './AuthContext';

interface TerminalContextType {
    status: 'idle' | 'connecting' | 'connected' | 'disconnected' | 'forbidden' | 'failed';
    xterm: XTerm | null;
    fitAddon: FitAddon | null;
    connect: () => void;
    reconnect: () => void;
}

const TerminalContext = createContext<TerminalContextType | undefined>(undefined);

export function TerminalProvider({ children }: { children: React.ReactNode }) {
    const { token } = useAuth();
    const tokenRef = useRef<string | null>(token);
    const [status, setStatus] = useState<TerminalContextType['status']>('idle');
    const [xterm, setXterm] = useState<XTerm | null>(null);
    const [fitAddon, setFitAddon] = useState<FitAddon | null>(null);

    const xtermRef = useRef<XTerm | null>(null);
    const fitRef = useRef<FitAddon | null>(null);
    const wsRef = useRef<WebSocket | null>(null);
    const reconnectTimeoutRef = useRef<number | null>(null);
    const failedAttemptsRef = useRef(0);

    useEffect(() => {
        tokenRef.current = token;
    }, [token]);
    
    const connect = useCallback(function doConnect() {
        // Clear any pending reconnection
        if (reconnectTimeoutRef.current) {
            window.clearTimeout(reconnectTimeoutRef.current);
            reconnectTimeoutRef.current = null;
        }

        if (wsRef.current && (wsRef.current.readyState === WebSocket.OPEN || wsRef.current.readyState === WebSocket.CONNECTING)) {
            return;
        }

        setStatus('connecting');
        const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
        const wsUrl = `${protocol}//${window.location.host}/api/terminal/ws`;
        const currentToken = tokenRef.current;
        const ws = currentToken ? new WebSocket(wsUrl, currentToken) : new WebSocket(wsUrl);
        wsRef.current = ws;
        let opened = false;

        ws.onopen = () => {
            opened = true;
            failedAttemptsRef.current = 0;
            setStatus('connected');
            if (xtermRef.current) {
                xtermRef.current.writeln('\x1b[32m--- Connected to WADM Terminal ---\x1b[0m');
                // Sync initial size
                if (fitRef.current) {
                    fitRef.current.fit();
                    const { cols, rows } = xtermRef.current;
                    ws.send(`RESIZE:${cols}x${rows}`);
                }
            }
        };

        ws.onmessage = (event) => {
            if (!xtermRef.current) return;
            if (typeof event.data === 'string') {
                xtermRef.current.write(event.data);
            } else {
                const reader = new FileReader();
                reader.onload = () => {
                    if (xtermRef.current) xtermRef.current.write(new Uint8Array(reader.result as ArrayBuffer));
                };
                reader.readAsArrayBuffer(event.data);
            }
        };

        const MAX_FAILED_ATTEMPTS = 5;
        const giveUp = (message: string, state: 'forbidden' | 'failed') => {
            setStatus(state);
            if (xtermRef.current) xtermRef.current.writeln(`\r\n\x1b[31m${message}\x1b[0m`);
        };

        ws.onclose = (event) => {
            if (event.code === 1008 || event.reason.includes("Forbidden")) {
                giveUp('Access Denied: Developer Mode is disabled in Settings.', 'forbidden');
                return;
            }
            failedAttemptsRef.current = opened ? 0 : failedAttemptsRef.current + 1;

            const scheduleRetry = () => {
                if (failedAttemptsRef.current >= MAX_FAILED_ATTEMPTS) {
                    giveUp('Could not connect to the terminal. Use Reconnect to try again.', 'failed');
                    return;
                }
                setStatus('disconnected');
                if (xtermRef.current) xtermRef.current.writeln('\r\n\x1b[33mConnection lost. Retrying in 3 seconds...\x1b[0m');
                reconnectTimeoutRef.current = window.setTimeout(() => {
                    doConnect();
                }, 3000);
            };

            if (opened) {
                scheduleRetry();
                return;
            }
            // Browsers hide the HTTP status of a rejected WebSocket handshake (always code 1006),
            // so ask the API why the connection was refused instead of retrying blindly.
            fetch('/api/config', { credentials: 'same-origin' })
                .then((r) => (r.ok ? r.json() : null))
                .then((cfg: { developer_mode?: boolean } | null) => {
                    if (cfg && cfg.developer_mode === false) {
                        giveUp('Access Denied: Developer Mode is disabled. Enable it in Settings > Developer Options.', 'forbidden');
                    } else {
                        scheduleRetry();
                    }
                })
                .catch(scheduleRetry);
        };

        // `onclose` always follows `onerror` and decides what happens next.
        ws.onerror = () => {};
    }, []);

    // When Developer Mode is switched on in Settings, drop the stale "forbidden" state and
    // let the terminal reconnect instead of requiring a page reload.
    useEffect(() => {
        const onConfigChanged = (event: Event) => {
            const detail = (event as CustomEvent<{ developer_mode?: boolean }>).detail;
            if (detail?.developer_mode) {
                failedAttemptsRef.current = 0;
                if (wsRef.current && wsRef.current.readyState !== WebSocket.OPEN && wsRef.current.readyState !== WebSocket.CONNECTING) {
                    wsRef.current = null;
                }
                setStatus((prev) => (prev === 'forbidden' || prev === 'failed' || prev === 'disconnected' ? 'idle' : prev));
                if (xtermRef.current) xtermRef.current.clear();
            } else if (detail?.developer_mode === false) {
                if (wsRef.current) {
                    wsRef.current.close();
                    wsRef.current = null;
                }
                setStatus('forbidden');
            }
        };
        window.addEventListener('wadm:config-changed', onConfigChanged);
        return () => window.removeEventListener('wadm:config-changed', onConfigChanged);
    }, []);

    const reconnect = useCallback(() => {
        failedAttemptsRef.current = 0;
        setStatus('idle');
    }, []);

    useEffect(() => {
        // Initialize xterm once
        const term = new XTerm({
            cursorBlink: true,
            theme: {
                background: '#0f172a',
                foreground: '#f8fafc',
                cursor: '#7aa2c4',
            },
            fontFamily: '"JetBrains Mono", monospace',
            fontSize: 14,
            allowProposedApi: true,
        });
        const fitAddon = new FitAddon();
        term.loadAddon(fitAddon);
        
        xtermRef.current = term;
        fitRef.current = fitAddon;
        setXterm(term);
        setFitAddon(fitAddon);

        // Handle data input
        term.onData(data => {
            if (wsRef.current && wsRef.current.readyState === WebSocket.OPEN) {
                wsRef.current.send(data);
            }
        });

        // Handle resizing - MUST inform backend
        term.onResize(({ cols, rows }) => {
            if (wsRef.current && wsRef.current.readyState === WebSocket.OPEN) {
                wsRef.current.send(`RESIZE:${cols}x${rows}`);
            }
        });

        // Note: connect() is not called here on mount; it will be lazily called when Terminal component becomes visible.

        return () => {
            if (reconnectTimeoutRef.current) window.clearTimeout(reconnectTimeoutRef.current);
            if (wsRef.current) wsRef.current.close();
            term.dispose();
        };
    }, []);

    return (
        <TerminalContext.Provider value={{ status, xterm, fitAddon, connect, reconnect }}>
            {children}
        </TerminalContext.Provider>
    );
}

export function useTerminal() {
    const context = useContext(TerminalContext);
    if (context === undefined) {
        throw new Error('useTerminal must be used within a TerminalProvider');
    }
    return context;
}
