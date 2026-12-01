import type {
    CreationOptionsWrapper,
    PublicKeyCredentialJSON,
    RegisterPublicKeyCredentialJSON,
    RequestOptionsWrapper,
    WebAuthnCreationOptionsJSON,
    WebAuthnRequestOptionsJSON,
} from '../types/korgan';

export function isWebAuthnSupported(): boolean {
    return (
        typeof window !== 'undefined' &&
        typeof window.PublicKeyCredential !== 'undefined' &&
        typeof navigator !== 'undefined' &&
        typeof navigator.credentials !== 'undefined' &&
        typeof navigator.credentials.create === 'function' &&
        typeof navigator.credentials.get === 'function'
    );
}

export function base64urlToArrayBuffer(b64url: string): ArrayBuffer {
    const base64 = b64url.replace(/-/g, '+').replace(/_/g, '/');
    const padLen = (4 - (base64.length % 4)) % 4;
    const padded = base64 + '='.repeat(padLen);
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
    }
    return bytes.buffer;
}

export function arrayBufferToBase64url(buffer: ArrayBuffer): string {
    const bytes = new Uint8Array(buffer);
    let binary = '';
    for (let i = 0; i < bytes.byteLength; i++) {
        binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function mapWebAuthnDomError(err: unknown, flow: 'create' | 'get'): Error {
    if (err instanceof DOMException) {
        switch (err.name) {
            case 'InvalidStateError':
                return new Error('A passkey for this authenticator is already registered to your account.');
            case 'NotAllowedError':
                return new Error(
                    flow === 'create'
                        ? 'Passkey registration was cancelled or timed out.'
                        : 'Passkey verification was cancelled or timed out.'
                );
            case 'AbortError':
                return new Error('Passkey operation was aborted.');
            case 'SecurityError':
                return new Error('Passkeys require a secure context (HTTPS or localhost) with a matching RP ID.');
            default:
                return new Error(err.message || `Passkey error (${err.name}).`);
        }
    }
    if (err instanceof Error) {
        return err;
    }
    return new Error('Unexpected WebAuthn failure.');
}

function unwrapCreationOptions(
    optionsWrapper: CreationOptionsWrapper | WebAuthnCreationOptionsJSON
): WebAuthnCreationOptionsJSON {
    if ('publicKey' in optionsWrapper && optionsWrapper.publicKey) {
        return optionsWrapper.publicKey;
    }
    return optionsWrapper as WebAuthnCreationOptionsJSON;
}

function unwrapRequestOptions(
    optionsWrapper: RequestOptionsWrapper | WebAuthnRequestOptionsJSON
): WebAuthnRequestOptionsJSON {
    if ('publicKey' in optionsWrapper && optionsWrapper.publicKey) {
        return optionsWrapper.publicKey;
    }
    return optionsWrapper as WebAuthnRequestOptionsJSON;
}

export async function createPasskeyCredential(
    optionsWrapper: CreationOptionsWrapper | WebAuthnCreationOptionsJSON,
    signal?: AbortSignal
): Promise<{ credential: RegisterPublicKeyCredentialJSON; rpId?: string }> {
    if (!isWebAuthnSupported()) {
        throw new Error('Passkeys (WebAuthn) are not supported in this browser.');
    }

    const pubKey = unwrapCreationOptions(optionsWrapper);
    const residentKey: ResidentKeyRequirement =
        pubKey.authenticatorSelection?.residentKey === 'required' ||
        pubKey.authenticatorSelection?.residentKey === 'preferred'
            ? pubKey.authenticatorSelection.residentKey
            : 'required';
    const authenticatorSelection: AuthenticatorSelectionCriteria = {
        ...(pubKey.authenticatorSelection ?? {}),
        residentKey,
        requireResidentKey:
            residentKey === 'required'
                ? true
                : (pubKey.authenticatorSelection?.requireResidentKey ?? true),
    };
    const publicKey: PublicKeyCredentialCreationOptions = {
        rp: pubKey.rp,
        user: {
            id: base64urlToArrayBuffer(pubKey.user.id),
            name: pubKey.user.name,
            displayName: pubKey.user.displayName,
        },
        challenge: base64urlToArrayBuffer(pubKey.challenge),
        pubKeyCredParams: pubKey.pubKeyCredParams,
        timeout: pubKey.timeout,
        excludeCredentials: pubKey.excludeCredentials?.map((cred) => ({
            type: cred.type,
            id: base64urlToArrayBuffer(cred.id),
            transports: cred.transports,
        })),
        authenticatorSelection,
        attestation: pubKey.attestation,
        extensions: pubKey.extensions,
    };

    try {
        const credential = await navigator.credentials.create({
            publicKey,
            signal,
        });
        if (!credential || !(credential instanceof PublicKeyCredential)) {
            throw new Error('No passkey credential was returned by the authenticator.');
        }

        const response = credential.response as AuthenticatorAttestationResponse;
        const transports =
            typeof response.getTransports === 'function' ? response.getTransports() : [];

        return {
            rpId: pubKey.rp.id,
            credential: {
                id: credential.id,
                rawId: arrayBufferToBase64url(credential.rawId),
                type: credential.type,
                response: {
                    attestationObject: arrayBufferToBase64url(response.attestationObject),
                    clientDataJSON: arrayBufferToBase64url(response.clientDataJSON),
                    transports,
                },
                clientExtensionResults:
                    typeof credential.getClientExtensionResults === 'function'
                        ? credential.getClientExtensionResults()
                        : {},
            },
        };
    } catch (err) {
        throw mapWebAuthnDomError(err, 'create');
    }
}

export async function getPasskeyAssertion(
    optionsWrapper: RequestOptionsWrapper | WebAuthnRequestOptionsJSON,
    opts?: {
        signal?: AbortSignal;
        mediation?: CredentialMediationRequirement;
    }
): Promise<{ credential: PublicKeyCredentialJSON; rpId?: string }> {
    if (!isWebAuthnSupported()) {
        throw new Error('Passkeys (WebAuthn) are not supported in this browser.');
    }

    const pubKey = unwrapRequestOptions(optionsWrapper);
    const publicKey: PublicKeyCredentialRequestOptions = {
        challenge: base64urlToArrayBuffer(pubKey.challenge),
        timeout: pubKey.timeout,
        rpId: pubKey.rpId,
        allowCredentials: pubKey.allowCredentials?.map((cred) => ({
            type: cred.type,
            id: base64urlToArrayBuffer(cred.id),
            transports: cred.transports,
        })),
        userVerification: pubKey.userVerification,
        extensions: pubKey.extensions,
    };

    try {
        const credential = await navigator.credentials.get({
            publicKey,
            signal: opts?.signal,
            mediation: opts?.mediation,
        });
        if (!credential || !(credential instanceof PublicKeyCredential)) {
            throw new Error('No passkey assertion was returned by the authenticator.');
        }

        const response = credential.response as AuthenticatorAssertionResponse;
        return {
            rpId: pubKey.rpId,
            credential: {
                id: credential.id,
                rawId: arrayBufferToBase64url(credential.rawId),
                type: credential.type,
                response: {
                    authenticatorData: arrayBufferToBase64url(response.authenticatorData),
                    clientDataJSON: arrayBufferToBase64url(response.clientDataJSON),
                    signature: arrayBufferToBase64url(response.signature),
                    userHandle: response.userHandle
                        ? arrayBufferToBase64url(response.userHandle)
                        : null,
                },
                clientExtensionResults:
                    typeof credential.getClientExtensionResults === 'function'
                        ? credential.getClientExtensionResults()
                        : {},
            },
        };
    } catch (err) {
        throw mapWebAuthnDomError(err, 'get');
    }
}

interface PublicKeyCredentialWithSignal {
    signalUnknownCredential?: (options: { rpId: string; credentialId: string }) => Promise<void>;
}

export async function signalUnknownPasskeyCredential(
    rpId: string | undefined,
    credentialId: string
): Promise<void> {
    if (!rpId || !credentialId || typeof window === 'undefined' || !window.PublicKeyCredential) {
        return;
    }
    const pkc = window.PublicKeyCredential as unknown as PublicKeyCredentialWithSignal;
    if (typeof pkc.signalUnknownCredential !== 'function') {
        return;
    }
    try {
        await pkc.signalUnknownCredential({
            rpId,
            credentialId,
        });
    } catch (err) {
        console.warn('WebAuthn signalUnknownCredential warning:', err);
    }
}
