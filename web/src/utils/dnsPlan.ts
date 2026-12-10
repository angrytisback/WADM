import type { PlanItemView } from '../api/dns';

/** One plain-language sentence for a planned record. */
export function describeItem(item: PlanItemView): string {
    const { type, name, content } = item.desired;
    const text = content.replace(/^"|"$/g, '');
    switch (type) {
        case 'A':
        case 'AAAA':
            return `${name} will point to ${content}`;
        case 'CNAME':
            return `${name} will be an alias of ${content}`;
        case 'MX':
            return `Mail for ${name} will be delivered to ${content}`;
        case 'SRV':
            return `Mail apps will find the server for ${name} automatically`;
        case 'TXT':
            if (text.toLowerCase().startsWith('v=spf1')) {
                return `${name} will declare which servers may send its mail (SPF)`;
            }
            if (text.toLowerCase().startsWith('v=dmarc1')) {
                return `Receivers will be told how to treat unauthenticated mail from ${name} (DMARC)`;
            }
            if (name.includes('._domainkey.')) {
                return `Mail sent from your domain will be signed so it can be verified (DKIM)`;
            }
            return `A text record will be added at ${name}`;
        default:
            return `${type} record at ${name}`;
    }
}
