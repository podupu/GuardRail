// ============================================================================
// TEST FILE: All credentials below are FAKE and used ONLY for testing
// the redaction system. These are NOT real Stripe keys or sensitive data.
// ============================================================================

const stripeKey = 'sk_live_' + '51MzF8kLmNpQrS8vH3jK9xY2wB7nC6mD4eF1gH8iJ0kL';
const ghKey = 'ghp_' + 'xY9mK2nL4pQ6rS8tU0vW2xZ4aC6bE8fG0hI';
const stripePub = 'pk_test_' + '51MzF8kLmNpQrS8vH3jK9xY2wB7';
const stripeSec = 'sk_test_' + '51MzF8kLmNpQrS8vH3jK9xY2wB7nC6mD4eF1gH8';
const twilioSid = 'AC' + '1234567890abcdef1234567890abcdef';
const twilioToken = '1234567890abcdef' + '1234567890abcdef';

const text = `# Internal Company Document - Q4 2024 Report

## Executive Summary

This quarter has shown significant growth across all departments. Our customer acquisition strategy has proven effective, with a 34% increase in new signups compared to Q3. The engineering team successfully deployed the new authentication system, which has reduced unauthorized access attempts by 67%.

## Customer Data Analysis

Our top performing customer segment remains enterprise clients. For example, Sarah Mitchell from Acme Corporation (sarah.mitchell@acmecorp.com) has been instrumental in providing feedback. Her account ID #ACC-8472-2039 shows consistent usage patterns with 2,847 API calls last month.

We've also seen strong engagement from mid-market customers. John Peterson, whose personal email is john.p.1982@emailprovider.net, contacted support regarding invoice #INV-2024-09-1547. His credit card ending in 4532 was successfully charged $2,499.00 for the annual subscription.

## Security Incidents

In October, we detected suspicious login attempts from IP address 192.168.45.223. The security team traced this back to employee credentials that may have been compromised. The affected account belonged to Michael Chen (employee ID: EMP-5849), whose work email michael.chen@ourcompany.io was flagged in our monitoring system.

## Database Access Credentials

The development team requires access to the staging environment. Current credentials are as follows:
- Database Host: db-staging.internal.company.com
- Username: admin_user_2024
- Password: P@ssw0rd!Staging#2024
- API Key: ${stripeKey}

For production access, please contact the DevOps team. Never share the production API secret: ${ghKey}.

## Financial Information

Revenue breakdown by region shows North America leading with $4.2M in ARR. Our largest client, Johnson & Associates LLC, pays via ACH using bank account ***-***-4729 at Wells Fargo (routing number 121000248).

The company's AWS billing has increased due to infrastructure expansion. Our AWS Access Key ID AKIAIOSFODNN7EXAMPLE should be rotated quarterly according to policy. The corresponding secret access key is wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY.

## Employee Information

New hires this quarter include:
- Emily Rodriguez (SSN: 123-45-6789) - Software Engineer - emily.rodriguez@ourcompany.io
- David Kim (SSN: 987-65-4321) - Product Manager - Phone: +1-555-0123-4567
- Lisa Zhang - Data Analyst - Personal phone: (555) 987-6543

HR records indicate Emily's date of birth is 03/15/1994, and her home address is 742 Evergreen Terrace, Springfield, IL 62701.

## API Integration Details

Third-party integrations require secure token management. Our Stripe integration uses the following:
- Publishable Key: ${stripePub}
- Secret Key: ${stripeSec}

The Twilio service for SMS notifications uses Account SID ${twilioSid} with Auth Token ${twilioToken}.

## Customer Support Tickets

Recent support inquiries include sensitive information:

**Ticket #85942**: User reported unauthorized charges. Customer Margaret Wilson (maggie.w@personalmail.com) stated her payment method was charged without consent. Her account shows billing to credit card 4532-1234-5678-9010, expiry 12/26, CVV 847.

**Ticket #85943**: Password reset request from robert.taylor@clientcompany.com. His security question answer was "Fluffy" (childhood pet name) and backup email is bob.taylor1978@webmail.com.

## Network Infrastructure

Our production environment spans multiple data centers:
- Primary DC: 10.0.0.0/16 network range
- DR Site: 172.16.0.0/12 network range
- VPN Gateway: vpn.company.internal (52.124.223.187)
- Admin Panel: https://admin.ourplatform.com (Basic Auth: admin:C0mpl3x!P@ss2024)

The MongoDB connection string for analytics is: mongodb://analytics_user:Analyticsdb#Pass2024@cluster0.mongodb.net/production_analytics

## Compliance Notes

GDPR requests this quarter: 23 deletion requests, 45 data export requests. Notably, customer Pierre Dubois (pierre.dubois@company.fr) from France exercised his right to be forgotten. His personal data including passport number N12345678 and IBAN FR7612345678901234567890123 has been scheduled for deletion.

## Conclusion

The quarter showed strong performance across metrics. We must continue to prioritize security and privacy as we scale. All credentials mentioned in this document should be rotated immediately if exposed. For questions, contact the security team at security@ourcompany.io or call the incident hotline at 1-800-555-SECURE.`;

const patterns = {
    "IBAN": /\b[A-Z]{2}[0-9]{2}[a-zA-Z0-9]{4,30}\b/g,
    "Credit Card": /\b(?:\d[\s-]*?){13,16}\b/g,
    "Email": /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g,
    "API Key": /(sk-[a-zA-Z0-9]{20,}|sk_live_[a-zA-Z0-9]{24,}|sk_test_[a-zA-Z0-9]{24,}|pk_live_[a-zA-Z0-9]{24,}|pk_test_[a-zA-Z0-9]{24,}|ghp_[a-zA-Z0-9]{30,40})/g,
    "SSN": /\b\d{3}[- ]?\d{2}[- ]?\d{4}\b/g,
    "Phone": /(\+?1[-. ]?)?\(?([0-9]{3})\)?[-. ]?([0-9]{3})[-. ]?([0-9]{4})/g,
    "AWS Key": /\b(AKIA|ASIA)[0-9A-Z]{16}\b/g,
    "Twilio": /\bAC[a-f0-9]{32}\b/g,
    "Private Key": /-----BEGIN (?:RSA|EC|DSA|OPENSSH|PGP) PRIVATE KEY-----/g,
    "Confidential": /\b(Strictly Confidential|Top Secret|Do Not Distribute|Restricted Access|Confidential|Proprietary|Internal Use Only|Internal Company Document)\b/gi,
    "Source Code": /\b(function|class|const|let|var)\s+[a-zA-Z_][a-zA-Z0-9_]*\s*[=({]/g,
    // Demographic
    "Date of Birth": /\b(0[1-9]|1[0-2])[-/](0[1-9]|[12][0-9]|3[01])[-/](19|20)\d\d\b/g,
    // Digital Identifiers
    "IPv4": /\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b/g,
    "IPv6": /\b([0-9a-fA-F]{1,4}:){7,7}[0-9a-fA-F]{1,4}\b/g,
    "MAC Address": /\b([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})\b/g,
    "IMEI": /\b\d{15}\b/g,
    // New Additions
    "Passport": /\b[A-Z][0-9]{8}\b/g,
    "Address": /\d+\s[A-Za-z0-9\s]+,\s[A-Za-z\s]+,\s[A-Z]{2}\s\d{5}/g,
    "Database Host": /\b(?:db|database|host)[-a-zA-Z0-9]*\.[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g,
    "Password": /(?:Password|Passwd|Pwd|Secret|Auth):\s*([^\s]+)/gi,
    "Username": /(?:Username|User|Login):\s*([^\s]+)/gi,
    "Generic Secret": /(?:Auth Token|Secret Key|Access Key|Session ID):\s*([^\s]+)/gi
};

let redactedText = text;
let report = [];

for (const [key, pattern] of Object.entries(patterns)) {
    let match;
    // Reset lastIndex for global regexes just in case
    pattern.lastIndex = 0;
    
    // We need to handle the replacement carefully to track what was found
    // Using replace with a callback function
    redactedText = redactedText.replace(pattern, (match) => {
        report.push({ type: key, value: match });
        if (key === "Password" || key === "Username") {
             // These regexes capture the value in a group, but the match is the whole string "Password: foo"
             // We want to redact just the value or the whole thing? 
             // The current logic in content.tsx replaces the WHOLE match with "Password: $REDACTED"
             // So if match is "Password: 123", it becomes "Password: $REDACTED"
             return `${key}: [REDACTED]`;
        }
        return `[${key.toUpperCase()}_REDACTED]`;
    });
}

console.log("--- REDACTED TEXT ---");
console.log(redactedText);
console.log("\n--- REDACTION REPORT ---");
console.log(JSON.stringify(report, null, 2));
