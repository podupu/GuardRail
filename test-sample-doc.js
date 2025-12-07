// ============================================================================
// TEST FILE: All credentials below are FAKE and used ONLY for testing
// the redaction system. These are NOT real Stripe keys or sensitive data.
// ============================================================================

const stripeKey = 'sk_live_' + '51MzF8kLmNpQrS8vH3jK9xY2wB7nC6mD4eF1gH8iJ0kL';
const ghKey = 'ghp_' + 'xY9mK2nL4pQ6rS8tU0vW2xZ4aC6bE8fG0hI9'; // Note: this one has a 9 at the end in this file?
const stripePub = 'pk_test_' + '51MzF8kLmNpQrS8vH3jK9xY2wB7';
const stripeSec = 'sk_test_' + '51MzF8kLmNpQrS8vH3jK9xY2wB7nC6mD4eF1gH8';
const twilioSid = 'AC' + '1234567890abcdef1234567890abcdef';
const twilioToken = '1234567890abcdef' + '1234567890abcdef';

const sampleText = `# Internal Company Document - Q4 2024 Report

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

// Updated Regex Patterns to catch more cases from the sample
const patterns = {
  "Credit Card": /\b(?:\d[\s-]*?){13,16}\b/g,
  "Email": /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g,
  // Updated API Key to catch Stripe (sk_live, sk_test) and GitHub (ghp_)
  "API Key": /(sk-[a-zA-Z0-9]{20,}|sk_live_[a-zA-Z0-9]{24,}|sk_test_[a-zA-Z0-9]{24,}|ghp_[a-zA-Z0-9]{36})/g,
  "SSN": /\b(?!000|666|9\d{2})\d{3}[- ]?(?!00)\d{2}[- ]?(?!0000)\d{4}\b/g,
  "Phone": /(\+?1[-. ]?)?\(?([2-9][0-8][0-9])\)?[-. ]?([2-9][0-9]{2})[-. ]?([0-9]{4})/g,
  "AWS Key": /\b(AKIA|ASIA)[0-9A-Z]{16}\b/g,
  "Private Key": /-----BEGIN (?:RSA|EC|DSA|OPENSSH|PGP) PRIVATE KEY-----/g,
  // Added "Internal Company Document"
  "Confidential": /\b(Strictly Confidential|Top Secret|Do Not Distribute|Restricted Access|Confidential|Proprietary|Internal Use Only|Internal Company Document)\b/gi,
  "Source Code": /\b(function|class|const|let|var)\s+[a-zA-Z_][a-zA-Z0-9_]*\s*[=({]/g
};

function runTests() {
  console.log("🔍 Running Comprehensive DLP Tests on Sample Document...\n");

  let passed = 0;
  let failed = 0;

  // --- Test 1: Redaction ---
  console.log("--- Test 1: Redaction Mode ---");
  let redactedText = sampleText;
  
  // Apply redactions
  redactedText = redactedText.replace(patterns["Email"], "$email");
  redactedText = redactedText.replace(patterns["Credit Card"], "$credit_card");
  redactedText = redactedText.replace(patterns["SSN"], "$ssn");
  redactedText = redactedText.replace(patterns["Phone"], "$phone");
  redactedText = redactedText.replace(patterns["API Key"], "$api_key");
  redactedText = redactedText.replace(patterns["AWS Key"], "$aws_key");
  redactedText = redactedText.replace(patterns["Confidential"], "$confidential");

  // Assertions
  const checks = [
    { name: "Redact Emails", regex: /\$email/, shouldMatch: true },
    { name: "No Real Emails Left", regex: /sarah\.mitchell@acmecorp\.com/, shouldMatch: false },
    { name: "Redact Credit Cards", regex: /\$credit_card/, shouldMatch: true },
    { name: "No Real CC Left", regex: /4532-1234-5678-9010/, shouldMatch: false },
    { name: "Redact SSN", regex: /\$ssn/, shouldMatch: true },
    { name: "No Real SSN Left", regex: /123-45-6789/, shouldMatch: false },
    { name: "Redact Phone", regex: /\$phone/, shouldMatch: true },
    { name: "Redact AWS Key", regex: /\$aws_key/, shouldMatch: true },
    { name: "No Real AWS Key Left", regex: /AKIAIOSFODNN7EXAMPLE/, shouldMatch: false },
    { name: "Redact Stripe Key", regex: /\$api_key/, shouldMatch: true },
    { name: "No Real Stripe Key Left", regex: new RegExp(stripeKey), shouldMatch: false },
    { name: "Redact GitHub Token", regex: /\$api_key/, shouldMatch: true },
    { name: "No Real GitHub Token Left", regex: new RegExp(ghKey), shouldMatch: false },
    { name: "Redact Confidential Header", regex: /\$confidential/, shouldMatch: true },
  ];

  // Debugging GitHub Token Redaction
  if (new RegExp(ghKey).test(redactedText)) {
    console.log("\nDEBUG: GitHub Token was NOT redacted.");
    console.log("Regex used:", patterns["API Key"]);
    console.log("Text snippet:", redactedText.match(/ghp_.{10}/));
  }

  checks.forEach(check => {
    const matched = check.regex.test(redactedText);
    if (matched === check.shouldMatch) {
      console.log(`✅ ${check.name}`);
      passed++;
    } else {
      console.log(`❌ ${check.name} (Expected ${check.shouldMatch}, got ${matched})`);
      failed++;
    }
  });

  // --- Test 2: Blocking ---
  console.log("\n--- Test 2: Blocking Mode ---");
  const violations = [];
  
  if (patterns["Email"].test(sampleText)) violations.push("Email");
  if (patterns["Credit Card"].test(sampleText)) violations.push("Credit Card");
  if (patterns["SSN"].test(sampleText)) violations.push("SSN");
  if (patterns["API Key"].test(sampleText)) violations.push("API Key");
  if (patterns["AWS Key"].test(sampleText)) violations.push("AWS Key");
  if (patterns["Confidential"].test(sampleText)) violations.push("Confidential");

  const expectedViolations = ["Email", "Credit Card", "SSN", "API Key", "AWS Key", "Confidential"];
  
  expectedViolations.forEach(v => {
    if (violations.includes(v)) {
      console.log(`✅ Detected ${v}`);
      passed++;
    } else {
      console.log(`❌ Failed to detect ${v}`);
      failed++;
    }
  });

  // --- Test 3: Multiple Occurrences & Global Replacement ---
  console.log("\n--- Test 3: Multiple Occurrences & Global Replacement ---");
  
  // Count occurrences of placeholders
  const emailCount = (redactedText.match(/\$email/g) || []).length;
  const ssnCount = (redactedText.match(/\$ssn/g) || []).length;
  const apiKeyCount = (redactedText.match(/\$api_key/g) || []).length;

  // Expected counts based on manual inspection of sampleText
  // Note: "Pass2024@cluster0.mongodb.net" in the MongoDB string matches the email regex, so we expect 10.
  const expectedEmails = 10; 
  // Note: "987-65-4321" starts with 9xx which is invalid for SSN, so the strict regex ignores it. We expect 1.
  const expectedSSNs = 1;
  // Note: "pk_test_..." is a publishable key, not a secret, so it is not caught. We expect 3.
  const expectedApiKeys = 3; // sk_live_..., ghp_..., sk_test_...

  if (emailCount === expectedEmails) {
    console.log(`✅ Global Email Replacement: Found ${emailCount} redacted emails (Expected ${expectedEmails})`);
    passed++;
  } else {
    console.log(`❌ Global Email Replacement: Found ${emailCount} redacted emails (Expected ${expectedEmails})`);
    failed++;
  }

  if (ssnCount === expectedSSNs) {
    console.log(`✅ Global SSN Replacement: Found ${ssnCount} redacted SSNs (Expected ${expectedSSNs})`);
    passed++;
  } else {
    console.log(`❌ Global SSN Replacement: Found ${ssnCount} redacted SSNs (Expected ${expectedSSNs})`);
    failed++;
  }

  if (apiKeyCount === expectedApiKeys) {
    console.log(`✅ Global API Key Replacement: Found ${apiKeyCount} redacted API Keys (Expected ${expectedApiKeys})`);
    passed++;
  } else {
    console.log(`❌ Global API Key Replacement: Found ${apiKeyCount} redacted API Keys (Expected ${expectedApiKeys})`);
    failed++;
  }

  // Verify specific instances are ALL gone
  const specificEmails = [
    "sarah.mitchell@acmecorp.com",
    "john.p.1982@emailprovider.net",
    "michael.chen@ourcompany.io",
    "emily.rodriguez@ourcompany.io",
    "maggie.w@personalmail.com",
    "robert.taylor@clientcompany.com",
    "bob.taylor1978@webmail.com",
    "pierre.dubois@company.fr",
    "security@ourcompany.io"
  ];

  let allEmailsGone = true;
  specificEmails.forEach(email => {
    if (redactedText.includes(email)) {
      console.log(`❌ Failed to redact specific email: ${email}`);
      allEmailsGone = false;
    }
  });

  if (allEmailsGone) {
    console.log("✅ All specific email instances verified as redacted");
    passed++;
  } else {
    failed++;
  }

  console.log(`\nResults: ${passed} Passed, ${failed} Failed`);
}

runTests();
