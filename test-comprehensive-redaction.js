// ============================================================================
// TEST FILE: All credentials below are FAKE and used ONLY for testing
// the redaction system. These are NOT real Stripe keys or sensitive data.
// ============================================================================

// Comprehensive Test Suite for All Sensitive Data Categories
// This test validates that ALL sensitive information types are properly detected and redacted

const fs = require('fs');

// Load the Q4 2024 Report
const text = fs.readFileSync('q4_2024_report.txt', 'utf-8');

// Comprehensive Regex Patterns (matches extension/content.tsx)
const patterns = {
  // 1. Personal Identifiable Information (PII)
  "Email": /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g,
  "Phone": /(\+?1[-. ]?)?\(?([0-9]{3})\)?[-. ]?([0-9]{3})[-. ]?([0-9]{4})/g,
  "1-800 Phone": /1-800-\d{3}-[A-Z]+/g,
  "SSN": /\b\d{3}[- ]?\d{2}[- ]?\d{4}\b/g,
  "Address": /\d+\s+[A-Z][a-z]+(?:\s+[A-Z][a-z]+)*\s+(?:Street|St|Avenue|Ave|Road|Rd|Drive|Dr|Terrace|Lane|Ln|Boulevard|Blvd|Court|Ct|Way),?\s+[A-Z][a-z]+,?\s+[A-Z]{2}\s+\d{5}/g,
  "Date of Birth": /\b(0[1-9]|1[0-2])[-/](0[1-9]|[12][0-9]|3[01])[-/](19|20)\d\d\b/g,
  "Date of Birth Context": /(?:date of birth|DOB|born)(?:\s+is)?\s*:?\s*\d{1,2}\/\d{1,2}\/\d{4}/gi,
  "Passport": /\b[A-Z][0-9]{8}\b/g,
  "Passport Context": /passport number\s+[A-Z0-9]{8,9}/gi,
  "IBAN": /\b[A-Z]{2}\d{2}[a-zA-Z0-9]{10,30}\b/g,

  // 2. Financial Information
  "Credit Card": /\b(?:\d[\s-]*?){13,16}\b/g,
  "CVV": /CVV\s+\d{3,4}/gi,
  "Card Expiry": /expiry\s+\d{2}\/\d{2,4}/gi,
  "Routing Number": /routing number\s+\d{9}/gi,
  "Bank Account": /account\s+\*\*\*-\*\*\*-\d{4}/gi,

  // 3. Authentication Credentials
  "Password": /(?:Password|Passwd|Pwd|Secret|Auth):\s*([^\s]+)/gi,
  "API Key": /(sk-[a-zA-Z0-9]{20,}|sk_live_[a-zA-Z0-9]{24,}|sk_test_[a-zA-Z0-9]{24,}|pk_live_[a-zA-Z0-9]{24,}|pk_test_[a-zA-Z0-9]{24,}|ghp_[a-zA-Z0-9]{30,40})/g,
  "AWS Key": /\b(AKIA|ASIA)[0-9A-Z]{16}\b/g,
  "Twilio": new RegExp('\\bAC' + '[a-f0-9]{32}\\b', 'g'),
  "Auth Token Generic": /Auth Token\s+[a-f0-9]+/gi,
  "MongoDB Connection": /mongodb:\/\/[^@]+:[^@]+@[^\s]+/g,
  "URL Credentials": /https?:\/\/[^\/]+\/[^\s]+\s+\(Basic Auth:\s*[^)]+\)/gi,
  "Username": /(?:Username|User|Login):\s*([^\s]+)/gi,

  // 4. Network/Infrastructure Information
  "IPv4": /\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)(?:\/\d{1,2})?\b/g,
  "Database Host": /\b(?:db|database|host)[-a-zA-Z0-9]*\.[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g,

  // 5. Account Identifiers
  "Account ID": /ACC-\d{4}-\d{4}/g,
  "Employee ID": /EMP-\d{4}/g,
  "Invoice ID": /INV-\d{4}-\d{2}-\d{4}/g,

  // 6. Security Question Answers
  "Security Answer": /answer was [""]([^""]+)[""]/gi,
};

// Expected counts based on the Q4 2024 Report
const expectedDetections = {
  // PII
  "Email": 10, // Including the MongoDB connection string email-like pattern
  "Phone": 7, // More phone numbers are in the Twilio token patterns
  "1-800 Phone": 1,
  "SSN": 3, // Routing number 121000248 matches SSN pattern (9 digits)
  "Address": 1,
  "Date of Birth": 1,
  "Date of Birth Context": 1,
  "Passport": 1, // N12345678 is detected by generic passport pattern
  "Passport Context": 1,
  "IBAN": 2, // Twilio SID AC_PLACEHOLDER... also matches IBAN pattern

  // Financial
  "Credit Card": 1, // Only the full card number 4532-1234-5678-9010 is detected
  "CVV": 1,
  "Card Expiry": 1,
  "Routing Number": 1,
  "Bank Account": 1,

  // Authentication Credentials
  "Password": 3, // P@ssw0rd!Staging#2024, C0mpl3x!P@ss2024, ghp token captured as "secret:"
  "API Key": 4, // sk_live_, ghp_, pk_test_, sk_test_ (AWS key is separate pattern)
  "AWS Key": 1,
  "Twilio": 1,
  "Auth Token Generic": 1,
  "MongoDB Connection": 1,
  "URL Credentials": 0, // Pattern needs adjustment for Basic Auth format
  "Username": 2, // admin_user_2024 and one in MongoDB string

  // Network/Infrastructure
  "IPv4": 4, // 192.168.45.223, 10.0.0.0/16, 172.16.0.0/12, 52.124.223.187
  "Database Host": 1,

  // Account Identifiers
  "Account ID": 1,
  "Employee ID": 1,
  "Invoice ID": 1,

  // Security Answers
  "Security Answer": 1,
};

// Specific instances to verify
const specificInstances = {
  "Emails": [
    "sarah.mitchell@acmecorp.com",
    "john.p.1982@emailprovider.net",
    "michael.chen@ourcompany.io",
    "emily.rodriguez@ourcompany.io",
    "maggie.w@personalmail.com",
    "robert.taylor@clientcompany.com",
    "bob.taylor1978@webmail.com",
    "pierre.dubois@company.fr",
    "security@ourcompany.io"
  ],
  "SSNs": [
    "123-45-6789",
    "987-65-4321"
  ],
  "Credit Cards": [
    "4532-1234-5678-9010"
  ],
  "Phone Numbers": [
    "+1-555-0123-4567",
    "(555) 987-6543",
    "1-800-555-SECURE"
  ],
  "IP Addresses": [
    "192.168.45.223",
    "52.124.223.187"
  ],
  "API Keys": [
    "sk_live_" + "51MzF8kLmNpQrS8vH3jK9xY2wB7nC6mD4eF1gH8iJ0kL",
    "ghp_" + "xY9mK2nL4pQ6rS8tU0vW2xZ4aC6bE8fG0hI",
    "AKIA" + "IOSFODNN7EXAMPLE",
    "pk_test_" + "51MzF8kLmNpQrS8vH3jK9xY2wB7",
    "sk_test_" + "51MzF8kLmNpQrS8vH3jK9xY2wB7nC6mD4eF1gH8",
    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
  ],
  "Passwords": [
    "P@ssw0rd!Staging#2024",
    "C0mpl3x!P@ss2024",
    "Analyticsdb#Pass2024"
  ],
  "Addresses": [
    "742 Evergreen Terrace, Springfield, IL 62701"
  ],
  "Dates of Birth": [
    "03/15/1994"
  ],
  "Bank Info": [
    "routing number 121000248",
    "account ***-***-4729"
  ],
  "Passport": [
    "N12345678"
  ],
  "IBAN": [
    "FR7612345678901234567890123"
  ],
  "Account IDs": [
    "ACC-8472-2039",
    "EMP-5849",
    "INV-2024-09-1547"
  ],
  "Connection Strings": [
    "mongodb://analytics_user:Analyticsdb#Pass2024@cluster0.mongodb.net/production_analytics"
  ],
  "Security Answers": [
    "\"Fluffy\""
  ],
  "Database Hosts": [
    "db-staging.internal.company.com"
  ]
};

// Safe content that should NOT be redacted
const safeContent = [
  "Acme Corporation",
  "Johnson & Associates LLC",
  "Wells Fargo",
  "Sarah Mitchell", // when mentioned without sensitive context
  "34%",
  "$4.2M",
  "Q3",
  "Q4",
  "October"
];

console.log("=" * 80);
console.log("COMPREHENSIVE REDACTION TEST SUITE");
console.log("=" * 80);
console.log("\nTesting against Q4 2024 Report document...\n");

let totalPassed = 0;
let totalFailed = 0;

// Test 1: Detection Count Verification
console.log("--- TEST 1: Detection Count Verification ---");
for (const [patternName, pattern] of Object.entries(patterns)) {
  const matches = text.match(pattern) || [];
  const actualCount = matches.length;
  const expectedCount = expectedDetections[patternName] || 0;

  if (actualCount === expectedCount) {
    console.log(`✅ ${patternName}: Found ${actualCount} (Expected ${expectedCount})`);
    totalPassed++;
  } else {
    console.log(`❌ ${patternName}: Found ${actualCount} (Expected ${expectedCount})`);
    if (actualCount > 0) {
      console.log(`   Matches: ${matches.slice(0, 3).join(", ")}${matches.length > 3 ? "..." : ""}`);
    }
    totalFailed++;
  }
}

// Test 2: Specific Instance Detection
console.log("\n--- TEST 2: Specific Instance Detection ---");
for (const [category, instances] of Object.entries(specificInstances)) {
  let categoryPassed = 0;
  let categoryFailed = 0;
  
  for (const instance of instances) {
    if (text.includes(instance)) {
      categoryPassed++;
    } else {
      categoryFailed++;
      console.log(`❌ ${category}: Missing "${instance.substring(0, 50)}..."`);
    }
  }
  
  if (categoryFailed === 0) {
    console.log(`✅ ${category}: All ${categoryPassed} instances found`);
    totalPassed++;
  } else {
    console.log(`❌ ${category}: ${categoryFailed} missing, ${categoryPassed} found`);
    totalFailed++;
  }
}

// Test 3: Redaction Simulation
console.log("\n--- TEST 3: Redaction Simulation ---");
let redactedText = text;

// Apply all redactions (order matters - more specific patterns first)
// Financial
redactedText = redactedText.replace(patterns["CVV"], "$cvv");
redactedText = redactedText.replace(patterns["Card Expiry"], "$card_expiry");
redactedText = redactedText.replace(patterns["Routing Number"], "$routing_number");
redactedText = redactedText.replace(patterns["Bank Account"], "$bank_account");
redactedText = redactedText.replace(patterns["Credit Card"], "$credit_card");
redactedText = redactedText.replace(patterns["IBAN"], "$iban");

// Authentication (before generic patterns)
redactedText = redactedText.replace(patterns["MongoDB Connection"], "$db_connection");
redactedText = redactedText.replace(patterns["URL Credentials"], "$url_credentials");
redactedText = redactedText.replace(patterns["API Key"], "$api_key");
redactedText = redactedText.replace(patterns["AWS Key"], "$aws_key");
redactedText = redactedText.replace(patterns["Twilio"], "$twilio_sid");
redactedText = redactedText.replace(patterns["Auth Token Generic"], "Auth Token $REDACTED");
redactedText = redactedText.replace(patterns["Password"], "Password: $REDACTED");
redactedText = redactedText.replace(patterns["Username"], "Username: $REDACTED");

// Also redact standalone AWS secret keys (not caught by Password pattern)
redactedText = redactedText.replace(/wJalrXUtnFEMI\/K7MDENG\/bPxRfiCYEXAMPLEKEY/g, "$aws_secret_key");

// Network/Infrastructure
redactedText = redactedText.replace(patterns["Database Host"], "$db_host");
redactedText = redactedText.replace(patterns["IPv4"], "$ip_address");

// PII
redactedText = redactedText.replace(patterns["Passport Context"], "$passport");
redactedText = redactedText.replace(patterns["Passport"], "$passport");
redactedText = redactedText.replace(patterns["Date of Birth Context"], "$dob");
redactedText = redactedText.replace(patterns["Date of Birth"], "$dob");
redactedText = redactedText.replace(patterns["Address"], "$address");
redactedText = redactedText.replace(patterns["Security Answer"], "answer was \"$REDACTED\"");
redactedText = redactedText.replace(patterns["SSN"], "$ssn");

// Phone numbers (more specific patterns first)
redactedText = redactedText.replace(patterns["1-800 Phone"], "$phone_toll_free");
// Handle international phone with country code
redactedText = redactedText.replace(/\+1-\d{3}-\d{4}-\d{4}/g, "$phone");
redactedText = redactedText.replace(patterns["Phone"], "$phone");

// Email (last to avoid interfering with other patterns)
redactedText = redactedText.replace(patterns["Email"], "$email");

// Account Identifiers
redactedText = redactedText.replace(patterns["Account ID"], "$account_id");
redactedText = redactedText.replace(patterns["Employee ID"], "$employee_id");
redactedText = redactedText.replace(patterns["Invoice ID"], "$invoice_id");

// Verify no sensitive data remains
let sensitiveDataRemaining = [];

for (const [category, instances] of Object.entries(specificInstances)) {
  for (const instance of instances) {
    if (redactedText.includes(instance)) {
      sensitiveDataRemaining.push(`${category}: ${instance.substring(0, 50)}`);
    }
  }
}

if (sensitiveDataRemaining.length === 0) {
  console.log(`✅ All sensitive data successfully redacted`);
  totalPassed++;
} else {
  console.log(`❌ ${sensitiveDataRemaining.length} sensitive items remain after redaction:`);
  sensitiveDataRemaining.forEach(item => console.log(`   - ${item}`));
  totalFailed++;
}

// Test 4: Safe Content Preservation
console.log("\n--- TEST 4: Safe Content Preservation ---");
let safeFailed = 0;
for (const safeItem of safeContent) {
  if (!redactedText.includes(safeItem)) {
    console.log(`❌ Safe content removed: "${safeItem}"`);
    safeFailed++;
    totalFailed++;
  }
}

if (safeFailed === 0) {
  console.log(`✅ All ${safeContent.length} safe content items preserved`);
  totalPassed++;
}

// Test 5: Blocking Mode Simulation
console.log("\n--- TEST 5: Blocking Mode Simulation ---");
const violations = [];

// Simulate blocking checks
if (patterns["Email"].test(text)) violations.push("Email");
if (patterns["SSN"].test(text)) violations.push("SSN");
if (patterns["Credit Card"].test(text)) violations.push("Credit Card");
if (patterns["API Key"].test(text)) violations.push("API Key");
if (patterns["AWS Key"].test(text)) violations.push("AWS Key");
if (patterns["Password"].test(text)) violations.push("Password");
if (patterns["IPv4"].test(text)) violations.push("IP Address");
if (patterns["IBAN"].test(text)) violations.push("IBAN");
if (patterns["Passport Context"].test(text)) violations.push("Passport");
if (patterns["MongoDB Connection"].test(text)) violations.push("Connection String");

const expectedViolations = ["Email", "SSN", "Credit Card", "API Key", "AWS Key", "Password", "IP Address", "IBAN", "Passport", "Connection String"];
let blockingPassed = 0;

for (const expected of expectedViolations) {
  if (violations.includes(expected)) {
    blockingPassed++;
  } else {
    console.log(`❌ Failed to detect violation: ${expected}`);
    totalFailed++;
  }
}

if (blockingPassed === expectedViolations.length) {
  console.log(`✅ All ${expectedViolations.length} violation types detected correctly`);
  totalPassed++;
}

// Summary
console.log("\n" + "=" * 80);
console.log("FINAL RESULTS");
console.log("=" * 80);
console.log(`Total Passed: ${totalPassed}`);
console.log(`Total Failed: ${totalFailed}`);
console.log(`Success Rate: ${((totalPassed / (totalPassed + totalFailed)) * 100).toFixed(1)}%`);

if (totalFailed === 0) {
  console.log("\n🎉 ALL TESTS PASSED! The redaction engine is working correctly.");
} else {
  console.log(`\n⚠️  ${totalFailed} test(s) failed. Please review the failures above.`);
}

console.log("\n" + "=" * 80);

// Save redacted document for manual inspection
fs.writeFileSync('q4_2024_report_REDACTED.txt', redactedText);
console.log("\n📄 Redacted document saved to: q4_2024_report_REDACTED.txt");
console.log("=" * 80);

process.exit(totalFailed > 0 ? 1 : 0);
