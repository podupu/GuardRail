
// Regex Patterns from extension/content.tsx
const patterns = {
  "Credit Card": /\b(?:\d[\s-]*?){13,16}\b/,
  "Email": /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/,
  "API Key": /sk-[a-zA-Z0-9]{20,}/,
  "SSN": /\b(?!000|666|9\d{2})\d{3}[- ]?(?!00)\d{2}[- ]?(?!0000)\d{4}\b/,
  "Phone": /(?:^|\s)(?:\+?1[-. ]?)?\(?([2-9][0-8][0-9])\)?[-. ]?([2-9][0-9]{2})[-. ]?([0-9]{4})\b/,
  "AWS Key": /\b(AKIA|ASIA)[0-9A-Z]{16}\b/,
  "Private Key": /-----BEGIN (?:RSA|EC|DSA|OPENSSH|PGP) PRIVATE KEY-----/,
  "Confidential": /\b(Strictly Confidential|Top Secret|Do Not Distribute|Restricted Access|Confidential|Proprietary|Internal Use Only)\b/i,
  "Source Code": /\b(function|class|const|let|var)\s+[a-zA-Z_][a-zA-Z0-9_]*\s*[=({]/
}

const testCases = [
  // --- PII Tests ---
  { 
    text: "My SSN is 123-45-6789", 
    expected: "SSN",
    desc: "Valid SSN with dashes"
  },
  { 
    text: "SSN: 123 45 6789", 
    expected: "SSN",
    desc: "Valid SSN with spaces"
  },
  { 
    text: "Invalid SSN 000-12-3456", 
    expected: null,
    desc: "Invalid SSN (starts with 000)"
  },
  { 
    text: "Call me at (555) 555-0199", 
    expected: "Phone",
    desc: "Valid US Phone (Parentheses)"
  },
  { 
    text: "Phone: 555-555-0199", 
    expected: "Phone",
    desc: "Valid US Phone (Dashes)"
  },

  // --- Secrets Tests ---
  { 
    text: "Access Key: AKIAIOSFODNN7EXAMPLE", 
    expected: "AWS Key",
    desc: "Valid AWS Access Key"
  },
  { 
    text: "Here is the key: -----BEGIN RSA PRIVATE KEY----- ...", 
    expected: "Private Key",
    desc: "Valid Private Key Header"
  },
  { 
    text: "Just a random string AKIA123", 
    expected: null,
    desc: "Invalid AWS Key (too short)"
  },

  // --- Confidentiality Tests ---
  { 
    text: "This document is Strictly Confidential.", 
    expected: "Confidential",
    desc: "Confidential Keyword"
  },
  { 
    text: "For Internal Use Only please.", 
    expected: "Confidential",
    desc: "Internal Use Only Keyword"
  },
  { 
    text: "This is public information.", 
    expected: null,
    desc: "No Confidential Keywords"
  },

  // --- Source Code Tests ---
  { 
    text: "function calculateTotal(a, b) { return a + b; }", 
    expected: "Source Code",
    desc: "JavaScript Function Definition"
  },
  { 
    text: "const apiKey = '12345';", 
    expected: "Source Code",
    desc: "Variable Declaration"
  },
  { 
    text: "The functionality of this app is great.", 
    expected: null,
    desc: "False positive check for 'function' keyword in text"
  }
];

console.log("Running ISO 27001 Policy Tests...\n");

let passed = 0;
let failed = 0;

testCases.forEach((test, index) => {
  let detected = null;

  // Simulate the logic in content.tsx
  if (patterns["SSN"].test(test.text)) detected = "SSN";
  else if (patterns["Phone"].test(test.text)) detected = "Phone";
  else if (patterns["AWS Key"].test(test.text)) detected = "AWS Key";
  else if (patterns["Private Key"].test(test.text)) detected = "Private Key";
  else if (patterns["Confidential"].test(test.text)) detected = "Confidential";
  else if (patterns["Source Code"].test(test.text)) detected = "Source Code";

  if (detected === test.expected) {
    console.log(`✅ Test ${index + 1} Passed: ${test.desc}`);
    passed++;
  } else {
    console.log(`❌ Test ${index + 1} Failed: ${test.desc}`);
    console.log(`   Text: "${test.text}"`);
    console.log(`   Expected: ${test.expected}, Got: ${detected}`);
    failed++;
  }
});

console.log(`\nResults: ${passed} Passed, ${failed} Failed`);
