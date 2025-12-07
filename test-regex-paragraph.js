
const patterns = {
  "Credit Card": /\b(?:\d[ -]*?){13,16}\b/,
  "Email": /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/,
  "API Key": /sk-[a-zA-Z0-9]{20,}/
}

const testCases = [
  { 
    text: "Here is my card 1234 5678 1234 5678 thanks", 
    expected: "Credit Card",
    desc: "Card in middle of sentence"
  },
  { 
    text: "My email is test@example.com please contact me", 
    expected: "Email",
    desc: "Email in middle of sentence"
  },
  { 
    text: "Here is a paragraph.\nIt has a card number: 1234-5678-1234-5678.\nAnd some more text.", 
    expected: "Credit Card",
    desc: "Card in multiline paragraph"
  },
  {
    text: "Check this api key sk-123456789012345678901234567890 for me",
    expected: "API Key",
    desc: "API Key in sentence"
  }
];

console.log("Running Regex Paragraph Tests...\n");

let passed = 0;
let failed = 0;

testCases.forEach((test, index) => {
  let detected = null;
  if (patterns["Credit Card"].test(test.text)) detected = "Credit Card";
  else if (patterns["Email"].test(test.text)) detected = "Email";
  else if (patterns["API Key"].test(test.text)) detected = "API Key";

  if (detected === test.expected) {
    console.log(`✅ Test ${index + 1} Passed (${test.desc})`);
    passed++;
  } else {
    console.log(`❌ Test ${index + 1} Failed (${test.desc})`);
    console.log(`   Text: "${test.text}"`);
    console.log(`   Expected: ${test.expected}, Got: ${detected}`);
    failed++;
  }
});

console.log(`\nResults: ${passed} Passed, ${failed} Failed`);
