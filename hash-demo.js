import bcrypt from "bcryptjs";

// Cost factor 10 balances security and speed for demo hashing
const COST = 10;

const passwords = [
  "Nairobi2026!",
  "securePass123",
  "myS3cretK3y",
  "W@njiku#Strong",
  "simple",
];

async function runDemo() {
  // Hash each password once and keep the results for later compare checks
  const hashes = [];

  for (const password of passwords) {
    const hash = await bcrypt.hash(password, COST);
    hashes.push(hash);
    console.log(`Password: "${password}" -> Hash: ${hash}`);
  }

  console.log("\nSame password, different hashes:");
  // Hash the first password twice to prove bcrypt uses a fresh salt each time
  const samePassword = passwords[0];
  const hash1 = await bcrypt.hash(samePassword, COST);
  const hash2 = await bcrypt.hash(samePassword, COST);
  console.log(`"${samePassword}" -> Hash 1: ${hash1}`);
  console.log(`"${samePassword}" -> Hash 2: ${hash2}`);
  console.log(`Hashes are different: ${hash1 !== hash2}`);

  console.log("\nVerification:");
  for (let i = 0; i < passwords.length; i++) {
    const password = passwords[i];
    const hash = hashes[i];
    // bcrypt.compare re-hashes the candidate with the salt embedded in the stored hash
    const match = await bcrypt.compare(password, hash);
    const wrong = await bcrypt.compare("wrongPassword", hash);
    console.log(`"${password}" vs Hash: ${match}`);
    console.log(`"wrongPassword" vs Hash: ${wrong}`);
  }

  // Explicit check matching the assignment sample for the first password
  console.log(`\n"${samePassword}" vs Hash 1: ${await bcrypt.compare(samePassword, hash1)}`);
  console.log(`"wrongPassword" vs Hash 1: ${await bcrypt.compare("wrongPassword", hash1)}`);
}

runDemo().catch((err) => {
  console.error("Demo failed:", err);
  process.exit(1);
});
