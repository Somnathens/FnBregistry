import express from 'express';
import dotenv from 'dotenv';
import path from 'path';
import crypto from 'crypto'
import _sodium from 'libsodium-wrappers';
dotenv.config();

const app = express();
app.use(express.json());

const ENCRYPTION_PRIVATE_KEY = 'MC4CAQAwBQYDK2VuBCIEIEBx5rei9Z8oVFFQOOI2mpkCMkwSgDTNIIlgaQ/XGfh9';  // base64 (PKCS#8 DER)
const ONDC_PUBLIC_KEY = 'MCowBQYDK2VuAyEAa9Wbpvd9SsrpOZFcynyt/TO3x0Yrqyys4NUGIvyxX2Q=';         // base64 (SPKI DER)
const SIGNING_PRIVATE_KEY = 'aS6dsqHcGPauaGWpG6yyWvu/akXz1gkWfst4pikUjVRP+2O8gkGpWN01QKO9yMO1Y5miqKBb7n03Lqth5CpywA==';   
  // base64 (raw 64 bytes)
const REQUEST_ID = 'eadc240d-03e8-4a90-adfa-9a69d32c4407';
const htmlFile = `
<html>
  <head>
    <meta name="ondc-site-verification" content="SIGNED_UNIQUE_REQ_ID" />
  </head>
  <body>
    ONDC Site Verification Page
  </body>
</html>
`;
const privateKey = crypto.createPrivateKey({
    key: Buffer.from(ENCRYPTION_PRIVATE_KEY, 'base64'), // Decode private key from base64
    format: 'der', // Specify the key format as DER
    type: 'pkcs8', // Specify the key type as PKCS#8
});
const publicKey = crypto.createPublicKey({
    key: Buffer.from(ONDC_PUBLIC_KEY, 'base64'), // Decode public key from base64
    format: 'der', // Specify the key format as DER
    type: 'spki', // Specify the key type as SubjectPublicKeyInfo (SPKI)
});

// Calculate the shared secret key using Diffie-Hellman
const sharedKey = crypto.diffieHellman({
    privateKey: privateKey,
    publicKey: publicKey,
});

function decryptAES256ECB(key, encrypted) {
    try {
        const iv = Buffer.alloc(0); // ECB doesn't use IV
        const decipher = crypto.createDecipheriv('aes-256-ecb', key, iv);
        let decrypted = decipher.update(encrypted, 'base64', 'utf8');
        decrypted += decipher.final('utf8');
        return decrypted;
    } catch (error) {
        console.log('error for aes', error)
    }
}

//  Sign ONDC request ID for HTML page
async function signMessage(signingString, privateKey) {
    await _sodium.ready;
    const sodium = _sodium;
    const signedMessage = sodium.crypto_sign_detached(
        signingString,
        sodium.from_base64(privateKey, _sodium.base64_variants.ORIGINAL)
    );
    const signature = sodium.to_base64(
        signedMessage,
        _sodium.base64_variants.ORIGINAL
    );
    return signature;
}

//  Routes
app.post('/v2/onboarding/on_subscribe', (req, res) => {
    try {
        console.log("ch", req.body)
        const { challenge } = req.body; // Extract the 'challenge' property from the request body
        const answer = decryptAES256ECB(sharedKey, challenge); // Decrypt the challenge using AES-256-ECB
        const resp = { answer: answer };
        res.status(200).json(resp); // Send a JSON response with the answer
    } catch (err) {
        console.error('Decryption error:', err);
        return res.status(500).json({ error: 'Decryption failed' });
    }
});

app.get('/ondc-site-verification.html', async (req, res) => {
    try {
        const signedContent = await signMessage(REQUEST_ID, SIGNING_PRIVATE_KEY);
        // Replace the placeholder with the actual value
        const modifiedHTML = htmlFile.replace(/SIGNED_UNIQUE_REQ_ID/g, signedContent);
        console.log("inside verification")
        // Send the modified HTML as the response
        res.send(modifiedHTML);
    } catch (err) {
        console.error('Signing error:', err);
        res.status(500).send('Internal Server Error');
    }
});

app.get('/health', (req, res) =>
  res.json({ status: 'UP', timestamp: new Date().toISOString() })
);


// ✅ Serve Verification Files
app.get('/ondc-site-verification.html', (req, res) => {
  res.sendFile(path.join(process.cwd(), 'ondc-site-verification.html'));
});
app.get('/.well-known/pki-validation/18BAE284427CCB3ECB9FA476E72AB633.txt', (req, res) => {
  res.sendFile(path.join(process.cwd(), './18BAE284427CCB3ECB9FA476E72AB633.txt'));
});

// ✅ Start Server
const port = process.env.PORT || 3000;
app.listen(port, () => console.log(`🚀 Server running on http://localhost:${port}`));
