import { createECDH, randomBytes } from "node:crypto";
const curve = createECDH("prime256v1");
curve.generateKeys();
const values = {
  VAPID_SERVER_PUBLIC_KEY: curve.getPublicKey().toString("base64url"),
  VAPID_SERVER_PRIVATE_KEY: curve.getPrivateKey().toString("base64url"),
  SENDER_CODE: randomBytes(24).toString("base64url"),
  RECEIVER_CODE: randomBytes(24).toString("base64url")
};
// Pad extremely rare short ECDH private scalars to 32 bytes.
const raw = curve.getPrivateKey();
if (raw.length < 32) values.VAPID_SERVER_PRIVATE_KEY = Buffer.concat([Buffer.alloc(32-raw.length),raw]).toString("base64url");
for (const [name,value] of Object.entries(values)) console.log(name+"="+value);
