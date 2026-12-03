import { generateKeyPairSync, createECDH, createHash } from "crypto";
const { publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
const ecdh = createECDH("prime256v1");
const h = createHash("sha1");
export const subtleAlg = { name: "RSA-OAEP", modulusLength: 2048 };
