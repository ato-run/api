import type { Bindings } from "../bindings";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export type CapsuleBindingValues = Record<string, string>;
export type CapsuleBindingGrantContext = {
  runId: string;
  leaseId: string;
  parentRoot: string;
};

export type PortableBindingConfigContext = {
  instanceId: string;
  parentRoot: string;
};

export async function sealCapsuleBindings(
  env: Bindings,
  values: CapsuleBindingValues,
  context: CapsuleBindingGrantContext,
): Promise<string> {
  const key = await bindingKey(env);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: grantAad(context) },
    key,
    encoder.encode(JSON.stringify(values)),
  );
  return JSON.stringify({
    version: 2,
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(new Uint8Array(ciphertext)),
  });
}

export async function openCapsuleBindings(
  env: Bindings,
  envelope: string,
  context: CapsuleBindingGrantContext,
): Promise<CapsuleBindingValues> {
  const parsed = JSON.parse(envelope) as {
    version?: unknown;
    iv?: unknown;
    ciphertext?: unknown;
  };
  if (
    parsed.version !== 2 ||
    typeof parsed.iv !== "string" ||
    typeof parsed.ciphertext !== "string"
  ) {
    throw new Error("invalid Capsule Binding envelope");
  }
  const plaintext = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: base64ToBytes(parsed.iv),
      additionalData: grantAad(context),
    },
    await bindingKey(env),
    base64ToBytes(parsed.ciphertext),
  );
  const values = JSON.parse(decoder.decode(plaintext)) as unknown;
  if (!values || typeof values !== "object" || Array.isArray(values)) {
    throw new Error("invalid Capsule Binding payload");
  }
  return values as CapsuleBindingValues;
}

/**
 * Keep a durable Instance's runtime inputs available for a later Run without
 * making them part of Capsule identity or reusing a Run-bound delivery grant.
 * The ciphertext is bound to the Instance and Contract; every Run still gets
 * a fresh, one-time grant sealed by `sealCapsuleBindings`.
 */
export async function sealPortableBindingConfig(
  env: Bindings,
  values: CapsuleBindingValues,
  context: PortableBindingConfigContext,
): Promise<string> {
  const key = await bindingKey(env);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: bindingConfigAad(context) },
    key,
    encoder.encode(JSON.stringify(values)),
  );
  return JSON.stringify({
    version: 1,
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(new Uint8Array(ciphertext)),
  });
}

export async function openPortableBindingConfig(
  env: Bindings,
  envelope: string,
  context: PortableBindingConfigContext,
): Promise<CapsuleBindingValues> {
  const parsed = JSON.parse(envelope) as {
    version?: unknown;
    iv?: unknown;
    ciphertext?: unknown;
  };
  if (
    parsed.version !== 1 ||
    typeof parsed.iv !== "string" ||
    typeof parsed.ciphertext !== "string"
  ) {
    throw new Error("invalid portable Binding config envelope");
  }
  const plaintext = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: base64ToBytes(parsed.iv),
      additionalData: bindingConfigAad(context),
    },
    await bindingKey(env),
    base64ToBytes(parsed.ciphertext),
  );
  const values = JSON.parse(decoder.decode(plaintext)) as unknown;
  if (!values || typeof values !== "object" || Array.isArray(values)) {
    throw new Error("invalid portable Binding config payload");
  }
  return values as CapsuleBindingValues;
}

function grantAad(context: CapsuleBindingGrantContext): Uint8Array {
  return encoder.encode(
    JSON.stringify([context.runId, context.leaseId, context.parentRoot]),
  );
}

function bindingConfigAad(context: PortableBindingConfigContext): Uint8Array {
  return encoder.encode(
    JSON.stringify([
      "portable-instance-binding-config",
      context.instanceId,
      context.parentRoot,
    ]),
  );
}

async function bindingKey(env: Bindings): Promise<CryptoKey> {
  const encoded = env.CAPSULE_BINDING_ENCRYPTION_KEY?.trim();
  if (encoded) {
    const bytes = base64ToBytes(encoded);
    if (bytes.byteLength !== 32) {
      throw new Error("Capsule Binding encryption key must contain 32 bytes");
    }
    return crypto.subtle.importKey("raw", bytes, "AES-GCM", false, [
      "encrypt",
      "decrypt",
    ]);
  }
  const rootSecret = env.RUN_CONTROL_SESSION_ROOT_SECRET?.trim();
  if (!rootSecret) throw new Error("Capsule Binding relay is not configured");
  const rootKey = await crypto.subtle.importKey(
    "raw",
    encoder.encode(rootSecret),
    "HKDF",
    false,
    ["deriveKey"],
  );
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: encoder.encode("ato.capsule-binding-relay/aes-gcm/v1"),
      info: encoder.encode("one-time-runtime-binding-grant"),
    },
    rootKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function base64ToBytes(value: string): Uint8Array {
  const binary = atob(value);
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}
