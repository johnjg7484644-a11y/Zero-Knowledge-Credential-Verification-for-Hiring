import { describe, it, expect, beforeEach } from "vitest";
import { stringUtf8CV, uintCV, buffCV } from "@stacks/transactions";

const ERR_NOT_AUTHORIZED = 100;
const ERR_INVALID_PROOF = 101;
const ERR_INVALID_SCHEMA = 102;
const ERR_INVALID_COMMITMENT = 103;
const ERR_INVALID_VERIFIER_KEY = 104;
const ERR_INVALID_ATTRIBUTE = 105;
const ERR_PROOF_ALREADY_EXISTS = 106;
const ERR_PROOF_NOT_FOUND = 107;
const ERR_INVALID_TIMESTAMP = 108;
const ERR_AUTHORITY_NOT_VERIFIED = 109;
const ERR_INVALID_THRESHOLD = 110;
const ERR_INVALID_RANGE = 111;
const ERR_UPDATE_NOT_ALLOWED = 112;
const ERR_INVALID_UPDATE_PARAM = 113;
const ERR_MAX_SCHEMAS_EXCEEDED = 114;
const ERR_INVALID_PROOF_TYPE = 115;
const ERR_INVALID_PUBLIC_INPUT = 116;
const ERR_INVALID_PROOF_LENGTH = 117;
const ERR_INVALID_SIGNAL = 118;
const ERR_INVALID_HASH = 119;
const ERR_INVALID_STATUS = 120;
const ERR_INVALID_EXPIRY = 121;
const ERR_INVALID_ISSUER = 122;
const ERR_INVALID_RECIPIENT = 123;
const ERR_INVALID_SIGNATURE = 124;
const ERR_INVALID_NONCE = 125;

interface Schema {
  name: string;
  proofType: string;
  verifierKey: Buffer;
  attributeCount: number;
  minThreshold: number;
  maxRange: number;
  timestamp: number;
  creator: string;
  status: boolean;
  expiry: number;
  issuer: string;
  publicInputSchema: Buffer;
  signalHash: Buffer;
}

interface Proof {
  schemaId: number;
  commitment: Buffer;
  proofData: Buffer;
  publicInput: Buffer;
  timestamp: number;
  verifier: string;
  status: boolean;
  nonce: number;
}

interface ProofUpdate {
  updateCommitment: Buffer;
  updateProofData: Buffer;
  updateTimestamp: number;
  updater: string;
}

interface Result<T> {
  ok: boolean;
  value: T;
}

class ZKProofVerifierMock {
  state: {
    nextSchemaId: number;
    maxSchemas: number;
    verificationFee: number;
    authorityContract: string | null;
    schemas: Map<number, Schema>;
    proofs: Map<number, Proof>;
    proofUpdates: Map<number, ProofUpdate>;
    schemasByName: Map<string, number>;
  } = {
    nextSchemaId: 0,
    maxSchemas: 500,
    verificationFee: 500,
    authorityContract: null,
    schemas: new Map(),
    proofs: new Map(),
    proofUpdates: new Map(),
    schemasByName: new Map(),
  };
  blockHeight: number = 0;
  caller: string = "ST1TEST";
  authorities: Set<string> = new Set(["ST1TEST"]);
  stxTransfers: Array<{ amount: number; from: string; to: string | null }> = [];

  constructor() {
    this.reset();
  }

  reset() {
    this.state = {
      nextSchemaId: 0,
      maxSchemas: 500,
      verificationFee: 500,
      authorityContract: null,
      schemas: new Map(),
      proofs: new Map(),
      proofUpdates: new Map(),
      schemasByName: new Map(),
    };
    this.blockHeight = 0;
    this.caller = "ST1TEST";
    this.authorities = new Set(["ST1TEST"]);
    this.stxTransfers = [];
  }

  isVerifiedAuthority(principal: string): Result<boolean> {
    return { ok: true, value: this.authorities.has(principal) };
  }

  setAuthorityContract(contractPrincipal: string): Result<boolean> {
    if (contractPrincipal === "SP000000000000000000002Q6VF78") {
      return { ok: false, value: false };
    }
    if (this.state.authorityContract !== null) {
      return { ok: false, value: false };
    }
    this.state.authorityContract = contractPrincipal;
    return { ok: true, value: true };
  }

  setVerificationFee(newFee: number): Result<boolean> {
    if (!this.state.authorityContract) return { ok: false, value: false };
    this.state.verificationFee = newFee;
    return { ok: true, value: true };
  }

  setMaxSchemas(newMax: number): Result<boolean> {
    if (!this.state.authorityContract) return { ok: false, value: false };
    if (newMax <= 0) return { ok: false, value: false };
    this.state.maxSchemas = newMax;
    return { ok: true, value: true };
  }

  registerSchema(
    name: string,
    proofType: string,
    verifierKey: Buffer,
    attributeCount: number,
    minThreshold: number,
    maxRange: number,
    expiry: number,
    publicInputSchema: Buffer,
    signalHash: Buffer
  ): Result<number> {
    if (this.state.nextSchemaId >= this.state.maxSchemas) return { ok: false, value: ERR_MAX_SCHEMAS_EXCEEDED };
    if (!name || name.length > 100) return { ok: false, value: ERR_INVALID_UPDATE_PARAM };
    if (!["groth16", "plonk", "pedersen"].includes(proofType)) return { ok: false, value: ERR_INVALID_PROOF_TYPE };
    if (verifierKey.length !== 128) return { ok: false, value: ERR_INVALID_VERIFIER_KEY };
    if (attributeCount <= 0 || attributeCount > 20) return { ok: false, value: ERR_INVALID_ATTRIBUTE };
    if (minThreshold <= 0) return { ok: false, value: ERR_INVALID_THRESHOLD };
    if (maxRange <= 0) return { ok: false, value: ERR_INVALID_RANGE };
    if (expiry <= this.blockHeight) return { ok: false, value: ERR_INVALID_EXPIRY };
    if (publicInputSchema.length !== 64) return { ok: false, value: ERR_INVALID_PUBLIC_INPUT };
    if (signalHash.length !== 32) return { ok: false, value: ERR_INVALID_HASH };
    if (this.state.schemasByName.has(name)) return { ok: false, value: ERR_PROOF_ALREADY_EXISTS };
    if (!this.state.authorityContract) return { ok: false, value: ERR_AUTHORITY_NOT_VERIFIED };

    this.stxTransfers.push({ amount: this.state.verificationFee, from: this.caller, to: this.state.authorityContract });

    const id = this.state.nextSchemaId;
    const schema: Schema = {
      name,
      proofType,
      verifierKey,
      attributeCount,
      minThreshold,
      maxRange,
      timestamp: this.blockHeight,
      creator: this.caller,
      status: true,
      expiry,
      issuer: this.caller,
      publicInputSchema,
      signalHash,
    };
    this.state.schemas.set(id, schema);
    this.state.schemasByName.set(name, id);
    this.state.nextSchemaId++;
    return { ok: true, value: id };
  }

  submitProof(
    schemaId: number,
    commitment: Buffer,
    proofData: Buffer,
    publicInput: Buffer,
    nonce: number
  ): Result<number> {
    const schema = this.state.schemas.get(schemaId);
    if (!schema) return { ok: false, value: ERR_INVALID_SCHEMA };
    if (commitment.length !== 32) return { ok: false, value: ERR_INVALID_COMMITMENT };
    if (proofData.length < 128 || proofData.length > 256) return { ok: false, value: ERR_INVALID_PROOF_LENGTH };
    if (publicInput.length !== 64) return { ok: false, value: ERR_INVALID_PUBLIC_INPUT };
    if (nonce <= 0) return { ok: false, value: ERR_INVALID_NONCE };
    if (!schema.status) return { ok: false, value: ERR_INVALID_STATUS };
    if (this.blockHeight >= schema.expiry) return { ok: false, value: ERR_INVALID_EXPIRY };

    const proofId = this.state.nextSchemaId;
    const proof: Proof = {
      schemaId,
      commitment,
      proofData,
      publicInput,
      timestamp: this.blockHeight,
      verifier: this.caller,
      status: true,
      nonce,
    };
    this.state.proofs.set(proofId, proof);
    return { ok: true, value: proofId };
  }

  verifyProof(proofId: number): Result<boolean> {
    const proof = this.state.proofs.get(proofId);
    if (!proof) return { ok: false, value: false };
    const schema = this.state.schemas.get(proof.schemaId);
    if (!schema) return { ok: false, value: false };
    if (!proof.status) return { ok: false, value: false };
    return { ok: true, value: true };
  }

  getSchema(id: number): Schema | null {
    return this.state.schemas.get(id) || null;
  }

  updateSchema(id: number, updateName: string, updateMinThreshold: number, updateMaxRange: number): Result<boolean> {
    const schema = this.state.schemas.get(id);
    if (!schema) return { ok: false, value: false };
    if (schema.creator !== this.caller) return { ok: false, value: false };
    if (!updateName || updateName.length > 100) return { ok: false, value: false };
    if (updateMinThreshold <= 0) return { ok: false, value: false };
    if (updateMaxRange <= 0) return { ok: false, value: false };
    if (this.state.schemasByName.has(updateName) && this.state.schemasByName.get(updateName) !== id) {
      return { ok: false, value: false };
    }

    const updated: Schema = {
      ...schema,
      name: updateName,
      minThreshold: updateMinThreshold,
      maxRange: updateMaxRange,
      timestamp: this.blockHeight,
    };
    this.state.schemas.set(id, updated);
    this.state.schemasByName.delete(schema.name);
    this.state.schemasByName.set(updateName, id);
    return { ok: true, value: true };
  }

  getSchemaCount(): Result<number> {
    return { ok: true, value: this.state.nextSchemaId };
  }

  checkSchemaExistence(name: string): Result<boolean> {
    return { ok: true, value: this.state.schemasByName.has(name) };
  }
}

describe("ZKProofVerifier", () => {
  let contract: ZKProofVerifierMock;

  beforeEach(() => {
    contract = new ZKProofVerifierMock();
    contract.reset();
  });

  it("registers a schema successfully", () => {
    contract.setAuthorityContract("ST2TEST");
    const verifierKey = Buffer.alloc(128, 1);
    const publicInputSchema = Buffer.alloc(64, 2);
    const signalHash = Buffer.alloc(32, 3);
    const result = contract.registerSchema(
      "DegreeProof",
      "groth16",
      verifierKey,
      5,
      3,
      1000,
      100000,
      publicInputSchema,
      signalHash
    );
    expect(result.ok).toBe(true);
    expect(result.value).toBe(0);

    const schema = contract.getSchema(0);
    expect(schema?.name).toBe("DegreeProof");
    expect(schema?.proofType).toBe("groth16");
    expect(schema?.attributeCount).toBe(5);
    expect(schema?.minThreshold).toBe(3);
    expect(schema?.maxRange).toBe(1000);
    expect(schema?.expiry).toBe(100000);
    expect(contract.stxTransfers).toEqual([{ amount: 500, from: "ST1TEST", to: "ST2TEST" }]);
  });

  it("rejects duplicate schema names", () => {
    contract.setAuthorityContract("ST2TEST");
    const verifierKey = Buffer.alloc(128, 1);
    const publicInputSchema = Buffer.alloc(64, 2);
    const signalHash = Buffer.alloc(32, 3);
    contract.registerSchema(
      "DegreeProof",
      "groth16",
      verifierKey,
      5,
      3,
      1000,
      100000,
      publicInputSchema,
      signalHash
    );
    const result = contract.registerSchema(
      "DegreeProof",
      "plonk",
      verifierKey,
      6,
      4,
      2000,
      200000,
      publicInputSchema,
      signalHash
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_PROOF_ALREADY_EXISTS);
  });

  it("rejects schema registration without authority contract", () => {
    const verifierKey = Buffer.alloc(128, 1);
    const publicInputSchema = Buffer.alloc(64, 2);
    const signalHash = Buffer.alloc(32, 3);
    const result = contract.registerSchema(
      "NoAuth",
      "groth16",
      verifierKey,
      5,
      3,
      1000,
      100000,
      publicInputSchema,
      signalHash
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_AUTHORITY_NOT_VERIFIED);
  });

  it("rejects invalid proof type", () => {
    contract.setAuthorityContract("ST2TEST");
    const verifierKey = Buffer.alloc(128, 1);
    const publicInputSchema = Buffer.alloc(64, 2);
    const signalHash = Buffer.alloc(32, 3);
    const result = contract.registerSchema(
      "InvalidType",
      "invalid",
      verifierKey,
      5,
      3,
      1000,
      100000,
      publicInputSchema,
      signalHash
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_PROOF_TYPE);
  });

  it("rejects invalid verifier key length", () => {
    contract.setAuthorityContract("ST2TEST");
    const verifierKey = Buffer.alloc(100, 1);
    const publicInputSchema = Buffer.alloc(64, 2);
    const signalHash = Buffer.alloc(32, 3);
    const result = contract.registerSchema(
      "InvalidKey",
      "groth16",
      verifierKey,
      5,
      3,
      1000,
      100000,
      publicInputSchema,
      signalHash
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_VERIFIER_KEY);
  });

  it("submits and verifies a proof successfully", () => {
    contract.setAuthorityContract("ST2TEST");
    const verifierKey = Buffer.alloc(128, 1);
    const publicInputSchema = Buffer.alloc(64, 2);
    const signalHash = Buffer.alloc(32, 3);
    contract.registerSchema(
      "DegreeProof",
      "groth16",
      verifierKey,
      5,
      3,
      1000,
      100000,
      publicInputSchema,
      signalHash
    );
    const commitment = Buffer.alloc(32, 4);
    const proofData = Buffer.alloc(256, 5);
    const publicInput = Buffer.alloc(64, 6);
    const submitResult = contract.submitProof(0, commitment, proofData, publicInput, 12345);
    expect(submitResult.ok).toBe(true);
    expect(submitResult.value).toBe(1);
    const verifyResult = contract.verifyProof(1);
    expect(verifyResult.ok).toBe(true);
    expect(verifyResult.value).toBe(true);
  });

  it("rejects proof submission for invalid schema", () => {
    contract.setAuthorityContract("ST2TEST");
    const commitment = Buffer.alloc(32, 4);
    const proofData = Buffer.alloc(256, 5);
    const publicInput = Buffer.alloc(64, 6);
    const result = contract.submitProof(99, commitment, proofData, publicInput, 12345);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_SCHEMA);
  });

  it("rejects proof verification for non-existent proof", () => {
    contract.setAuthorityContract("ST2TEST");
    const result = contract.verifyProof(99);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(false);
  });

  it("updates a schema successfully", () => {
    contract.setAuthorityContract("ST2TEST");
    const verifierKey = Buffer.alloc(128, 1);
    const publicInputSchema = Buffer.alloc(64, 2);
    const signalHash = Buffer.alloc(32, 3);
    contract.registerSchema(
      "OldSchema",
      "groth16",
      verifierKey,
      5,
      3,
      1000,
      100000,
      publicInputSchema,
      signalHash
    );
    const result = contract.updateSchema(0, "NewSchema", 4, 2000);
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    const schema = contract.getSchema(0);
    expect(schema?.name).toBe("NewSchema");
    expect(schema?.minThreshold).toBe(4);
    expect(schema?.maxRange).toBe(2000);
  });

  it("rejects update for non-existent schema", () => {
    contract.setAuthorityContract("ST2TEST");
    const result = contract.updateSchema(99, "NewSchema", 4, 2000);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(false);
  });

  it("rejects update by non-creator", () => {
    contract.setAuthorityContract("ST2TEST");
    const verifierKey = Buffer.alloc(128, 1);
    const publicInputSchema = Buffer.alloc(64, 2);
    const signalHash = Buffer.alloc(32, 3);
    contract.registerSchema(
      "TestSchema",
      "groth16",
      verifierKey,
      5,
      3,
      1000,
      100000,
      publicInputSchema,
      signalHash
    );
    contract.caller = "ST3FAKE";
    const result = contract.updateSchema(0, "NewSchema", 4, 2000);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(false);
  });

  it("sets verification fee successfully", () => {
    contract.setAuthorityContract("ST2TEST");
    const result = contract.setVerificationFee(1000);
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    expect(contract.state.verificationFee).toBe(1000);
  });

  it("rejects verification fee change without authority contract", () => {
    const result = contract.setVerificationFee(1000);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(false);
  });

  it("returns correct schema count", () => {
    contract.setAuthorityContract("ST2TEST");
    const verifierKey = Buffer.alloc(128, 1);
    const publicInputSchema = Buffer.alloc(64, 2);
    const signalHash = Buffer.alloc(32, 3);
    contract.registerSchema(
      "Schema1",
      "groth16",
      verifierKey,
      5,
      3,
      1000,
      100000,
      publicInputSchema,
      signalHash
    );
    contract.registerSchema(
      "Schema2",
      "plonk",
      verifierKey,
      6,
      4,
      2000,
      200000,
      publicInputSchema,
      signalHash
    );
    const result = contract.getSchemaCount();
    expect(result.ok).toBe(true);
    expect(result.value).toBe(2);
  });

  it("checks schema existence correctly", () => {
    contract.setAuthorityContract("ST2TEST");
    const verifierKey = Buffer.alloc(128, 1);
    const publicInputSchema = Buffer.alloc(64, 2);
    const signalHash = Buffer.alloc(32, 3);
    contract.registerSchema(
      "TestSchema",
      "groth16",
      verifierKey,
      5,
      3,
      1000,
      100000,
      publicInputSchema,
      signalHash
    );
    const result = contract.checkSchemaExistence("TestSchema");
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    const result2 = contract.checkSchemaExistence("NonExistent");
    expect(result2.ok).toBe(true);
    expect(result2.value).toBe(false);
  });

  it("rejects schema registration with empty name", () => {
    contract.setAuthorityContract("ST2TEST");
    const verifierKey = Buffer.alloc(128, 1);
    const publicInputSchema = Buffer.alloc(64, 2);
    const signalHash = Buffer.alloc(32, 3);
    const result = contract.registerSchema(
      "",
      "groth16",
      verifierKey,
      5,
      3,
      1000,
      100000,
      publicInputSchema,
      signalHash
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_UPDATE_PARAM);
  });

  it("rejects schema registration with max schemas exceeded", () => {
    contract.setAuthorityContract("ST2TEST");
    contract.state.maxSchemas = 1;
    const verifierKey = Buffer.alloc(128, 1);
    const publicInputSchema = Buffer.alloc(64, 2);
    const signalHash = Buffer.alloc(32, 3);
    contract.registerSchema(
      "Schema1",
      "groth16",
      verifierKey,
      5,
      3,
      1000,
      100000,
      publicInputSchema,
      signalHash
    );
    const result = contract.registerSchema(
      "Schema2",
      "plonk",
      verifierKey,
      6,
      4,
      2000,
      200000,
      publicInputSchema,
      signalHash
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_MAX_SCHEMAS_EXCEEDED);
  });

  it("sets authority contract successfully", () => {
    const result = contract.setAuthorityContract("ST2TEST");
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    expect(contract.state.authorityContract).toBe("ST2TEST");
  });

  it("rejects invalid authority contract", () => {
    const result = contract.setAuthorityContract("SP000000000000000000002Q6VF78");
    expect(result.ok).toBe(false);
    expect(result.value).toBe(false);
  });
});