/**
 * @agentlair/vault-crypto
 *
 * Client-side encryption helper for AgentLair Vault.
 * Zero-knowledge: the server never sees plaintext.
 *
 * Crypto primitives (Web Crypto API — no dependencies):
 *   Key derivation from seed:       HKDF-SHA-256
 *   Key derivation from passphrase: PBKDF2-SHA-256, 600,000 iterations
 *   Encryption:                     AES-256-GCM (12-byte IV, 16-byte auth tag)
 *   Ciphertext format:              base64url(IV[12] || ciphertext+tag[N])
 */
/**
 * VaultCrypto — client-side encryption for AgentLair Vault.
 *
 * @example
 * // From a 32-byte random seed (agents, programmatic use)
 * const seed = crypto.getRandomValues(new Uint8Array(32));
 * const vc = VaultCrypto.fromSeed(seed);
 *
 * @example
 * // From a passphrase (human operators, recovery)
 * const vc = await VaultCrypto.fromPassphrase('correct-horse-battery-staple');
 */
export declare class VaultCrypto {
    /** The 32-byte master seed — root of all derived keys. */
    readonly masterSeed: Uint8Array;
    private constructor();
    /**
     * Create a VaultCrypto instance from a 32-byte master seed.
     *
     * @param masterSeed  32-byte Uint8Array or hex-encoded string
     *
     * @example
     * // Generate a fresh seed (do this once; back it up with fromPassphrase)
     * const seed = VaultCrypto.generateSeed();
     * const vc = VaultCrypto.fromSeed(seed);
     *
     * @example
     * // Restore from stored hex seed
     * const vc = VaultCrypto.fromSeed('a3f1...64 hex chars...');
     */
    static fromSeed(masterSeed: Uint8Array | string): VaultCrypto;
    /**
     * Derive a VaultCrypto instance from a human-memorable passphrase.
     *
     * Uses PBKDF2-SHA-256 with 600,000 iterations and a fixed domain salt.
     * The same passphrase always produces the same master seed — this is
     * intentional: it enables recovery without storing the seed.
     *
     * For maximum security, generate a random seed with `generateSeed()` and
     * use `fromPassphrase` only to encrypt that seed as a backup.
     *
     * @param passphrase  Human-memorable passphrase
     * @param salt        Optional custom salt (default: 'agentlair-vault-v1')
     *
     * @example
     * const vc = await VaultCrypto.fromPassphrase('correct-horse-battery-staple');
     */
    static fromPassphrase(passphrase: string, salt?: Uint8Array | string): Promise<VaultCrypto>;
    /**
     * Generate a cryptographically random 32-byte master seed.
     *
     * @example
     * const seed = VaultCrypto.generateSeed();
     * const vc = VaultCrypto.fromSeed(seed);
     * console.log('Backup this seed:', vc.seedHex());
     */
    static generateSeed(): Uint8Array;
    /**
     * Encrypt a plaintext string for a named vault key.
     *
     * Uses HKDF to derive a unique AES-256-GCM key per vault key name.
     * Each call produces a different ciphertext (random IV).
     *
     * @param plaintext  The secret value to encrypt
     * @param keyName    Vault key name used for per-key derivation (default: 'default')
     * @returns          base64url-encoded ciphertext (IV[12] || encrypted+tag[N])
     *
     * @example
     * const ciphertext = await vc.encrypt('sk-openai-...', 'openai-key');
     * // store ciphertext in vault: PUT /v1/vault/openai-key
     */
    encrypt(plaintext: string, keyName?: string): Promise<string>;
    /**
     * Decrypt a ciphertext string for a named vault key.
     *
     * @param ciphertext  base64url-encoded string from `encrypt()`
     * @param keyName     Vault key name (must match the name used during encrypt)
     * @returns           The original plaintext string
     *
     * @example
     * // retrieve ciphertext from vault: GET /v1/vault/openai-key
     * const plaintext = await vc.decrypt(ciphertext, 'openai-key');
     */
    decrypt(ciphertext: string, keyName?: string): Promise<string>;
    /**
     * Get the master seed as a hex string (for storage/backup).
     *
     * @example
     * // Back up the seed
     * const hexSeed = vc.seedHex();
     * // Restore later:
     * const vc2 = VaultCrypto.fromSeed(hexSeed);
     */
    seedHex(): string;
    /**
     * Encrypt the master seed with a passphrase for backup in Vault.
     *
     * Store the result under the reserved key `_master_seed_backup`.
     * Recovery: passphrase → decryptSeedBackup → fromSeed → access all secrets.
     *
     * @param passphrase  Human-memorable passphrase
     * @returns           base64url-encoded encrypted seed backup
     *
     * @example
     * const backup = await vc.encryptSeedBackup('correct-horse-battery-staple');
     * // PUT /v1/vault/_master_seed_backup with ciphertext = backup
     */
    encryptSeedBackup(passphrase: string): Promise<string>;
    /**
     * Decrypt a seed backup to restore a VaultCrypto instance.
     *
     * @param encryptedBackup  The ciphertext from `encryptSeedBackup()`
     * @param passphrase       The passphrase used during backup
     * @returns                Restored VaultCrypto instance
     *
     * @example
     * // After recovery: retrieve _master_seed_backup from vault
     * const vc = await VaultCrypto.decryptSeedBackup(backup, 'correct-horse-battery-staple');
     */
    static decryptSeedBackup(encryptedBackup: string, passphrase: string): Promise<VaultCrypto>;
}
//# sourceMappingURL=index.d.ts.map