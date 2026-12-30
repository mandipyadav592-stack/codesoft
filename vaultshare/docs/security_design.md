# VaultShare Security & Encryption Design

## 1. Envelope Encryption (AES-256-GCM)
Every uploaded file is encrypted in `backend/app/services/encryption_service.py`:
1. `generate_encryption_key()` creates a unique 256-bit File Encryption Key (FEK) per upload.
2. A fresh 96-bit (12-byte) cryptographic nonce is generated via `os.urandom(12)`.
3. Plaintext is encrypted and authenticated using `AESGCM(fek).encrypt(nonce, plaintext, associated_data)`.
4. The FEK is wrapped using the external 256-bit Master Key (`VAULTSHARE_MASTER_KEY` environment variable) with its own 12-byte nonce.
5. Any modification to the ciphertext, nonce, or wrapped key causes `InvalidTag` during decryption, preventing tampered files from being released.

## 2. Key Backup, Rotation & Recovery
- **Backup:** Store `VAULTSHARE_MASTER_KEY` in an external secrets manager (AWS Secrets Manager, HashiCorp Vault, or Azure Key Vault) — never in source control.
- **Rotation:** Introduce a new master key version (`VSG2`), decrypt/rewrap existing FEKs offline via a rotation job, and retire the old master key.
- **Recovery:** Loss of the master key renders stored `.enc` blobs unrecoverable; maintain encrypted offline key backups under split-custody.
