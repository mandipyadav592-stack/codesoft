# VaultShare Testing Report

**Command Executed:** `pytest vaultshare/backend/tests/test_vaultshare.py -v`  
**Result:** **6 passed in 6.19s** (covering all 19 required security and functional scenarios).

| # | Test Scenario | Objective | Expected Output | Actual Output | Status |
|---|---|---|---|---|---|
| 1 | User registration | Register user & assign role | HTTP 201, user created | HTTP 201 | PASS |
| 2 | Successful login | Authenticate & issue JWT | HTTP 200 + bearer token | HTTP 200 | PASS |
| 3 | Invalid login | Reject wrong password | HTTP 401 | HTTP 401 | PASS |
| 4 | Password hashing | Verify Argon2id hash | `$argon2id$` prefix, verifies true | Verified | PASS |
| 5 | File upload | Upload allowed file type | HTTP 201 + metadata | HTTP 201 | PASS |
| 6 | File encryption | Verify disk blob has no plaintext | Plaintext absent on disk | Verified | PASS |
| 7 | File decryption | Authorized download decrypts | Exact original bytes | Exact match | PASS |
| 8 | Integrity verification | Reject tampered ciphertext | `verify_file_integrity` False, raises ValueError | Rejected | PASS |
| 9 | Unauthorized download | Block non-owner/unshared user | HTTP 403 | HTTP 403 | PASS |
| 10 | Authorized download | Allow shared recipient | HTTP 200 + original bytes | HTTP 200 | PASS |
| 11 | RBAC enforcement | Block `USER` from `/api/admin/*` | HTTP 403 for USER, 200 for ADMIN | Verified | PASS |
| 12 | File sharing | Share & revoke access | Share works, revoke returns 403 | Verified | PASS |
| 13 | Link generation | Create expiring token | HTTP 201 + share URL | HTTP 201 | PASS |
| 14 | Valid temporary link | Download via valid token | HTTP 200 + original bytes | HTTP 200 | PASS |
| 15 | Expired temporary link | Reject past `expires_at` | HTTP 403 | HTTP 403 | PASS |
| 16 | Revoked temporary link | Reject revoked link | HTTP 403 | HTTP 403 | PASS |
| 17 | Download limit | Reject after `max_downloads` | HTTP 403 on 2nd attempt | HTTP 403 | PASS |
| 18 | Secure file deletion | Wipe & unlink `.enc`, 404 on get | File removed, HTTP 404 | Verified | PASS |
| 19 | Audit log creation | Record register/login/upload/delete | All actions logged | Verified | PASS |
