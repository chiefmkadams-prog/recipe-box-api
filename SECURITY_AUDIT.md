# Recipe API – Security Audit (Short)

Date: 2026-12-01  
Auditor: Michael Adams  

## 1. Password Storage

**Check:** Are passwords stored as hashes?

- SQLite query:

  ```sql
  SELECT id, username, email, password_hash, role FROM users LIMIT 5;
  ```

- Evidence: `password_hash` contains long `scrypt:32768:8:1$...` values, no `password` column.

**Conclusion:** Passwords are stored as hashes, not plaintext. ✅

---

## 2. Authentication on /recipes (writes)

### 2.1 Anonymous

```bash
curl.exe -X POST "http://127.0.0.1:5000/recipes" -H "Content-Type: application/json" -d "{\"title\":\"Anonymous test\",\"ingredients\":\"none\"}" -v