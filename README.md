# Security Agency SaaS — License Admin Portal

Private key-management repo (keep **separate** from the client `.exe` codebase).

## 1. One-Time Setup (Generate Keys & Embed Public Key)
Run from inside this folder (expects `../security_ferm_SW` alongside it, or pass `--target <path/to/licenseKeys.js>`):

```powershell
npm run keygen
```

This creates:
- `keys/private.pem` — **KEEP SECRET** (never commit; ignored by `.gitignore`)
- `keys/public.pem`
- Auto-updates the verify-only `PUBLIC_KEY` in `../security_ferm_SW/src/utils/licenseKeys.js`

After running `npm run keygen`, rebuild the frontend & `.exe` inside `../security_ferm_SW`.

## 2. Option A — Deploy Shared Portal on Netlify (Free)
1. Push this folder as its own **private GitHub repo**.
2. In **Netlify → Add new site → Import from Git**, select this repo and set:
   - **Base directory:** `netlify-portal`
3. In **Netlify → Site configuration → Environment variables**, add:
   - `LICENSE_PRIVATE_KEY` = paste the entire contents of `keys/private.pem`
4. Trigger one redeploy so Netlify loads `LICENSE_PRIVATE_KEY`.
5. Open your Netlify URL:
   - First visit creates the **Owner** account.
   - Under **Team Access**, create a **Support** account so your support person can also generate 1-year / trial / HWID-locked keys from any browser.

## 3. Option B — Local Portal or CLI
- Start local web portal on port `4545`:
  ```powershell
  npm run portal
  ```
- Or issue/renew keys via CLI:
  ```powershell
  npm run issue -- --company "Client Agency" --years 1
  npm run issue -- --company "Client Agency" --hwid HWID-XXXX-XXXX-XXXX --years 1
  npm run issue -- --renew LIC-YYYYMMDD-XXXXXX --years 1
  ```

## 4. Run Portal Tests
```powershell
npm test
```
