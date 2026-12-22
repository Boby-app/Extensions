# Submitting to Agent Bob Official Marketplace

Developers keep full control of their own GitHub repositories. To list or update an extension in Agent Bob's built-in Marketplace:

1. Fork `Boby-app/Extensions`.
2. Add or update `submissions/<your-extension-id>.json`:
   - **Skins (`track: "skin"`)**: Pure declarative Skin SDK V4 JSON + static assets (`permissions: []`). Verified automatically by Gate 1–4 (WCAG 2.2 AA contrast + static image headers + immutable Bob IP guard).
   - **JS / WebView (`track: "js"`)** or **Native Swift (`track: "native"`)**: Point `sourceRepoURL` to your public GitHub repository and pin a full 40-character `commitSHA` (precompiled Mach-O binaries are forbidden; our CI builds cleanly from source on macOS).
3. Open a Pull Request. Automated review runs immediately and posts a structured report. Once merged, GitHub Actions signs your `.bobext` with the official Ed25519 key, publishes a Release, and updates `registry.json` automatically.

### Example Submission (`submissions/com.yourname.ext.demo.json`)
```json
{
  "id": "com.yourname.ext.demo",
  "version": "1.0.0",
  "track": "js",
  "trustTier": "community",
  "owner": "your-github-username",
  "sourceType": "externalRepo",
  "sourceRepoURL": "https://github.com/your-github-username/bob-ext-demo",
  "commitSHA": "0123456789abcdef0123456789abcdef01234567"
}
```
