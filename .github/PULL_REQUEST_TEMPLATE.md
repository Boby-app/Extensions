## Extension Submission Checklist

- [ ] Added/updated `submissions/<extension-id>.json` matching `manifest.json` `id` and `version`
- [ ] Version strictly increases over any previously published version
- [ ] No precompiled binaries, remote `<script>` tags, or undeclared network/file access
- [ ] Skins conform to Skin SDK V4 (`schemaVersion: 4`) and pass `python3 scripts/validate_submission.py` locally
