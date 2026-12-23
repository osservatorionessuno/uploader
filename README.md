# uploader

An anonymous, end-to-end encrypted file uploader. Files are encrypted in the
browser with [age](https://age-encryption.org/) to a recipient public key fixed
at build time, then uploaded in chunks; a file that is already age-encrypted is
sent as is. The frontend is [typage](https://github.com/FiloSottile/typage) with
a thin wrapper, the backend is Lua on nginx (OpenResty) and can notify Telegram
chats on each completed upload, with a signed download link for the ciphertext. There is no inherent
size limit, since nothing is held in full on either side, and uploads resume
automatically after network failures.

## Configuration

`config.json`, read at build time. The committed file is the configuration of
upload.osservatorionessuno.org; CI builds and signs from it.

| Key | Meaning |
|---|---|
| `recipient` | age public key (`age1…`) the browser encrypts to |
| `onion` | onion service hostname shown on the page |
| `maxGiB` | upload size limit; the server must enforce the same |
| `chunkMiB` | upload chunk size; the server's request body limit must allow it |

## Build

```
npm install
npm run check   # type check
npm run build   # config.json + src/ + static/ -> dist/
```

`dist/` is the site to serve. It is not committed, as it depends on the configuration.

## Deploy

`server/upload.lua` is the backend, `deploy/` an Ansible role that installs both halves on a
Debian host with nginx, `libnginx-mod-http-lua`, `lua-cjson` and acme.sh. The role builds the
frontend on the controller from its variables (`deploy/playbook.yml` is an example), so
`config.json` is not needed for deployment.

## WEBCAT

`.github/workflows/webcat.yml` builds the site on every `v*` tag and runs `webcat release` from
[webcat-cli](https://github.com/freedomofpress/webcat-cli): the enrollment (this workflow's Sigstore
identity on tags of this repository), the manifest signed with the workflow's GitHub OIDC identity,
the bundle and the history of every earlier release, inherited from the archive the site serves,
end up under `dist/.well-known/webcat/`, and `dist/` goes to the GitHub release as `site-<tag>.tar.gz`.
`webcat/webcat.config.json` declares the CSP the server must send. Deploy the release artifact, not a
local build, on an enrolled origin (`uploader_release` in the role). When a release changed the
enrollment (a new Sigstore root or identity), run `webcat enrollment submit upload.osservatorionessuno.org`
after deploying it, so the chain records the new hash; `webcat site check upload.osservatorionessuno.org`
verifies the live site the way the extension does.

## License

BSD 3-Clause. See `LICENSE`.
