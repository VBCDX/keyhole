# @vbcdx/keyhole

The Keyhole server: a control-plane service that brokers access to secrets, so an application can
use a credential without ever holding it.

This package is a release carrier, not a library. It has no `bin` and no install scripts, and it is
never run from `node_modules`.

Install it with the VBCDX installer, [`@vbcdx/vbcdx`](https://www.npmjs.com/package/@vbcdx/vbcdx),
installed for root so that `sudo vbcdx` resolves; that package's README, in its Install section,
shows the root install and the registry a pre-release comes from:

```sh
npm i -g @vbcdx/vbcdx
sudo vbcdx install service keyhole-server --version <version> \
  --link-listen 127.0.0.1:8444 --control-url https://<control host>:8443 --control-ca <file>
```

Keyhole runs on the control plane's host, after the control plane and its tunnel listener are
installed. `--link-listen` is where the control plane on this host reaches it, `--control-url` is
the control plane's tunnel listener, and `--control-ca` is its CA certificate (PEM), needed on the
first install. The installer verifies the signed release before anything is written, and the full
procedure, with every flag and its default, is in the `@vbcdx/vbcdx` installer's documentation.
