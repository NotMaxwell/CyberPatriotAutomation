# Linux packaging: the GUI's root helper

The native Linux GUI runs as you and starts `pinnacle-cypat --helper` as root
through `pkexec` (the protocol is in [`docs/helper-protocol.md`](../../docs/helper-protocol.md)).
The polkit policy here makes that prompt name PinnacleCyPat and say why it
wants root, and lets an active session reuse the authorisation for a few
minutes (`auth_admin_keep`).

## Install

```bash
sudo install -m 0755 pinnacle-cypat /usr/local/bin/pinnacle-cypat
sudo install -m 0644 packaging/linux/com.pinnaclecypat.helper.policy \
    /usr/share/polkit-1/actions/com.pinnaclecypat.helper.policy
```

polkit picks up new action files without a restart. Check it is there:

```bash
pkaction --action-id com.pinnaclecypat.helper --verbose
```

The policy matches only `/usr/local/bin/pinnacle-cypat --helper`, exactly: a
binary anywhere else, or other arguments, falls back to the generic prompt. If
you install elsewhere, edit `org.freedesktop.policykit.exec.path` to match.

`pkexec` itself comes from the `pkexec` package (`policykit-1` on Ubuntu 22.04
and older), installed by default on desktop Ubuntu. Without it the GUI says so
and does not fall back to `sudo`.

## Without the policy

Nothing breaks. `pkexec /absolute/path/to/pinnacle-cypat --helper` still
works, with polkit's generic "authentication is needed to run ... as the super
user" prompt, and asks every time. That is also how to run a build straight
from `target/` during development.

## Uninstall

```bash
sudo rm /usr/share/polkit-1/actions/com.pinnaclecypat.helper.policy
```
