// =============================================================================
// PinnacleCyPat - The Linux tables
// Author: Maxwell McCormick
// Copyright 2026 Maxwell McCormick
// SPDX-License-Identifier: Apache-2.0
// =============================================================================

//! Every Linux setting, service name and package this tool knows about, in one
//! place - the counterpart of `pinnacle_windows::knowledge`.
//!
//! A table is the one kind of code where a typo compiles perfectly, so the
//! tests at the bottom check the tables themselves: duplicate keys,
//! contradictory mappings, settings pointed at a file whose style does not
//! match. Those tests have already caught real mistakes in the Windows tables.
//!
//! Sources for the hardening values are the CIS Ubuntu Linux Benchmark and the
//! settings CyberPatriot has historically scored. Where the two differ, the
//! comment says which was followed and why.

use crate::file_ops::Style;

/// One hardening setting: where it lives, what it should be, and why.
pub struct Setting {
    /// The file to write it to.
    pub path: &'static str,
    pub style: Style,
    pub key: &'static str,
    pub value: &'static str,
    /// What the setting is for, in words. Lands in the run log next to the
    /// path, so a reader does not have to know what `fs.protected_hardlinks`
    /// means.
    pub why: &'static str,
}

/// The SSH daemon configuration.
///
/// Written to a drop-in rather than to `sshd_config` itself. Ubuntu 22.04 and
/// later ship `Include /etc/ssh/sshd_config.d/*.conf` as the *first* line of
/// `sshd_config`, and sshd obeys the first definition of a keyword it sees - so
/// a drop-in overrides the main file, while editing the main file would be
/// overridden by any drop-in already present. Editing the main file is the
/// mistake that makes a hardening run look applied and change nothing.
///
/// Named `00-` because the `Include` reads drop-ins in lexical order and the
/// first definition wins: `99-` lost to any stock drop-in (Ubuntu cloud images
/// ship `50-cloud-init.conf` with `PasswordAuthentication yes`).
pub const SSHD_DROPIN: &str = "/etc/ssh/sshd_config.d/00-pinnacle.conf";

/// The drop-in earlier versions wrote. It sorts last, so it loses to everything;
/// the Security Hardening task removes it once `SSHD_DROPIN` is in place.
pub const SSHD_LEGACY_DROPIN: &str = "/etc/ssh/sshd_config.d/99-pinnacle.conf";

/// Kernel parameters, written to a `sysctl.d` drop-in.
///
/// `sysctl.d` files are read in lexical order and later values win, so `99-`
/// puts this last and makes it the effective setting whatever else is present.
pub const SYSCTL_DROPIN: &str = "/etc/sysctl.d/99-pinnacle.conf";

/// `login.defs` - shadow-suite defaults for new and existing accounts.
pub const LOGIN_DEFS: &str = "/etc/login.defs";

/// Settings applied by the Security Hardening task.
pub const HARDENING_SETTINGS: &[Setting] = &[
    // --- SSH -----------------------------------------------------------------
    Setting {
        path: SSHD_DROPIN,
        style: Style::Space,
        key: "PermitRootLogin",
        value: "no",
        why: "root must log in as a user and escalate, so the audit log names a person",
    },
    Setting {
        path: SSHD_DROPIN,
        style: Style::Space,
        key: "PermitEmptyPasswords",
        value: "no",
        why: "an empty password is not a credential",
    },
    Setting {
        path: SSHD_DROPIN,
        style: Style::Space,
        key: "X11Forwarding",
        value: "no",
        why: "forwarded X11 lets the server read the client's keystrokes",
    },
    Setting {
        path: SSHD_DROPIN,
        style: Style::Space,
        key: "MaxAuthTries",
        value: "4",
        why: "limits password guessing per connection",
    },
    Setting {
        path: SSHD_DROPIN,
        style: Style::Space,
        key: "IgnoreRhosts",
        value: "yes",
        why: "host-based trust files bypass authentication entirely",
    },
    Setting {
        path: SSHD_DROPIN,
        style: Style::Space,
        key: "HostbasedAuthentication",
        value: "no",
        why: "trusts the client's claim about who it is",
    },
    Setting {
        path: SSHD_DROPIN,
        style: Style::Space,
        key: "PermitUserEnvironment",
        value: "no",
        why: "a user-writable environment file can inject LD_PRELOAD at login",
    },
    Setting {
        path: SSHD_DROPIN,
        style: Style::Space,
        key: "LoginGraceTime",
        value: "60",
        why: "unauthenticated connections should not hold a slot for two minutes",
    },
    Setting {
        path: SSHD_DROPIN,
        style: Style::Space,
        key: "ClientAliveInterval",
        value: "300",
        why: "idle sessions are closed rather than left open at an unlocked desk",
    },
    // STIG: UBTU-22-255030
    Setting {
        path: SSHD_DROPIN,
        style: Style::Space,
        key: "ClientAliveCountMax",
        value: "1",
        why: "with the interval above, drops a client that misses one probe; 0 turns the check off on OpenSSH 8.2+",
    },
    Setting {
        path: SSHD_DROPIN,
        style: Style::Space,
        key: "Protocol",
        value: "2",
        why: "SSHv1 is broken; harmless on builds that no longer read this",
    },
    Setting {
        path: SSHD_DROPIN,
        style: Style::Space,
        key: "LogLevel",
        value: "VERBOSE",
        why: "records the key fingerprint used, so a stolen key can be traced",
    },
    Setting {
        path: SSHD_DROPIN,
        style: Style::Space,
        key: "AllowTcpForwarding",
        value: "no",
        why: "a forwarded port turns one SSH session into a route into the network",
    },
    Setting {
        path: SSHD_DROPIN,
        style: Style::Space,
        key: "AllowAgentForwarding",
        value: "no",
        why: "root on the server can use the forwarded agent to log in elsewhere as the client",
    },
    Setting {
        path: SSHD_DROPIN,
        style: Style::Space,
        key: "PermitTunnel",
        value: "no",
        why: "builds a layer-3 tunnel out of an SSH session",
    },
    Setting {
        path: SSHD_DROPIN,
        style: Style::Space,
        key: "MaxSessions",
        value: "4",
        why: "limits how much one connection can multiplex",
    },
    Setting {
        path: SSHD_DROPIN,
        style: Style::Space,
        key: "MaxStartups",
        value: "10:30:60",
        why: "throttles unauthenticated connections so they cannot fill the slots",
    },
    Setting {
        path: SSHD_DROPIN,
        style: Style::Space,
        key: "UsePAM",
        value: "yes",
        why: "without it the account lockout and password policy do not apply to SSH",
    },
    Setting {
        path: SSHD_DROPIN,
        style: Style::Space,
        key: "KerberosAuthentication",
        value: "no",
        why: "an authentication path nothing on this image uses",
    },
    Setting {
        path: SSHD_DROPIN,
        style: Style::Space,
        key: "GSSAPIAuthentication",
        value: "no",
        why: "an authentication path nothing on this image uses",
    },
    Setting {
        path: SSHD_DROPIN,
        style: Style::Space,
        key: "Banner",
        value: "/etc/issue.net",
        why: "the legal notice shown before login, which is separately scored",
    },
    Setting {
        path: SSHD_DROPIN,
        style: Style::Space,
        key: "Ciphers",
        value: "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr",
        why: "drops CBC and arcfour, which are broken",
    },
    Setting {
        path: SSHD_DROPIN,
        style: Style::Space,
        key: "MACs",
        value: "hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com",
        why: "encrypt-then-MAC only; drops MD5 and the 96-bit truncations",
    },
    Setting {
        path: SSHD_DROPIN,
        style: Style::Space,
        key: "KexAlgorithms",
        value: "curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group-exchange-sha256",
        why: "drops the SHA-1 and 1024-bit group exchanges",
    },
    // --- Kernel networking ---------------------------------------------------
    Setting {
        path: SYSCTL_DROPIN,
        style: Style::Equals,
        key: "net.ipv4.ip_forward",
        value: "0",
        why: "a workstation is not a router",
    },
    Setting {
        path: SYSCTL_DROPIN,
        style: Style::Equals,
        key: "net.ipv4.conf.all.accept_redirects",
        value: "0",
        why: "an ICMP redirect can silently reroute traffic through an attacker",
    },
    Setting {
        path: SYSCTL_DROPIN,
        style: Style::Equals,
        key: "net.ipv4.conf.default.accept_redirects",
        value: "0",
        why: "as above, for interfaces added later",
    },
    Setting {
        path: SYSCTL_DROPIN,
        style: Style::Equals,
        key: "net.ipv4.conf.all.secure_redirects",
        value: "0",
        why: "accepting redirects only from the gateway is still accepting them",
    },
    Setting {
        path: SYSCTL_DROPIN,
        style: Style::Equals,
        key: "net.ipv4.conf.all.send_redirects",
        value: "0",
        why: "only a router should be issuing redirects",
    },
    Setting {
        path: SYSCTL_DROPIN,
        style: Style::Equals,
        key: "net.ipv4.conf.default.send_redirects",
        value: "0",
        why: "as above, for interfaces added later",
    },
    Setting {
        path: SYSCTL_DROPIN,
        style: Style::Equals,
        key: "net.ipv4.conf.all.accept_source_route",
        value: "0",
        why: "source routing lets the sender choose the return path and spoof its address",
    },
    Setting {
        path: SYSCTL_DROPIN,
        style: Style::Equals,
        key: "net.ipv4.conf.default.accept_source_route",
        value: "0",
        why: "as above, for interfaces added later",
    },
    Setting {
        path: SYSCTL_DROPIN,
        style: Style::Equals,
        key: "net.ipv4.conf.all.rp_filter",
        value: "1",
        why: "drops packets whose source address could not have arrived on that interface",
    },
    Setting {
        path: SYSCTL_DROPIN,
        style: Style::Equals,
        key: "net.ipv4.conf.all.log_martians",
        value: "1",
        why: "records the spoofed packets rp_filter drops",
    },
    Setting {
        path: SYSCTL_DROPIN,
        style: Style::Equals,
        key: "net.ipv4.icmp_echo_ignore_broadcasts",
        value: "1",
        why: "stops the machine amplifying a smurf attack",
    },
    Setting {
        path: SYSCTL_DROPIN,
        style: Style::Equals,
        key: "net.ipv4.icmp_ignore_bogus_error_responses",
        value: "1",
        why: "keeps malformed ICMP errors out of the log",
    },
    Setting {
        path: SYSCTL_DROPIN,
        style: Style::Equals,
        key: "net.ipv4.tcp_syncookies",
        value: "1",
        why: "survives a SYN flood without dropping legitimate connections",
    },
    Setting {
        path: SYSCTL_DROPIN,
        style: Style::Equals,
        key: "net.ipv6.conf.all.accept_redirects",
        value: "0",
        why: "as for IPv4; an image with IPv6 up is redirectable over it",
    },
    Setting {
        path: SYSCTL_DROPIN,
        style: Style::Equals,
        key: "net.ipv6.conf.all.accept_source_route",
        value: "0",
        why: "as for IPv4",
    },
    // --- Kernel hardening ----------------------------------------------------
    Setting {
        path: SYSCTL_DROPIN,
        style: Style::Equals,
        key: "kernel.randomize_va_space",
        value: "2",
        why: "full address-space layout randomisation",
    },
    Setting {
        path: SYSCTL_DROPIN,
        style: Style::Equals,
        key: "kernel.dmesg_restrict",
        value: "1",
        why: "the kernel ring buffer leaks addresses useful for building an exploit",
    },
    Setting {
        path: SYSCTL_DROPIN,
        style: Style::Equals,
        key: "kernel.sysrq",
        value: "0",
        why: "the magic SysRq key can dump memory or kill init from the console",
    },
    Setting {
        path: SYSCTL_DROPIN,
        style: Style::Equals,
        key: "fs.protected_hardlinks",
        value: "1",
        why: "stops a hardlink to a file the user cannot read being used to read it",
    },
    Setting {
        path: SYSCTL_DROPIN,
        style: Style::Equals,
        key: "fs.protected_symlinks",
        value: "1",
        why: "closes the classic /tmp symlink race",
    },
    Setting {
        path: SYSCTL_DROPIN,
        style: Style::Equals,
        key: "fs.suid_dumpable",
        value: "0",
        why: "a core dump from a setuid program can contain credentials",
    },
    Setting {
        path: SYSCTL_DROPIN,
        style: Style::Equals,
        key: "fs.protected_fifos",
        value: "2",
        why: "closes the same race as protected_symlinks, for named pipes",
    },
    Setting {
        path: SYSCTL_DROPIN,
        style: Style::Equals,
        key: "fs.protected_regular",
        value: "2",
        why: "stops a world-writable directory being used to hijack a file another user writes",
    },
    Setting {
        path: SYSCTL_DROPIN,
        style: Style::Equals,
        key: "kernel.kptr_restrict",
        value: "2",
        why: "hides kernel addresses from /proc, which an exploit needs to aim",
    },
    Setting {
        path: SYSCTL_DROPIN,
        style: Style::Equals,
        key: "kernel.yama.ptrace_scope",
        value: "1",
        why: "stops one process attaching a debugger to another and reading its memory",
    },
    Setting {
        path: SYSCTL_DROPIN,
        style: Style::Equals,
        key: "kernel.perf_event_paranoid",
        value: "3",
        why: "the performance subsystem has been a reliable source of privilege escalation",
    },
    Setting {
        path: SYSCTL_DROPIN,
        style: Style::Equals,
        key: "kernel.unprivileged_bpf_disabled",
        value: "1",
        why: "unprivileged BPF loads attacker bytecode into the kernel",
    },
    Setting {
        path: SYSCTL_DROPIN,
        style: Style::Equals,
        key: "net.core.bpf_jit_harden",
        value: "2",
        why: "hardens whatever BPF does get loaded against JIT spraying",
    },
    Setting {
        path: SYSCTL_DROPIN,
        style: Style::Equals,
        key: "kernel.core_uses_pid",
        value: "1",
        why: "core dumps do not overwrite each other, so evidence survives",
    },
    Setting {
        path: SYSCTL_DROPIN,
        style: Style::Equals,
        key: "vm.mmap_min_addr",
        value: "65536",
        why: "stops a null-pointer dereference in the kernel being turned into code execution",
    },
    Setting {
        path: SYSCTL_DROPIN,
        style: Style::Equals,
        key: "net.ipv4.conf.default.rp_filter",
        value: "1",
        why: "as for all interfaces, applied to any added later",
    },
    Setting {
        path: SYSCTL_DROPIN,
        style: Style::Equals,
        key: "net.ipv4.conf.default.log_martians",
        value: "1",
        why: "as for all interfaces, applied to any added later",
    },
    Setting {
        path: SYSCTL_DROPIN,
        style: Style::Equals,
        key: "net.ipv4.conf.default.secure_redirects",
        value: "0",
        why: "as for all interfaces, applied to any added later",
    },
    Setting {
        path: SYSCTL_DROPIN,
        style: Style::Equals,
        key: "net.ipv4.icmp_echo_ignore_all",
        value: "0",
        why: "left responding on purpose - a scored check often pings the machine",
    },
    Setting {
        path: SYSCTL_DROPIN,
        style: Style::Equals,
        key: "net.ipv4.tcp_rfc1337",
        value: "1",
        why: "drops packets that arrive for a connection already in TIME_WAIT",
    },
    Setting {
        path: SYSCTL_DROPIN,
        style: Style::Equals,
        key: "net.ipv6.conf.default.accept_redirects",
        value: "0",
        why: "as for IPv4, applied to any interface added later",
    },
    Setting {
        path: SYSCTL_DROPIN,
        style: Style::Equals,
        key: "net.ipv6.conf.default.accept_source_route",
        value: "0",
        why: "as for IPv4, applied to any interface added later",
    },
    Setting {
        path: SYSCTL_DROPIN,
        style: Style::Equals,
        key: "net.ipv6.conf.all.accept_ra",
        value: "0",
        why: "a router advertisement can move the default route without authentication",
    },
    Setting {
        path: SYSCTL_DROPIN,
        style: Style::Equals,
        key: "net.ipv6.conf.default.accept_ra",
        value: "0",
        why: "as above, for interfaces added later",
    },
    Setting {
        path: SYSCTL_DROPIN,
        style: Style::Equals,
        key: "net.ipv4.conf.all.forwarding",
        value: "0",
        why: "the modern spelling of ip_forward; both are written so either check passes",
    },
    // --- Account ageing defaults --------------------------------------------
    Setting {
        path: LOGIN_DEFS,
        style: Style::Space,
        key: "PASS_MAX_DAYS",
        value: "90",
        why: "passwords expire; the stock value is 99999, which is never",
    },
    Setting {
        path: LOGIN_DEFS,
        style: Style::Space,
        key: "PASS_MIN_DAYS",
        value: "2",
        why: "stops a user cycling straight back to the old password",
    },
    Setting {
        path: LOGIN_DEFS,
        style: Style::Space,
        key: "PASS_WARN_AGE",
        value: "14",
        why: "warns before the account locks rather than after",
    },
    Setting {
        path: LOGIN_DEFS,
        style: Style::Space,
        key: "UMASK",
        value: "027",
        why: "new files are not world-readable by default",
    },
    Setting {
        path: LOGIN_DEFS,
        style: Style::Space,
        key: "ENCRYPT_METHOD",
        value: "SHA512",
        why: "the hash new passwords are stored with",
    },
    Setting {
        path: LOGIN_DEFS,
        style: Style::Space,
        key: "LOGIN_RETRIES",
        value: "5",
        why: "attempts allowed at a console login prompt",
    },
    Setting {
        path: LOGIN_DEFS,
        style: Style::Space,
        key: "LOGIN_TIMEOUT",
        value: "60",
        why: "an abandoned login prompt does not hold the terminal open",
    },
    Setting {
        path: LOGIN_DEFS,
        style: Style::Space,
        key: "SHA_CRYPT_MIN_ROUNDS",
        value: "640000",
        why: "makes each offline guess of a stolen hash cost more",
    },
];

/// Services that should not be running on a competition image.
///
/// Each is a unit name and the reason, which lands in the run log. Every one of
/// these either sends credentials in clear text, accepts unauthenticated
/// connections, or exists only to serve files off a machine that is not
/// supposed to be a server. One entry is a target, not a service: masking
/// `ctrl-alt-del.target` only stops the console key from rebooting, and must
/// never grow into masking reboot itself or the GUI login.
pub const PROHIBITED_SERVICES: &[(&str, &str)] = &[
    // --- clear-text remote access -------------------------------------------
    ("telnet.socket", "sends the password in clear text"),
    ("telnetd.service", "sends the password in clear text"),
    (
        "inetutils-telnetd.service",
        "sends the password in clear text",
    ),
    ("rsh.socket", "sends the password in clear text"),
    ("rlogin.socket", "sends the password in clear text"),
    ("rexec.socket", "sends the password in clear text"),
    ("rsh-server.service", "sends the password in clear text"),
    // --- file transfer with weak or no authentication -----------------------
    ("vsftpd.service", "FTP sends the password in clear text"),
    ("proftpd.service", "FTP sends the password in clear text"),
    ("pure-ftpd.service", "FTP sends the password in clear text"),
    ("tftpd-hpa.service", "TFTP has no authentication at all"),
    ("atftpd.service", "TFTP has no authentication at all"),
    (
        "rsync.service",
        "rsync as a daemon serves files with no authentication by default",
    ),
    ("nfs-server.service", "exports a filesystem to the network"),
    (
        "nfs-kernel-server.service",
        "exports a filesystem to the network",
    ),
    (
        "rpcbind.service",
        "reachable RPC surface with no authentication",
    ),
    (
        "rpcbind.socket",
        "reachable RPC surface with no authentication",
    ),
    // --- directory and name services ----------------------------------------
    (
        "ypserv.service",
        "NIS distributes the password database over the network",
    ),
    (
        "ypbind.service",
        "NIS client; binds to whichever server answers first",
    ),
    (
        "nis.service",
        "NIS distributes the password database over the network",
    ),
    (
        "slapd.service",
        "an LDAP directory server on a machine that is not one",
    ),
    (
        "bind9.service",
        "an open resolver is an amplification vector",
    ),
    (
        "named.service",
        "an open resolver is an amplification vector",
    ),
    ("dnsmasq.service", "a DNS and DHCP server on a workstation"),
    (
        "isc-dhcp-server.service",
        "a rogue DHCP server can redirect the whole subnet",
    ),
    (
        "avahi-daemon.service",
        "advertises the machine and its services on the LAN",
    ),
    (
        "avahi-daemon.socket",
        "advertises the machine and its services on the LAN",
    ),
    // --- servers a workstation is not --------------------------------------
    ("nginx.service", "a web server on a machine that is not one"),
    (
        "apache2.service",
        "a web server on a machine that is not one",
    ),
    ("httpd.service", "a web server on a machine that is not one"),
    (
        "lighttpd.service",
        "a web server on a machine that is not one",
    ),
    (
        "smbd.service",
        "SMB file sharing on a machine that is not a file server",
    ),
    (
        "nmbd.service",
        "NetBIOS name service, the SMB discovery half",
    ),
    ("dovecot.service", "an IMAP/POP server"),
    ("postfix.service", "an MTA that will relay if misconfigured"),
    ("exim4.service", "an MTA that will relay if misconfigured"),
    (
        "sendmail.service",
        "an MTA that will relay if misconfigured",
    ),
    ("squid.service", "an open proxy"),
    (
        "snmpd.service",
        "the default community string is a password everyone knows",
    ),
    (
        "cups.service",
        "a network print server on a machine that is not one",
    ),
    (
        "cups-browsed.service",
        "discovers and trusts printers advertised on the LAN",
    ),
    (
        "cups.socket",
        "a network print server on a machine that is not one",
    ),
    // --- remote desktop, which is rarely wanted and always noisy ------------
    (
        "vncserver.service",
        "VNC has no transport encryption of its own",
    ),
    (
        "x11vnc.service",
        "VNC has no transport encryption of its own",
    ),
    ("vino-server.service", "screen sharing left on by default"),
    (
        "xrdp.service",
        "remote desktop; keep only if the README asks for it",
    ),
    // --- superservers, which start whichever of the above are configured ----
    (
        "xinetd.service",
        "starts whichever of the above are configured under it",
    ),
    (
        "openbsd-inetd.service",
        "starts whichever of the above are configured under it",
    ),
    (
        "inetd.service",
        "starts whichever of the above are configured under it",
    ),
    // --- local surface that is scored, and unused on a competition image ----
    (
        "bluetooth.service",
        "a wireless attack surface on a virtual machine",
    ),
    (
        "atd.service",
        "a second scheduler, less visible than cron and just as capable",
    ),
    (
        "apport.service",
        "crash reports can carry memory contents off the machine",
    ),
    ("whoopsie.service", "sends crash reports to Canonical"),
    (
        "kerneloops.service",
        "sends kernel oops reports off the machine",
    ),
    (
        "speech-dispatcher.service",
        "unused on a server, and runs as a daemon",
    ),
    (
        "ModemManager.service",
        "manages hardware a virtual machine does not have",
    ),
    (
        "autofs.service",
        "mounts filesystems automatically, including removable media",
    ),
    (
        "zeitgeist-fts.service",
        "activity logger frequently repurposed as a keylogger",
    ),
    // --- boot and crash handling --------------------------------------------
    // STIG: UBTU-22-211015
    (
        "ctrl-alt-del.target",
        "Ctrl-Alt-Del on a text console reboots with no login; reboot.target itself is untouched",
    ),
    // STIG: UBTU-22-213015
    (
        "kdump-tools.service",
        "a crash dump copies all of memory, keys and password hashes included, to /var/crash",
    ),
];

/// Services that must keep running whatever else is disabled.
///
/// Masking any of these ends the round: `ssh` is often how the image is
/// administered, and the rest carry the run itself.
pub const NEVER_DISABLE: &[&str] = &[
    // The CyberPatriot scoring engine. Disabling it is the single worst thing
    // this tool could do - the round stops being scored.
    "ccsclient",
    "cyberpatriot",
    // Core system units. Masking any of these makes the image unbootable.
    "systemd-journald",
    "systemd-logind",
    "systemd-udevd",
    "dbus",
    "polkit",
    "systemd-resolved",
    "systemd-networkd",
    "NetworkManager",
    "networking",
    "cron",
    "rsyslog",
    "auditd",
    "ufw",
    "apparmor",
    "sudo",
];

/// Units a README-critical unit cannot work without. When the README marks the
/// key critical, these are protected and started with it, before anything is
/// masked. Without this, a README that required NFS kept nfs-server running
/// while `rpcbind.service` and `rpcbind.socket` (both in PROHIBITED_SERVICES)
/// were masked, so NFSv3 clients could not reach the portmapper and every
/// mount failed. Same shape as the Windows table.
pub const SERVICE_DEPENDENCIES: &[(&str, &[&str])] =
    &[("nfs-server.service", &["rpcbind.service", "rpcbind.socket"])];

/// Where the module blacklist is written.
///
/// `install <module> /bin/false` is what actually prevents loading; `blacklist`
/// alone only stops *automatic* loading and is bypassed by an explicit
/// `modprobe`. Both are written, because a scored check may look for either.
pub const MODPROBE_DROPIN: &str = "/etc/modprobe.d/99-pinnacle.conf";

/// Kernel modules to prevent loading, and why.
///
/// The filesystem drivers are the CIS list: none of them is used by a
/// competition image, each is a parser reachable from a mountable device, and
/// several have had memory-corruption bugs. The network protocols are the same
/// argument - a workstation speaks TCP and UDP.
///
/// `usb-storage` is the one to think about before applying: on a physical
/// machine it stops USB drives working, which is the point, but it would also
/// stop a legitimate one. On the virtual machine a round runs on there is no
/// USB device to lose.
pub const MODULES_TO_BLOCK: &[(&str, &str)] = &[
    // Unused filesystem drivers, each reachable by mounting a crafted image.
    ("cramfs", "unused filesystem driver"),
    ("freevxfs", "unused filesystem driver"),
    ("jffs2", "unused filesystem driver"),
    ("hfs", "unused filesystem driver"),
    ("hfsplus", "unused filesystem driver"),
    ("squashfs", "unused filesystem driver"),
    ("udf", "unused filesystem driver"),
    // vfat is deliberately absent. CIS leaves it out too: a UEFI machine mounts
    // /boot/efi as vfat, and blocking the module there stops the image booting.
    // "Unused filesystem" has to mean unused, not merely unfamiliar.
    // Unused network protocols, each a kernel-level parser on the wire.
    ("dccp", "unused network protocol"),
    ("sctp", "unused network protocol"),
    ("rds", "unused network protocol"),
    ("tipc", "unused network protocol"),
    // Hardware a virtual machine does not have, or should not use.
    (
        "usb-storage",
        "removable storage is a route in and a route out",
    ),
    ("firewire-core", "DMA over FireWire can read all of memory"),
    (
        "bluetooth",
        "a wireless attack surface on a virtual machine",
    ),
];

/// Arguments every kernel entry must boot with, as `(name, value, why)`.
///
/// Security Hardening writes them into both `GRUB_CMDLINE_LINUX` (every entry,
/// recovery included) and `GRUB_CMDLINE_LINUX_DEFAULT` in `/etc/default/grub`,
/// keeping whatever arguments are already there, then runs `update-grub` if
/// `grub.cfg` lacks them. Each must be one shell-safe token: the value sits
/// inside a quoted shell string.
pub const KERNEL_BOOT_ARGS: &[(&str, &str, &str)] = &[
    // STIG: UBTU-22-212015
    (
        "audit",
        "1",
        "processes that start before auditd are audited too, so early boot leaves a record",
    ),
];

/// One GSettings key enforced through the dconf system database by Security
/// Hardening (`dconf_ops`): written to `local.d/00-pinnacle`, locked, compiled.
pub struct DesktopSetting {
    /// GSettings schema id. Its dconf directory is the id with dots as slashes.
    pub schema: &'static str,
    pub key: &'static str,
    /// Typed GVariant text (`@as []`, `uint32 600`, `true`): what the keyfile
    /// holds *and* what `gsettings get` prints, so one string is both the write
    /// and the expected read-back. An untyped `600` is int32, which a uint32 key
    /// silently ignores.
    pub value: &'static str,
    /// The type `gsettings range` reports (`as`, `u`, `b`). A row whose key is
    /// missing or typed differently on this machine is skipped, not written.
    pub gtype: &'static str,
    /// True for a row that turns on the screen lock, which can lock out an
    /// auto-login account with no password. Security Hardening decides per
    /// machine whether such rows apply.
    pub session_lock: bool,
    /// What the setting is for, in words, for the run log.
    pub why: &'static str,
}

impl DesktopSetting {
    /// `org.gnome.desktop.session` -> `org/gnome/desktop/session`. True for every
    /// non-relocatable schema; a relocatable one must not be added here.
    pub fn dir(&self) -> String {
        self.schema.replace('.', "/")
    }
}

/// Desktop settings enforced through the dconf system database.
///
/// Each row is gated on its schema key existing with the expected type
/// (`gsettings range`), so GNOME and Cinnamon rows sit side by side: Ubuntu
/// gets the GNOME row, Linux Mint (Cinnamon, not GNOME) gets the Cinnamon row,
/// and a machine with no GUI gets neither.
///
/// The `session_lock` rows (UBTU-22-271020, 271025) are dropped for the whole
/// run when an auto-login account has no usable password (Security Hardening
/// decides this, not `dconf_ops`). The values are typed because the keys are
/// uint32.
pub const DESKTOP_SETTINGS: &[DesktopSetting] = &[
    // STIG: UBTU-22-271030
    DesktopSetting {
        schema: "org.gnome.settings-daemon.plugins.media-keys",
        key: "logout",
        value: "@as []",
        gtype: "as",
        session_lock: false,
        why: "Ctrl-Alt-Delete in a GNOME session does nothing, rather than opening the log-out and restart dialog",
    },
    // STIG: UBTU-22-271030
    DesktopSetting {
        schema: "org.cinnamon.desktop.keybindings.media-keys",
        key: "logout",
        value: "@as []",
        gtype: "as",
        session_lock: false,
        why: "Ctrl-Alt-Delete in a Cinnamon session (Linux Mint) does nothing, rather than opening the log-out dialog",
    },
    // STIG: UBTU-22-271020
    DesktopSetting {
        schema: "org.gnome.desktop.screensaver",
        key: "lock-enabled",
        value: "true",
        gtype: "b",
        session_lock: true,
        why: "the GNOME screen saver locks the session, which stays locked until the user's password is entered",
    },
    // STIG: UBTU-22-271025
    DesktopSetting {
        schema: "org.gnome.desktop.screensaver",
        key: "lock-delay",
        value: "uint32 0",
        gtype: "u",
        session_lock: true,
        why: "the GNOME session locks the moment the screen saver starts, with no grace period",
    },
    // STIG: UBTU-22-271025
    DesktopSetting {
        schema: "org.gnome.desktop.session",
        key: "idle-delay",
        value: "uint32 600",
        gtype: "u",
        session_lock: true,
        why: "a GNOME session idle for 10 minutes starts the screen saver, and so locks",
    },
    // STIG: UBTU-22-271020
    DesktopSetting {
        schema: "org.cinnamon.desktop.screensaver",
        key: "lock-enabled",
        value: "true",
        gtype: "b",
        session_lock: true,
        why: "the Cinnamon screen saver (Linux Mint) locks the session until the user's password is entered",
    },
    // STIG: UBTU-22-271025
    DesktopSetting {
        schema: "org.cinnamon.desktop.screensaver",
        key: "lock-delay",
        value: "uint32 0",
        gtype: "u",
        session_lock: true,
        why: "the Cinnamon session locks the moment the screen saver starts",
    },
    // STIG: UBTU-22-271025
    DesktopSetting {
        schema: "org.cinnamon.desktop.session",
        key: "idle-delay",
        value: "uint32 600",
        gtype: "u",
        session_lock: true,
        why: "a Cinnamon session idle for 10 minutes starts the screen saver, and so locks",
    },
];

/// Files whose permissions are scored, as `(path, octal mode, owner:group, why)`.
///
/// These are the ones a competition image ships wrong often enough to be worth
/// checking every run. `/etc/shadow` is the one that matters most: at 0644 every
/// user on the machine can read the password hashes and take them away to crack
/// offline, and nothing about the system behaves differently, so it is
/// invisible until someone looks.
pub const CRITICAL_FILE_MODES: &[(&str, u32, &str, &str)] = &[
    (
        "/etc/passwd",
        0o644,
        "root:root",
        "world-readable by design; must not be writable",
    ),
    (
        "/etc/passwd-",
        0o644,
        "root:root",
        "the backup is as sensitive as the file",
    ),
    (
        "/etc/group",
        0o644,
        "root:root",
        "world-readable by design; must not be writable",
    ),
    (
        "/etc/group-",
        0o644,
        "root:root",
        "the backup is as sensitive as the file",
    ),
    (
        "/etc/shadow",
        0o640,
        "root:shadow",
        "holds the password hashes",
    ),
    (
        "/etc/shadow-",
        0o640,
        "root:shadow",
        "the backup holds them too",
    ),
    (
        "/etc/gshadow",
        0o640,
        "root:shadow",
        "holds the group password hashes",
    ),
    (
        "/etc/gshadow-",
        0o640,
        "root:shadow",
        "the backup holds them too",
    ),
    (
        "/etc/ssh/sshd_config",
        0o600,
        "root:root",
        "readable config tells an attacker what is allowed",
    ),
    (
        "/etc/crontab",
        0o600,
        "root:root",
        "a writable crontab is root access",
    ),
    (
        "/etc/cron.hourly",
        0o700,
        "root:root",
        "a writable cron directory is root access",
    ),
    (
        "/etc/cron.daily",
        0o700,
        "root:root",
        "a writable cron directory is root access",
    ),
    (
        "/etc/cron.weekly",
        0o700,
        "root:root",
        "a writable cron directory is root access",
    ),
    (
        "/etc/cron.monthly",
        0o700,
        "root:root",
        "a writable cron directory is root access",
    ),
    (
        "/etc/cron.d",
        0o700,
        "root:root",
        "a writable cron directory is root access",
    ),
    (
        "/boot/grub/grub.cfg",
        0o600,
        "root:root",
        "the boot configuration can add kernel arguments",
    ),
];

/// Files in a home directory that grant access without a password.
///
/// `.rhosts` and `.shosts` name hosts whose users may log in as this account
/// with no credential at all. `.netrc` stores a password in clear text. None of
/// them is legitimate on a competition image.
pub const DANGEROUS_DOTFILES: &[(&str, &str)] = &[
    (
        ".rhosts",
        "lets named hosts log in as this user with no password",
    ),
    (".shosts", "the SSH equivalent of .rhosts"),
    (".netrc", "stores a password in clear text"),
    (
        ".forward",
        "silently forwards this account's mail off the machine",
    ),
];

/// Display names a README might use, mapped to the systemd unit.
///
/// A README writes "SSH" or "Secure Shell", not "ssh.service", and is
/// inconsistent about which. Resolving through this table is what keeps two
/// tasks from disagreeing about whether the README protected something.
pub const SERVICE_NAME_MAP: &[(&str, &str)] = &[
    ("SSH", "ssh.service"),
    ("SSHD", "ssh.service"),
    ("Secure Shell", "ssh.service"),
    ("OpenSSH", "ssh.service"),
    ("OpenSSH Server", "ssh.service"),
    ("Remote Desktop", "xrdp.service"),
    ("RDP", "xrdp.service"),
    ("XRDP", "xrdp.service"),
    ("VNC", "vncserver.service"),
    ("Apache", "apache2.service"),
    ("Apache2", "apache2.service"),
    ("HTTP Server", "apache2.service"),
    ("Web Server", "apache2.service"),
    ("Nginx", "nginx.service"),
    ("MySQL", "mysql.service"),
    ("MariaDB", "mariadb.service"),
    ("PostgreSQL", "postgresql.service"),
    ("Samba", "smbd.service"),
    ("SMB", "smbd.service"),
    ("CUPS", "cups.service"),
    ("Printing", "cups.service"),
    ("FTP", "vsftpd.service"),
    ("vsftpd", "vsftpd.service"),
    // The Mint 21 Training Round 2 key calls it "VSFTP". Without this a README
    // naming that service as critical would not protect it, and it would be
    // masked: a -5 penalty.
    ("VSFTP", "vsftpd.service"),
    ("Telnet", "telnet.socket"),
    ("NFS", "nfs-server.service"),
    // Debian's package and its alias unit. Without these, a README naming NFS
    // protected nfs-server.service while the PROHIBITED_SERVICES entry
    // nfs-kernel-server.service resolved to itself and was masked.
    ("nfs-kernel-server", "nfs-server.service"),
    ("nfs-server", "nfs-server.service"),
    ("openssh-server", "ssh.service"),
    ("nfs-kernel-server.service", "nfs-server.service"),
    ("DNS", "bind9.service"),
    ("BIND", "bind9.service"),
    ("Postfix", "postfix.service"),
    ("Mail Server", "postfix.service"),
    ("Cron", "cron.service"),
    ("Auditd", "auditd.service"),
    ("Firewall", "ufw.service"),
    ("UFW", "ufw.service"),
    ("CCS Client", "ccsclient.service"),
];

/// Software a README may name, mapped to the apt package that provides it.
///
/// The README writes what a person calls the program; `apt` wants the package.
/// Without this table "Firefox" resolves to nothing and a required install is
/// silently skipped.
pub const PACKAGE_IDS: &[(&str, &str)] = &[
    ("Firefox", "firefox"),
    ("Mozilla Firefox", "firefox"),
    ("Chromium", "chromium-browser"),
    ("Google Chrome", "google-chrome-stable"),
    ("Thunderbird", "thunderbird"),
    ("LibreOffice", "libreoffice"),
    ("VLC", "vlc"),
    ("VLC Media Player", "vlc"),
    ("GIMP", "gimp"),
    ("Audacity", "audacity"),
    ("Wireshark", "wireshark"),
    ("Nmap", "nmap"),
    ("ClamAV", "clamav"),
    ("OpenSSH Server", "openssh-server"),
    ("Apache", "apache2"),
    ("Apache2", "apache2"),
    ("Nginx", "nginx"),
    ("MySQL", "mysql-server"),
    ("MariaDB", "mariadb-server"),
    ("PostgreSQL", "postgresql"),
    ("Samba", "samba"),
    ("vsftpd", "vsftpd"),
    ("VSFTP", "vsftpd"),
    ("Python", "python3"),
    ("Python3", "python3"),
    ("X2Go", "x2goserver"),
    ("X2GO Server", "x2goserver"),
    // Scripting runtimes a README may require. Perl in particular: the Ubuntu
    // 22.04 Exhibition Round names it as required software and scores -5 for
    // removing it, and an unresolved name is an install this tool cannot make.
    ("Perl", "perl"),
    ("Ruby", "ruby"),
    ("PHP", "php"),
    ("OpenJDK", "default-jdk"),
    ("Java", "default-jre"),
    ("Node.js", "nodejs"),
    ("NodeJS", "nodejs"),
    ("Git", "git"),
    ("Vim", "vim"),
    ("Emacs", "emacs"),
    ("curl", "curl"),
    ("Wget", "wget"),
    ("Auditd", "auditd"),
    ("UFW", "ufw"),
    ("Fail2ban", "fail2ban"),
    ("AIDE", "aide"),
    ("rkhunter", "rkhunter"),
    ("chkrootkit", "chkrootkit"),
];

/// Packages that are never legitimate on a competition image.
///
/// Removed whether or not the README names them - which is the point: a README
/// lists what is *required*, and the planted tools are exactly the ones it will
/// not mention. Each is either a remote-access backdoor, a password cracker, or
/// a clear-text network service.
pub const ALWAYS_PROHIBITED: &[(&str, &str)] = &[
    ("john", "password cracker"),
    ("john-data", "password cracker data files"),
    ("hydra", "network login brute-forcer"),
    ("hydra-gtk", "network login brute-forcer"),
    ("medusa", "network login brute-forcer"),
    ("hashcat", "password cracker"),
    ("ophcrack", "password cracker"),
    ("aircrack-ng", "wireless key cracker"),
    ("ettercap-text-only", "man-in-the-middle tool"),
    ("ettercap-graphical", "man-in-the-middle tool"),
    // The front ends depend on -common, which owns /usr/bin/ettercap; purging
    // only them leaves the tool on disk and the scored check still fails.
    ("ettercap-common", "man-in-the-middle tool"),
    // Freeciv ships as a metapackage plus separately installed clients and
    // data, so purging `freeciv` alone leaves the game runnable.
    ("freeciv", "game"),
    ("freeciv-client-gtk3", "game client"),
    ("freeciv-client-qt", "game client"),
    ("freeciv-client-sdl", "game client"),
    ("freeciv-client-extras", "game client extras"),
    ("freeciv-server", "game server"),
    ("freeciv-data", "game data"),
    ("freeciv-ruleset-tools", "game ruleset tools"),
    ("nikto", "web vulnerability scanner"),
    (
        "netcat-traditional",
        "raw network listener, the classic backdoor",
    ),
    ("telnetd", "clear-text remote shell"),
    ("inetutils-telnetd", "clear-text remote shell"),
    ("rsh-server", "clear-text remote shell"),
    ("rsh-client", "clear-text remote shell client"),
    ("talk", "clear-text chat service"),
    ("talkd", "clear-text chat service"),
    ("finger", "leaks who is logged in and when"),
    ("tftpd-hpa", "file transfer with no authentication"),
    ("nis", "distributes the password database over the network"),
    (
        "ypserv",
        "distributes the password database over the network",
    ),
    (
        "zeitgeist",
        "activity logger frequently repurposed as a keylogger",
    ),
    ("logkeys", "keylogger"),
    ("crack", "password cracker"),
    (
        "wireshark",
        "packet capture; a monitoring tool, not a workstation tool",
    ),
    ("kismet", "wireless sniffer"),
    ("nmap", "network scanner"),
    ("zenmap", "network scanner"),
    ("aisleriot", "game (solitaire collection)"),
    ("doona", "network protocol fuzzer"),
    ("xprobe", "OS fingerprinting scanner"),
];

/// Packages the STIG wants on every image, installed by Software Management
/// and never purged, whatever the README prohibits.
pub const BASELINE_PACKAGES: &[(&str, &str)] = &[
    // STIG: UBTU-22-431010
    (
        "apparmor",
        "STIG UBTU-22-431010: mandatory access control confines a compromised service",
    ),
    // STIG: UBTU-22-412025
    (
        "vlock",
        "STIG UBTU-22-412025: lets a user lock a text-console session",
    ),
];

/// Packages that provide a unit, installed only when the README marks that
/// unit critical: `(package, unit, why)`. Service Management installs them
/// before it protects the unit, so Firewall and Security Hardening (which
/// run later) see the service.
pub const CRITICAL_UNIT_PACKAGES: &[(&str, &str, &str)] = &[
    // STIG: UBTU-22-255010
    (
        "openssh-server",
        "ssh.service",
        "STIG UBTU-22-255010: the README requires SSH",
    ),
];

/// Packages purged unless the README marks the unit they provide critical:
/// `(package, unit, why)`.
pub const README_GATED_PACKAGES: &[(&str, &str, &str)] = &[
    // STIG: UBTU-22-215040
    (
        "nfs-kernel-server",
        "nfs-server.service",
        "STIG UBTU-22-215040: exports a filesystem to the network",
    ),
];

/// Accounts that must never be removed or expired, whatever the README says.
/// A password lock on a *blank* hash is allowed (UBTU-22-611065), because
/// services never authenticate with a password.
///
/// A README lists the *human* users. Acting on the difference without this
/// exclusion would delete every system account on the image - which is how a
/// tool bricks a machine in one step.
pub const SYSTEM_ACCOUNTS: &[&str] = &[
    "root",
    "daemon",
    "bin",
    "sys",
    "sync",
    "games",
    "man",
    "lp",
    "mail",
    "news",
    "uucp",
    "proxy",
    "www-data",
    "backup",
    "list",
    "irc",
    "gnats",
    "nobody",
    "systemd-network",
    "systemd-resolve",
    "systemd-timesync",
    "messagebus",
    "syslog",
    "_apt",
    "tss",
    "uuidd",
    "tcpdump",
    "avahi-autoipd",
    "usbmux",
    "dnsmasq",
    "kernoops",
    "avahi",
    "cups-pk-helper",
    "rtkit",
    "whoopsie",
    "sssd",
    "speech-dispatcher",
    "nm-openvpn",
    "saned",
    "colord",
    "geoclue",
    "pulse",
    "gnome-initial-setup",
    "hplip",
    "gdm",
    "sshd",
    "lightdm",
    "polkitd",
    "nvidia-persistenced",
];

/// The lowest uid the shadow suite gives to a human account.
///
/// Ubuntu and Debian start regular accounts at 1000; everything below is a
/// system account created by a package. `nobody` is the exception at 65534,
/// which is why it is also listed above by name.
pub const FIRST_HUMAN_UID: u32 = 1000;

/// The group that grants administrative rights.
///
/// Debian and Ubuntu use `sudo`; Red Hat and its derivatives use `wheel`. Both
/// are checked, because a README says "administrator" and means whichever the
/// image uses.
pub const ADMIN_GROUPS: &[&str] = &["sudo", "wheel", "admin"];

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    /// A duplicate key means one of the two is dead code, and which one wins
    /// depends on iteration order. The Windows table had exactly this bug.
    #[test]
    fn no_setting_is_defined_twice() {
        let mut seen = HashSet::new();
        for s in HARDENING_SETTINGS {
            assert!(
                seen.insert((s.path, s.key)),
                "{} is set twice in {}",
                s.key,
                s.path
            );
        }
    }

    /// A sysctl key written with `Style::Space` produces `net.ipv4.ip_forward 0`,
    /// which sysctl ignores silently - the setting reads as applied and does
    /// nothing.
    #[test]
    fn every_setting_uses_the_style_its_file_expects() {
        for s in HARDENING_SETTINGS {
            let expected = if s.path == SYSCTL_DROPIN {
                Style::Equals
            } else {
                Style::Space
            };
            assert_eq!(
                s.style, expected,
                "{} in {} has the wrong style",
                s.key, s.path
            );
        }
    }

    /// A sysctl setting whose key is not dotted is almost certainly a typo, and
    /// sysctl accepts unknown keys in a file without complaint.
    #[test]
    fn sysctl_keys_look_like_sysctl_keys() {
        for s in HARDENING_SETTINGS
            .iter()
            .filter(|s| s.path == SYSCTL_DROPIN)
        {
            assert!(
                s.key.contains('.') && !s.key.contains(' '),
                "{} does not look like a sysctl key",
                s.key
            );
        }
    }

    #[test]
    fn every_setting_says_why_it_exists() {
        for s in HARDENING_SETTINGS {
            assert!(!s.why.is_empty(), "{} has no reason recorded", s.key);
            assert!(!s.value.is_empty(), "{} has no value", s.key);
        }
    }

    /// UBTU-22-255030 / 255035: on OpenSSH >= 8.2 a count of 0 turns
    /// unresponsive-client termination off.
    #[test]
    fn ssh_drops_unresponsive_clients_within_ten_minutes() {
        let find = |k: &str| {
            HARDENING_SETTINGS
                .iter()
                .find(|s| s.path == SSHD_DROPIN && s.key == k)
                .unwrap_or_else(|| panic!("{k} missing"))
        };
        assert_eq!(
            find("ClientAliveCountMax").value,
            "1",
            "0 disables the check on OpenSSH >= 8.2"
        );
        let interval: u32 = find("ClientAliveInterval").value.parse().unwrap();
        assert!((1..=600).contains(&interval));
    }

    /// The catastrophic case. `ccsclient` is the scoring engine; a prohibited
    /// entry that also appears on the protected list would come down to which
    /// check ran first.
    #[test]
    fn nothing_is_both_prohibited_and_protected() {
        for (unit, _) in PROHIBITED_SERVICES {
            let stem = unit.split('.').next().unwrap();
            assert!(
                !NEVER_DISABLE.iter().any(|p| p.eq_ignore_ascii_case(stem)),
                "{unit} is on both the prohibited and the never-disable list"
            );
        }
    }

    #[test]
    fn prohibited_services_are_named_as_units() {
        let mut seen = HashSet::new();
        for (unit, why) in PROHIBITED_SERVICES {
            assert!(
                unit.contains('.'),
                "{unit} is missing its unit type; systemctl would guess .service"
            );
            assert!(!why.is_empty(), "{unit} has no reason recorded");
            assert!(seen.insert(*unit), "{unit} is listed twice");
        }
    }

    #[test]
    fn the_kernel_audits_from_boot() {
        assert!(
            KERNEL_BOOT_ARGS
                .iter()
                .any(|(n, v, _)| *n == "audit" && *v == "1")
        );
    }

    #[test]
    fn kernel_boot_args_are_single_shell_safe_tokens() {
        for (name, value, why) in KERNEL_BOOT_ARGS {
            for text in [name, value] {
                assert!(!text.is_empty(), "{name}={value} has an empty part");
                assert!(
                    !text
                        .contains(|c: char| c.is_whitespace()
                            || matches!(c, '"' | '\'' | '$' | '`' | '\\')),
                    "{name}={value} would break the quoted shell string"
                );
            }
            assert!(!name.contains('='), "{name} must not contain '='");
            assert!(!why.is_empty(), "{name} has no reason recorded");
        }
    }

    #[test]
    fn ctrl_alt_del_logout_is_unbound_on_gnome_and_cinnamon() {
        for schema in [
            "org.gnome.settings-daemon.plugins.media-keys",
            "org.cinnamon.desktop.keybindings.media-keys",
        ] {
            let row = DESKTOP_SETTINGS
                .iter()
                .find(|r| r.schema == schema && r.key == "logout")
                .unwrap_or_else(|| panic!("no logout row for {schema}"));
            assert_eq!(row.value, "@as []");
            assert_eq!(row.gtype, "as");
        }
    }

    #[test]
    fn the_session_lock_rows_match_the_stig_on_gnome_and_cinnamon() {
        let find = |schema: &str, key: &str| {
            DESKTOP_SETTINGS
                .iter()
                .find(|r| r.schema == schema && r.key == key)
                .unwrap_or_else(|| panic!("no {key} row for {schema}"))
        };
        for schema in [
            "org.gnome.desktop.screensaver",
            "org.cinnamon.desktop.screensaver",
        ] {
            let on = find(schema, "lock-enabled");
            assert_eq!((on.value, on.gtype), ("true", "b"));
            let delay = find(schema, "lock-delay");
            assert_eq!((delay.value, delay.gtype), ("uint32 0", "u"));
            assert!(on.session_lock && delay.session_lock);
        }
        for schema in ["org.gnome.desktop.session", "org.cinnamon.desktop.session"] {
            let idle = find(schema, "idle-delay");
            assert_eq!((idle.value, idle.gtype), ("uint32 600", "u"));
            assert!(idle.session_lock);
        }
    }

    #[test]
    fn only_the_screen_lock_rows_are_marked_session_lock() {
        let lock_keys = ["lock-enabled", "lock-delay", "idle-delay"];
        for r in DESKTOP_SETTINGS {
            assert_eq!(
                r.session_lock,
                lock_keys.contains(&r.key),
                "{} {}",
                r.schema,
                r.key
            );
            if r.key == "logout" {
                assert!(!r.session_lock);
            }
        }
    }

    #[test]
    fn no_desktop_setting_is_defined_twice() {
        let mut seen = std::collections::HashSet::new();
        for r in DESKTOP_SETTINGS {
            assert!(
                seen.insert((r.schema, r.key)),
                "{} {} twice",
                r.schema,
                r.key
            );
        }
    }

    /// An untyped number is int32, which a uint32 key silently ignores.
    #[test]
    fn every_desktop_value_is_written_with_its_schema_type() {
        for r in DESKTOP_SETTINGS {
            let ok = match r.gtype {
                "as" => r.value.starts_with("@as ") || r.value.starts_with('['),
                "u" => r.value.starts_with("uint32 "),
                "b" => r.value == "true" || r.value == "false",
                other => panic!(
                    "gtype {other} has no rule here yet ({} {})",
                    r.schema, r.key
                ),
            };
            assert!(
                ok,
                "{} {} = {} does not match type {}",
                r.schema, r.key, r.value, r.gtype
            );
        }
    }

    #[test]
    fn desktop_rows_say_why_and_map_to_their_dconf_dir() {
        for r in DESKTOP_SETTINGS {
            assert!(!r.why.is_empty(), "{} {} has no reason", r.schema, r.key);
            let d = r.dir();
            assert!(!d.starts_with('/') && !d.ends_with('/'));
        }
        let dir_of = |schema: &str| {
            DESKTOP_SETTINGS
                .iter()
                .find(|r| r.schema == schema)
                .unwrap()
                .dir()
        };
        assert_eq!(
            dir_of("org.gnome.settings-daemon.plugins.media-keys"),
            "org/gnome/settings-daemon/plugins/media-keys"
        );
        assert_eq!(
            dir_of("org.cinnamon.desktop.keybindings.media-keys"),
            "org/cinnamon/desktop/keybindings/media-keys"
        );
    }

    /// Masking `ctrl-alt-del.target` must not become masking reboot itself or
    /// the GUI login (Mint is LightDM, Ubuntu is GDM).
    #[test]
    fn the_units_that_reboot_or_log_in_are_never_masked() {
        let never = [
            "reboot.target",
            "poweroff.target",
            "halt.target",
            "systemd-reboot.service",
            "systemd-poweroff.service",
            "systemd-logind.service",
            "display-manager.service",
            "lightdm.service",
            "gdm.service",
            "gdm3.service",
        ];
        for (unit, _) in PROHIBITED_SERVICES {
            assert!(!never.contains(unit), "{unit} must never be masked");
        }
    }

    /// The README says "SSH"; the task asks systemd about "ssh.service". A
    /// mapping to a bare name would silently never match.
    #[test]
    fn service_aliases_resolve_to_unit_names() {
        for (display, unit) in SERVICE_NAME_MAP {
            assert!(
                unit.contains('.'),
                "{display} maps to {unit}, which is not a unit name"
            );
        }
    }

    /// Two spellings of one service must agree about which unit they mean, or
    /// a README using one spelling protects a different unit from the one the
    /// task disables.
    #[test]
    fn no_display_name_maps_to_two_different_units() {
        let mut seen: Vec<(String, &str)> = Vec::new();
        for (display, unit) in SERVICE_NAME_MAP {
            let key = display.to_lowercase();
            if let Some((_, existing)) = seen.iter().find(|(d, _)| *d == key) {
                assert_eq!(existing, unit, "{display} maps to two different units");
            }
            seen.push((key, unit));
        }
    }

    /// CP18 Training Round 2 plants these, and a README names X2Go as required.
    #[test]
    fn the_training_round_two_packages_are_covered() {
        for package in ["aisleriot", "doona", "xprobe"] {
            assert!(
                ALWAYS_PROHIBITED.iter().any(|(p, _)| *p == package),
                "{package} is not always-prohibited"
            );
        }
        for name in ["X2Go", "x2go", "X2GO SERVER", "X2Go Server"] {
            assert_eq!(
                pinnacle_core::software_matching::resolve_package_id(name, PACKAGE_IDS).as_deref(),
                Some("x2goserver"),
                "{name}"
            );
        }
    }

    /// A prohibited package that is also a required one would be installed and
    /// removed in the same run, and the outcome would depend on task order.
    #[test]
    fn no_package_is_both_required_and_always_prohibited() {
        for (name, _) in ALWAYS_PROHIBITED {
            // Wireshark and nmap are deliberately on both sides: a README that
            // explicitly requires them wins, which is the point of the table
            // being consulted rather than applied blindly. Anything else
            // appearing twice is a mistake.
            if matches!(*name, "wireshark" | "nmap") {
                continue;
            }
            assert!(
                !PACKAGE_IDS.iter().any(|(_, pkg)| pkg == name),
                "{name} is both a resolvable requirement and always prohibited"
            );
        }
    }

    #[test]
    fn always_prohibited_has_no_duplicates_and_says_why() {
        let mut seen = HashSet::new();
        for (name, why) in ALWAYS_PROHIBITED {
            assert!(seen.insert(*name), "{name} is listed twice");
            assert!(!why.is_empty(), "{name} has no reason recorded");
        }
    }

    #[test]
    fn the_stig_package_tables_never_contradict_each_other() {
        let always: Vec<&str> = ALWAYS_PROHIBITED.iter().map(|(n, _)| *n).collect();
        let baseline: Vec<&str> = BASELINE_PACKAGES.iter().map(|(n, _)| *n).collect();
        let critical: Vec<&str> = CRITICAL_UNIT_PACKAGES.iter().map(|(n, _, _)| *n).collect();
        let gated: Vec<&str> = README_GATED_PACKAGES.iter().map(|(n, _, _)| *n).collect();
        for (name, why) in BASELINE_PACKAGES {
            assert!(!why.is_empty(), "{name} has no reason recorded");
        }
        for (name, _, why) in CRITICAL_UNIT_PACKAGES.iter().chain(README_GATED_PACKAGES) {
            assert!(!why.is_empty(), "{name} has no reason recorded");
        }
        for name in baseline.iter().chain(&critical).chain(&gated) {
            assert!(!always.contains(name), "{name} is always-prohibited too");
        }
        for name in &baseline {
            assert!(!critical.contains(name) && !gated.contains(name), "{name}");
        }
        for name in &critical {
            assert!(!gated.contains(name), "{name} is both installed and purged");
        }
        assert!(NEVER_DISABLE.contains(&"apparmor"));
    }

    #[test]
    fn package_gates_name_units_a_readme_can_require() {
        for (package, unit, _) in CRITICAL_UNIT_PACKAGES.iter().chain(README_GATED_PACKAGES) {
            assert!(unit.contains('.'), "{package}: {unit} is not a unit name");
            assert!(
                SERVICE_NAME_MAP.iter().any(|(_, v)| v == unit),
                "{package}: no README name maps to {unit}"
            );
        }
        for (package, unit, _) in README_GATED_PACKAGES {
            assert!(
                PROHIBITED_SERVICES.iter().any(|(u, _)| u == unit),
                "{package}: {unit} is not on the unit mask list, so the gates disagree"
            );
        }
    }

    #[test]
    fn service_dependencies_are_well_formed() {
        let mut keys: Vec<String> = Vec::new();
        for (service, deps) in SERVICE_DEPENDENCIES {
            assert!(
                SERVICE_NAME_MAP.iter().any(|(_, v)| v == service),
                "{service} is not a unit a README can name"
            );
            let key = service.to_lowercase();
            assert!(!keys.contains(&key), "{service} appears twice");
            keys.push(key);
            let mut seen: Vec<String> = Vec::new();
            for dep in *deps {
                assert!(dep.contains('.'), "{dep} is not a unit name");
                assert!(
                    !dep.eq_ignore_ascii_case(service),
                    "{service} depends on itself"
                );
                let d = dep.to_lowercase();
                assert!(!seen.contains(&d), "{dep} listed twice under {service}");
                seen.push(d);
            }
        }
    }

    /// Deleting `root` or `www-data` because the README did not mention them
    /// breaks the image in a way no competitor recovers from mid-round.
    #[test]
    fn root_is_protected_from_the_readme() {
        assert!(SYSTEM_ACCOUNTS.contains(&"root"));
        assert!(SYSTEM_ACCOUNTS.contains(&"nobody"));
        let mut seen = HashSet::new();
        for account in SYSTEM_ACCOUNTS {
            assert!(seen.insert(*account), "{account} is listed twice");
        }
    }

    #[test]
    fn the_admin_group_list_covers_both_families() {
        assert!(ADMIN_GROUPS.contains(&"sudo"), "Debian and Ubuntu use sudo");
        assert!(ADMIN_GROUPS.contains(&"wheel"), "Red Hat uses wheel");
    }
}
