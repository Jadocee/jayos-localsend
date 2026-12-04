# jayos-localsend

LocalSend for the JayOS shell. `jayos-localsend` speaks LocalSend's protocol,
version 2, itself, so no LocalSend app is needed on this machine: its daemon
announces the machine to the devices nearby and lists the ones it hears,
receives what they send once the person has accepted it in JayOS's island,
and serves the files `share` offers to a browser; `discover` lists the
devices nearby, `send` sends them files, and `status` answers the shell's
LocalSend page. It answers in JSON on stdout, and keeps what the shell reads
in files under `$XDG_RUNTIME_DIR/quickshell/localsend/`.

`docs/LOCALSEND.md` is the account: each verb, what it serves and writes, and
which of those claims stand on a test and which only on reading LocalSend's
protocol. `docs/RELEASES.md` is how a release is made, and
`contract/README.md` what JayOS may rely on.

## Building

    cd packaging/arch && makepkg -si     # the package, from this checkout
    tools/check.sh                       # everything this repository checks

JayOS builds a release instead, from its own recipe, which pins one by tag
and commit.

## What it needs

- A network whose firewall lets UDP and TCP 53317 through from the devices
  nearby. JayOS's `localsend-setup.sh` says whether it does, and offers to
  open the port: from private networks under ufw, in the home zone under
  firewalld.
- Nothing more to run: JayOS's shell starts `jayos-localsend daemon` while
  its LocalSend switch is on, and stops it as the switch goes off.

## Licence

MIT, as `LICENSE` says.
