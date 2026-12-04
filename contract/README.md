# The contract with JayOS

JayOS's shell runs this package's command from `/usr/bin`: its island starts
`jayos-localsend daemon`, shows the transfers state.json describes and writes
the person's answer to a transfer into `decision`; its LocalSend page lists
the peers `status` reports; its `localsend-setup.sh` asks `port-free` whether
the port can be bound, and finds the daemon, as its doctor does, by the
command line `jayos-localsend daemon`; and its `localsend-send.sh` picks a
device out of what `discover` prints and hands its fingerprint to `send`. It
builds this package with a recipe of its own, from another repository. These
files are what the two sides agree on, in a form each side can test against
without the other's code. JayOS vendors a copy of this directory, records the
release it came from and each file's sha256, and holds its side to the copy --
a release's copy, since JayOS builds the release its recipe pins and vendors
the same one (`docs/RELEASES.md`).

| File | What it is | Made by |
|---|---|---|
| `VERSION` | The schema of the files below: 1. A reader refuses a newer one. | hand |
| `verbs.txt` | The verbs of `jayos-localsend`, in its dispatch's order. JayOS may run these and no others. | generated |
| `status-keys.txt` | The keys of the object `status` prints, which the LocalSend page reads. JayOS may read these and no others. | generated |
| `peer-keys.txt` | The keys of each peer: in the list `discover` prints, which `localsend-send.sh` picks from; in `status`'s `peers`, which the page lists; and in peers.json's `peers`. JayOS may read these and no others. | generated |
| `peers-keys.txt` | The keys of peers.json, whose `peers` the doctor counts. JayOS may read these and no others. | generated |
| `state-keys.txt` | The keys state.json may hold, which the island watches. JayOS may read these and no others. | generated |
| `states.txt` | The values of state.json's `state`, each one the island draws. JayOS may switch on these and no others. | generated |
| `port-keys.txt` | The keys of port.json, which the doctor reads the daemon's port from. JayOS may read these and no others. | generated |
| `share-keys.txt` | The keys of share.json, which `share` writes and the daemon serves from. | generated |
| `offer-keys.txt` | The keys of the object `share` prints, which `status` carries as its `share` while a share lasts. JayOS may read these and no others. | generated |
| `reply-keys.txt` | The keys of the envelope `send`, `cancel` and `unshare` print, and every verb's failure. JayOS may read these and no others. | generated |
| `runtime.txt` | What the command reads and writes: the environment's overrides, the settings keys, each file under its runtime directory and what it does with it -- `decision` among them, which the island writes -- and the directory received files land in. JayOS's island, page and doctor read and write the same files. | generated |
| `network.txt` | The port and the multicast group the command uses, which a firewall has to let through and `localsend-setup.sh` checks. | generated |
| `steps.txt` | The verbs of `packaging/steps.sh` and their arguments: everything JayOS's recipe calls. | generated |
| `files.txt` | Every path the package installs, relative to `/`. JayOS reads it for where the command is; `tests/shell/test-packaging.sh` holds `steps.sh package` to it exactly, both ways. | hand |

The exit statuses are not in a file of their own: `docs/LOCALSEND.md` gives
each verb's, `port-free`'s 0, 1 and 2 among them, and `tests/shell/test-cli.sh`
holds them.

The generated files are made by `tools/contract.sh`, which reads the code
rather than describing it, and which fails when any of them differs from
what the code now says (`tools/check.sh` runs it). After an intended change:

    tools/contract.sh --write

then commit the result, make a release, and pin it in JayOS
(`tools/package-release.sh jayos-localsend <version>` there).

The `.txt` files carry a header of `#` lines; a reader skips them.
